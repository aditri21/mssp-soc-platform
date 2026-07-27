/**
 * Active Response execution layer (Wazuh).
 * ---------------------------------------------------------------------------
 * This is the only module in the platform that can change state on customer
 * infrastructure. Everything here is written defensively on purpose:
 *
 *   1. Nothing executes unless an analyst has already APPROVED it.
 *   2. Nothing executes unless the tenant is explicitly in mode 'live'.
 *      Default is 'dry_run' — the payload is built and the agent is resolved
 *      (read-only), but no command is ever sent.
 *   3. Every request must resolve to a SPECIFIC agent id. Wazuh applies an
 *      active response to ALL agents when agents_list is omitted, so an
 *      unresolved target is a hard block, never a broad fallback.
 *   4. Guards run before the network call: RFC1918/loopback/multicast/reserved
 *      IPs, the tenant's own allowlisted infrastructure, protected hosts and
 *      protected accounts are refused.
 *   5. Rate limited per tenant per hour.
 *
 * Wazuh contract (verified against Wazuh 4.x docs):
 *   PUT {api}/active-response?agents_list=001
 *   { "command": "firewall-drop0", "custom": false, "arguments": [], "alert": {...} }
 *   - a command starting with '!' refers to a script name; otherwise it must be
 *     declared as <command><name>..</name></command> in the manager ossec.conf
 *   - firewall-drop reads parameters.alert.data.srcip
 *   - disable-account reads parameters.alert.data.dstuser
 *   - reversal is handled by <timeout> in ossec.conf (timeout_allowed=yes);
 *     the API exposes no explicit undo, so revert() is honest about that.
 */
const { httpRequest } = require('./utmstack');

const RESPONSE_MODES = ['off', 'dry_run', 'live'];

const DEFAULT_RESPONSE = {
  mode: 'dry_run',
  commands: {
    block_ip: 'firewall-drop0',
    // Stock Wazuh ships NO host-isolation script. Mapping this to firewall-drop
    // would silently block an IP and call it "isolation", which is misleading.
    // Left empty on purpose: point it at your own custom AR script to enable.
    isolate_host: '',
    disable_user: 'disable-account0',
  },
  revertCommands: {},          // optional custom undo scripts, e.g. { block_ip: '!firewall-drop-undo' }
  timeoutSec: 1800,            // matches <timeout> in ossec.conf; used to show the auto-revert ETA
  maxPerHour: 10,
  allowPrivateIps: false,
  ipAllowlist: [],             // never block these (gateway, DNS, VPN, own infra) — CIDR or plain IP
  protectedHosts: [],          // never isolate (DCs, hypervisors, jump hosts)
  protectedUsers: ['root', 'administrator', 'admin', 'svc-backup', 'breakglass'],
};

const now = () => new Date().toISOString();

/* ------------------------------------------------------------------ IP utils */
const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function ipToLong(ip) {
  const m = V4.exec(String(ip).trim());
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((n) => n > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
}

function isIPv4(ip) { return ipToLong(ip) !== null; }
function isIPv6(ip) { return typeof ip === 'string' && ip.includes(':') && /^[0-9a-f:.%]+$/i.test(ip.trim()); }

/** RFC1918 + loopback + link-local + CGNAT + multicast + reserved + unspecified. */
const RESERVED_V4 = [
  ['0.0.0.0', 8, 'unspecified'], ['10.0.0.0', 8, 'RFC1918 private'],
  ['100.64.0.0', 10, 'CGNAT'], ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local'], ['172.16.0.0', 12, 'RFC1918 private'],
  ['192.0.0.0', 24, 'IETF protocol'], ['192.0.2.0', 24, 'documentation'],
  ['192.168.0.0', 16, 'RFC1918 private'], ['198.18.0.0', 15, 'benchmark'],
  ['198.51.100.0', 24, 'documentation'], ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'], ['240.0.0.0', 4, 'reserved'],
];

function inCidr(ip, cidr) {
  const [net, bitsRaw] = String(cidr).split('/');
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  const a = ipToLong(ip), b = ipToLong(net);
  if (a === null || b === null || !(bits >= 0 && bits <= 32)) return false;
  if (bits === 0) return true;
  const mask = (~((1 << (32 - bits)) - 1)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

/** Returns a reason string when the IP must never be blocked, else null. */
function reservedReason(ip) {
  if (isIPv6(ip)) {
    const s = String(ip).trim().toLowerCase();
    if (s === '::1') return 'IPv6 loopback';
    if (s === '::') return 'IPv6 unspecified';
    if (/^fe[89ab]/.test(s)) return 'IPv6 link-local';
    if (/^f[cd]/.test(s)) return 'IPv6 unique-local';
    if (/^ff/.test(s)) return 'IPv6 multicast';
    return null;
  }
  for (const [net, bits, label] of RESERVED_V4) if (inCidr(ip, net + '/' + bits)) return label;
  if (ip === '255.255.255.255') return 'broadcast';
  return null;
}

function wildcardMatch(value, pattern) {
  const v = String(value || '').trim().toLowerCase();
  const p = String(pattern || '').trim().toLowerCase();
  if (!v || !p) return false;
  if (p.endsWith('*')) return v.startsWith(p.slice(0, -1));
  return v === p;
}

/** Host of a URL, used so we never contain the SIEM's own infrastructure. */
function hostOf(url) {
  try { return new URL(url).hostname; } catch (_) { return ''; }
}

/* ------------------------------------------------------------------- guards */
/**
 * Decide whether a containment request may leave the platform.
 * Returns { ok:true } or { ok:false, reason, detail }.
 */
function assessTarget(action, target, cfg, ctx = {}) {
  const t = String(target || '').trim();
  if (!t || t === '-') return { ok: false, reason: 'no_target', detail: 'Target kosong — tidak ada yang bisa dieksekusi.' };

  if (action === 'block_ip') {
    if (!isIPv4(t) && !isIPv6(t)) return { ok: false, reason: 'not_an_ip', detail: `"${t}" bukan alamat IP yang valid.` };
    const res = reservedReason(t);
    if (res && !cfg.allowPrivateIps) {
      return { ok: false, reason: 'reserved_ip', detail: `${t} adalah ${res}. Memblokirnya berisiko memutus jaringan internal customer.` };
    }
    for (const entry of cfg.ipAllowlist || []) {
      if (entry.includes('/') ? inCidr(t, entry) : wildcardMatch(t, entry)) {
        return { ok: false, reason: 'allowlisted', detail: `${t} masuk daftar aman customer (${entry}).` };
      }
    }
    for (const infra of (ctx.infraHosts || []).filter(Boolean)) {
      if (t === infra) return { ok: false, reason: 'own_infrastructure', detail: `${t} adalah infrastruktur SIEM itu sendiri.` };
    }
  }

  if (action === 'isolate_host') {
    for (const p of cfg.protectedHosts || []) {
      if (wildcardMatch(t, p)) return { ok: false, reason: 'protected_host', detail: `Host "${t}" ditandai terproteksi (pola: ${p}).` };
    }
  }

  if (action === 'disable_user') {
    for (const p of cfg.protectedUsers || []) {
      if (wildcardMatch(t, p)) return { ok: false, reason: 'protected_user', detail: `Akun "${t}" terproteksi (pola: ${p}) — menonaktifkannya bisa mengunci akses admin.` };
    }
  }

  return { ok: true };
}

/** Executions in the last hour, used for the rate limit. */
function recentCount(store, tenantId, windowMs = 3600000) {
  const cut = Date.now() - windowMs;
  return store.list('executions', tenantId)
    .filter((e) => e.status === 'executed' && Date.parse(e.executedAt || e.createdAt || 0) >= cut).length;
}

/* --------------------------------------------------------------- responder */
class WazuhResponder {
  constructor(cfg = {}) {
    this.apiUrl = (cfg.apiUrl || '').replace(/\/+$/, '');
    this.apiUser = cfg.apiUser || '';
    this.apiPass = cfg.apiPass || '';
    this.apiToken = cfg.apiToken || '';
    this.insecureTls = cfg.insecureTls !== false;
    this._tok = null;
  }

  configured() { return !!(this.apiUrl && (this.apiToken || this.apiUser)); }

  async _token() {
    if (this.apiToken) return this.apiToken;
    if (this._tok) return this._tok;
    if (!this.configured()) throw new Error('Wazuh API belum dikonfigurasi (apiUrl/apiUser)');
    const auth = 'Basic ' + Buffer.from(`${this.apiUser}:${this.apiPass}`).toString('base64');
    const r = await httpRequest('POST', this.apiUrl + '/security/user/authenticate?raw=true',
      { Authorization: auth, Accept: 'application/json' }, undefined,
      { insecureTls: this.insecureTls, timeout: 10000 });
    if (r.status >= 300) throw new Error(`Wazuh API auth gagal (HTTP ${r.status})`);
    let tok = (r.text || '').trim();
    if (tok.startsWith('{')) { try { tok = JSON.parse(tok).data.token; } catch (_) {} }
    if (!tok) throw new Error('Wazuh API: token kosong');
    this._tok = tok;
    return tok;
  }

  async _req(method, path, body) {
    const tok = await this._token();
    const r = await httpRequest(method, this.apiUrl + path,
      { Authorization: 'Bearer ' + tok, Accept: 'application/json', 'Content-Type': 'application/json' },
      body === undefined ? undefined : JSON.stringify(body),
      { insecureTls: this.insecureTls, timeout: 15000 });
    let json = null;
    try { json = JSON.parse(r.text); } catch (_) {}
    return { status: r.status, json, text: r.text };
  }

  /**
   * Resolve a hostname or IP to a Wazuh agent id.
   * Returns { id, name, ip, status } or null. Never guesses.
   */
  async resolveAgent(hostOrIp) {
    const q = String(hostOrIp || '').trim();
    if (!q) return null;
    const attempts = isIPv4(q) || isIPv6(q)
      ? [`/agents?ip=${encodeURIComponent(q)}&limit=2`, `/agents?search=${encodeURIComponent(q)}&limit=2`]
      : [`/agents?name=${encodeURIComponent(q)}&limit=2`, `/agents?search=${encodeURIComponent(q)}&limit=2`];
    for (const path of attempts) {
      let r;
      try { r = await this._req('GET', path); } catch (_) { continue; }
      const items = (r.json && r.json.data && r.json.data.affected_items) || [];
      const active = items.find((a) => a.status === 'active') || items[0];
      if (active && active.id) {
        return { id: String(active.id), name: active.name || '', ip: active.ip || '', status: active.status || '' };
      }
    }
    return null;
  }

  /** Build the exact payload Wazuh will receive. Kept pure so dry-run shows the truth. */
  buildPayload(action, target, command, extra = {}) {
    const data = {};
    if (action === 'block_ip' || action === 'isolate_host') data.srcip = target;
    if (action === 'disable_user') data.dstuser = target;
    return {
      command,
      custom: String(command).startsWith('!'),
      arguments: extra.arguments || [],
      alert: {
        timestamp: now(),
        rule: {
          level: extra.ruleLevel || 12,
          description: extra.description || 'MSSP SOC approved containment',
          id: String(extra.ruleId || '100001'),
        },
        data,
      },
    };
  }

  /** Send the active response. agentId is mandatory — see the header comment. */
  async send(agentId, payload) {
    if (!agentId) throw new Error('agentId wajib — tanpa agents_list Wazuh mengeksekusi ke SEMUA agent');
    const r = await this._req('PUT', `/active-response?agents_list=${encodeURIComponent(agentId)}`, payload);
    const failed = r.json && r.json.data && Array.isArray(r.json.data.failed_items) && r.json.data.failed_items.length;
    const ok = r.status < 300 && !failed;
    return {
      ok,
      status: r.status,
      message: (r.json && (r.json.message || (r.json.data && r.json.data.message))) || r.text.slice(0, 200),
      raw: r.json || r.text.slice(0, 400),
    };
  }
}

/* ------------------------------------------------------------ orchestration */
function responseConfig(tenant) {
  const c = (tenant && tenant.response) || {};
  return {
    ...DEFAULT_RESPONSE, ...c,
    commands: { ...DEFAULT_RESPONSE.commands, ...(c.commands || {}) },
    revertCommands: { ...DEFAULT_RESPONSE.revertCommands, ...(c.revertCommands || {}) },
    protectedUsers: c.protectedUsers || DEFAULT_RESPONSE.protectedUsers,
    protectedHosts: c.protectedHosts || DEFAULT_RESPONSE.protectedHosts,
    ipAllowlist: c.ipAllowlist || DEFAULT_RESPONSE.ipAllowlist,
  };
}

function responderFor(tenant) {
  const w = (tenant && tenant.connector && tenant.connector.wazuh) || (tenant && tenant.wazuh) || {};
  return new WazuhResponder(w);
}

/**
 * Execute one approved containment action.
 * Always writes an execution record; never throws to the caller.
 */
async function executeApproval(store, tenant, approval, user, opts = {}) {
  const cfg = responseConfig(tenant);
  const action = approval.action;
  const target = approval.target;
  const rec = {
    id: 'ex_' + Math.random().toString(16).slice(2, 12),
    tenantId: tenant.id,
    approvalId: approval.id,
    alertId: approval.alertId || null,
    action, target,
    mode: opts.forceMode || cfg.mode,
    command: cfg.commands[action] || null,
    agentId: null, agentName: null,
    status: 'pending', reason: null, detail: null,
    payload: null, response: null,
    requestedBy: user || 'system',
    createdAt: now(), executedAt: null,
    autoRevertAt: null, revertedAt: null, revertNote: null,
  };

  const fail = (status, reason, detail) => {
    Object.assign(rec, { status, reason, detail });
    store.push('executions', tenant.id, rec, 500);
    store.audit(tenant.id, rec.requestedBy, 'response.' + status, { action, target, reason, detail });
    return rec;
  };

  if (rec.mode === 'off') {
    return fail('skipped', 'mode_off', 'Mode eksekusi tenant = off. Runbook dibuat, tidak ada perintah dikirim.');
  }
  if (!rec.command) {
    const extra = action === 'isolate_host'
      ? ' Wazuh standar tidak punya skrip isolasi host — buat skrip AR kustom lalu petakan di sini (mis. "!isolate-host.sh").'
      : '';
    return fail('blocked', 'no_command', `Tidak ada perintah Active Response terpetakan untuk aksi "${action}".` + extra);
  }

  const wz = (tenant.connector && tenant.connector.wazuh) || tenant.wazuh || {};
  const guard = assessTarget(action, target, cfg, {
    infraHosts: [hostOf(wz.apiUrl), hostOf(wz.indexerUrl)],
  });
  if (!guard.ok) return fail('blocked', guard.reason, guard.detail);

  const used = recentCount(store, tenant.id);
  if (used >= cfg.maxPerHour) {
    return fail('blocked', 'rate_limited', `Batas ${cfg.maxPerHour} eksekusi/jam tercapai (${used} terpakai). Menahan diri agar tidak memperbesar dampak.`);
  }

  const responder = responderFor(tenant);
  if (!responder.configured()) {
    return fail('blocked', 'api_not_configured', 'Wazuh API (URL + user) belum diisi di konfigurasi tenant.');
  }

  // Which endpoint runs the command: the host that reported the alert.
  const agentHint = approval.host || approval.agent || opts.agentHint ||
    (action === 'isolate_host' || action === 'disable_user' ? target : null);
  let agent = null;
  try {
    agent = await responder.resolveAgent(agentHint);
  } catch (e) {
    return fail('failed', 'agent_lookup_failed', 'Gagal menghubungi Wazuh API: ' + e.message);
  }
  if (!agent) {
    return fail('blocked', 'agent_unresolved',
      `Tidak menemukan agent Wazuh untuk "${agentHint || '-'}". Dibatalkan — mengirim tanpa agents_list akan mengeksekusi ke SEMUA agent.`);
  }
  rec.agentId = agent.id; rec.agentName = agent.name || agent.ip;

  // firewall-style scripts expect an IP in srcip; a hostname would silently no-op.
  const payloadTarget = (action === 'isolate_host' && !isIPv4(target) && agent.ip) ? agent.ip : target;
  rec.payload = responder.buildPayload(action, payloadTarget, rec.command, {
    description: `MSSP SOC containment: ${action} ${target}`,
  });
  if (payloadTarget !== target) rec.targetResolved = payloadTarget;

  if (rec.mode === 'dry_run') {
    Object.assign(rec, {
      status: 'dry_run', reason: 'dry_run',
      detail: `Simulasi. Payload siap untuk agent ${agent.id} (${rec.agentName}) — tidak dikirim.`,
    });
    store.push('executions', tenant.id, rec, 500);
    store.audit(tenant.id, rec.requestedBy, 'response.dry_run', { action, target, agentId: agent.id, command: rec.command });
    return rec;
  }

  let out;
  try {
    out = await responder.send(agent.id, rec.payload);
  } catch (e) {
    return fail('failed', 'send_error', 'Wazuh menolak perintah: ' + e.message);
  }
  rec.response = { status: out.status, message: out.message, raw: out.raw };
  if (!out.ok) {
    return fail('failed', 'wazuh_error', `Wazuh membalas HTTP ${out.status}: ${out.message}`);
  }

  rec.status = 'executed';
  rec.executedAt = now();
  rec.detail = `Dikirim ke agent ${agent.id} (${rec.agentName}) via ${rec.command}.`;
  if (cfg.timeoutSec > 0) rec.autoRevertAt = new Date(Date.now() + cfg.timeoutSec * 1000).toISOString();
  store.push('executions', tenant.id, rec, 500);
  store.audit(tenant.id, rec.requestedBy, 'response.executed', {
    action, target, agentId: agent.id, command: rec.command, wazuhStatus: out.status,
  });
  return rec;
}

/**
 * Revert. Wazuh reverses stock AR automatically via <timeout>; the API has no
 * explicit undo. So: run a custom undo command if one is configured, otherwise
 * record a manual reversal and tell the analyst exactly what to run.
 */
async function revertExecution(store, tenant, executionId, user, note) {
  const rec = store.find('executions', tenant.id, executionId);
  if (!rec) return { error: 'not found' };
  if (rec.status !== 'executed') return { error: 'hanya eksekusi berstatus "executed" yang bisa di-revert' };
  const cfg = responseConfig(tenant);
  const undo = cfg.revertCommands[rec.action];

  if (undo && cfg.mode === 'live') {
    const responder = responderFor(tenant);
    const payload = responder.buildPayload(rec.action, rec.target, undo, { description: 'MSSP SOC revert' });
    try {
      const out = await responder.send(rec.agentId, payload);
      const patch = {
        revertedAt: now(),
        revertNote: out.ok ? `Undo "${undo}" dikirim ke agent ${rec.agentId}.` : `Undo gagal: ${out.message}`,
        revertStatus: out.ok ? 'reverted' : 'revert_failed',
      };
      store.update('executions', tenant.id, executionId, patch);
      store.audit(tenant.id, user, 'response.revert', { executionId, action: rec.action, target: rec.target, ok: out.ok });
      return { ...rec, ...patch };
    } catch (e) {
      const patch = { revertNote: 'Undo error: ' + e.message, revertStatus: 'revert_failed' };
      store.update('executions', tenant.id, executionId, patch);
      return { ...rec, ...patch };
    }
  }

  const manual = manualRevertHint(rec.action, rec.target);
  const patch = {
    revertedAt: now(),
    revertStatus: 'reverted_manually',
    revertNote: (note ? note + ' — ' : '') + 'Ditandai revert manual. ' + manual,
  };
  store.update('executions', tenant.id, executionId, patch);
  store.audit(tenant.id, user, 'response.revert_manual', { executionId, action: rec.action, target: rec.target });
  return { ...rec, ...patch };
}

function manualRevertHint(action, target) {
  if (action === 'block_ip' || action === 'isolate_host') {
    return `Wazuh mencabut sendiri setelah <timeout> jika timeout_allowed=yes; untuk mencabut segera jalankan di endpoint: iptables -D INPUT -s ${target} -j DROP`;
  }
  if (action === 'disable_user') return `Aktifkan kembali akun di endpoint: usermod -U ${target}`;
  return 'Lakukan pembalikan manual sesuai runbook.';
}

/** Pre-flight: is this tenant actually able to execute? Read-only. */
async function preflight(store, tenant) {
  const cfg = responseConfig(tenant);
  const out = { mode: cfg.mode, checks: [] };
  const add = (label, ok, detail) => out.checks.push({ label, ok, detail });

  const responder = responderFor(tenant);
  add('Wazuh API dikonfigurasi', responder.configured(),
    responder.configured() ? responder.apiUrl : 'Isi Wazuh API URL + user di Integrate');
  if (!responder.configured()) { out.ready = false; return out; }

  try {
    const r = await responder._req('GET', '/manager/info');
    const ver = (r.json && r.json.data && r.json.data.affected_items && r.json.data.affected_items[0] || {}).version;
    add('Autentikasi API berhasil', r.status < 300, ver ? 'Wazuh ' + ver : 'HTTP ' + r.status);
  } catch (e) {
    add('Autentikasi API berhasil', false, e.message);
    out.ready = false; return out;
  }

  // Are the mapped AR commands actually declared on the manager?
  try {
    const r = await responder._req('GET', '/active-response?limit=0');
    add('Endpoint active-response dapat diakses', r.status < 400, 'HTTP ' + r.status);
  } catch (e) { add('Endpoint active-response dapat diakses', false, e.message); }

  try {
    const r = await responder._req('GET', '/agents?limit=1&status=active');
    const total = (r.json && r.json.data && r.json.data.total_affected_items) || 0;
    add('Ada agent aktif', total > 0, total + ' agent aktif');
  } catch (e) { add('Ada agent aktif', false, e.message); }

  for (const [act, cmd] of Object.entries(cfg.commands)) {
    add(`Perintah "${act}" terpetakan`, !!cmd, cmd || 'belum dipetakan');
  }
  add('Mode eksekusi', cfg.mode === 'live', cfg.mode === 'live'
    ? 'live — perintah AKAN dikirim ke endpoint customer'
    : `${cfg.mode} — tidak ada perintah dikirim`);

  out.ready = out.checks.every((c) => c.ok || c.label === 'Mode eksekusi');
  return out;
}

module.exports = {
  RESPONSE_MODES, DEFAULT_RESPONSE, WazuhResponder,
  executeApproval, revertExecution, preflight, responseConfig,
  assessTarget, reservedReason, inCidr, isIPv4, recentCount, manualRevertHint,
};
