'use strict';
/**
 * Multi-tenant data store with JSON-file persistence.
 * Every collection is keyed by tenantId to guarantee isolation between
 * MSSP customers. Swap this module for a Postgres/row-level-security layer
 * in production (see docs/ARCHITECTURE.md) - the public API stays the same.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('../config');
const secretbox = require('./secretbox');

const uid = (p = '') => p + crypto.randomBytes(9).toString('hex');
const now = () => new Date().toISOString();

/**
 * Storage limits. These used to be hardcoded at each call site, which meant a
 * busy tenant silently discarded its oldest alerts once the buffer filled and
 * nobody could tell the difference between "2000 alerts" and "buffer full".
 * They are now configurable, reported, and the audit trail can refuse to trim.
 */
const DEFAULT_RETENTION = {
  alerts: 2000, logs: 600, correlations: 800, executions: 500, audit: 5000,
  // 'archive' keeps the trail complete on disk instead of dropping entries.
  auditPolicy: 'archive',   // 'cap' | 'keep' | 'archive'
};

/** Passwords shipped in the README — flagged in Settings until rotated. */
const KNOWN_DEFAULT_PASSWORDS = ['ChangeMe!2026', 'Analyst!2026', 'Manager!2026', 'Ciso!2026'];

function hashPassword(pw, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(pw, salt, 32).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(pw, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const test = crypto.scryptSync(pw, salt, 32).toString('hex');
  // A malformed/hand-edited hash must fail closed, not throw: timingSafeEqual
  // raises RangeError on length mismatch and would crash boot.
  if (!hash || hash.length !== test.length) return false;
  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(test));
}

class Store {
  constructor() {
    this.file = path.resolve(config.dataDir, 'store.json');
    this.db = {
      tenants: {},      // id -> tenant (incl. utmstack config, ai key)
      users: {},        // id -> user (email, role, tenantScope[])
      alerts: {},       // tenantId -> [alerts]
      incidents: {},    // tenantId -> [incidents/cases]
      correlations: {}, // tenantId -> [correlation events]
      audit: {},        // tenantId -> [audit entries]
      policies: {},     // tenantId -> [automation policies]
      chats: {},        // tenantId -> [chat messages]
      reviews: {},      // tenantId -> [analyst reviews]
      reports: {},      // tenantId -> [generated reports]
      iocs: {},         // tenantId -> [threat-intel indicators]
      approvals: {},    // tenantId -> [containment approval requests]
      suppressions: {}, // tenantId -> [noise suppression rules]
      logs: {},         // tenantId -> [raw log lines pulled from the SIEM]
      executions: {},   // tenantId -> [active-response execution records]
      settings: { simulatorEnabled: null, branding: { appName: '', tagline: '', logoDataUrl: '' },
        smtp: { transport: 'none', host: '', port: 587, secure: false, user: '', pass: '', from: '' } },
      meta: { createdAt: now() },
    };
    this.secret = config.appSecret;
    this._load();
    this._bootstrap();
    this._migrateDefaultPwFlags();
    // One-time: a store written before encryption-at-rest still holds plaintext
    // credentials. The load above detected it; re-saving seals them.
    if (this._needsSecretMigration) {
      this.save();
      console.log('[store] credentials at rest encrypted (migrated from plaintext).');
      this._needsSecretMigration = false;
    }
  }

  _load() {
    try {
      if (fs.existsSync(this.file)) {
        const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
        // Detect plaintext BEFORE decrypting (decrypt would hide the distinction).
        this._needsSecretMigration = secretbox.hasPlaintextSecret(raw);
        secretbox.openInPlace(raw, this.secret);
        this.db = Object.assign(this.db, raw);
      }
    } catch (e) { console.error('[store] load failed:', e.message); }
  }

  save() {
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      // Encrypt a clone; the in-memory db stays plaintext for the app to use.
      const sealed = secretbox.sealClone(this.db, this.secret);
      fs.writeFileSync(this.file, JSON.stringify(sealed, null, 0));
    } catch (e) { console.error('[store] save failed:', e.message); }
  }

  _bootstrap() {
    if (Object.keys(this.db.users).length === 0) {
      // Global MSSP admin (sees all tenants)
      const admin = this.createUser({
        email: config.bootstrap.email,
        password: config.bootstrap.password,
        name: 'MSSP Administrator',
        role: 'admin',
        tenantScope: '*',
      });
      // A couple of demo tenants so the platform is populated on first boot
      const t1 = this.createTenant({
        name: 'Acme Financial', code: 'ACME', tier: 'Enterprise',
        industry: 'Banking', contactEmail: 'soc@acme.example',
        utmstack: { baseUrl: config.utmstack.baseUrl, apiKey: '', insecureTls: true },
      });
      const t2 = this.createTenant({
        name: 'Nusantara Health', code: 'NUSA', tier: 'Managed',
        industry: 'Healthcare', contactEmail: 'it@nusantara.example',
        utmstack: { baseUrl: '', apiKey: '', insecureTls: true },
      });
      const t3 = this.createTenant({
        name: 'GarudaTech Cloud', code: 'GRDA', tier: 'Growth',
        industry: 'Technology', contactEmail: 'security@garuda.example',
        utmstack: { baseUrl: '', apiKey: '', insecureTls: true },
      });
      // Demo role users scoped to tenant 1
      this.createUser({ email: 'analyst@mssp.local', password: 'Analyst!2026', name: 'Dewi (Analyst)', role: 'analyst', tenantScope: [t1.id, t2.id, t3.id] });
      this.createUser({ email: 'manager@mssp.local', password: 'Manager!2026', name: 'Rangga (SOC Manager)', role: 'manager', tenantScope: [t1.id, t2.id, t3.id] });
      this.createUser({ email: 'ciso@mssp.local', password: 'Ciso!2026', name: 'Sari (CISO)', role: 'ciso', tenantScope: '*' });
      this.save();
      console.log(`[store] bootstrapped. admin=${admin.email} tenants=[${t1.code},${t2.code},${t3.code}]`);
    }
  }

  // ---- Settings (global) ----
  getSettings() { const s = this.db.settings = this.db.settings || {}; s.branding = s.branding || {}; s.smtp = s.smtp || { transport: 'none', host: '', port: 587, secure: false, user: '', pass: '', from: '' }; if (s.simulatorEnabled === undefined) s.simulatorEnabled = null; return s; }
  updateSettings(patch) { const s = this.getSettings(); ['branding','smtp'].forEach((k) => { if (patch[k]) patch[k] = Object.assign({}, s[k], patch[k]); }); Object.assign(s, patch); this.save(); return s; }

  // ---- Tenants ----
  listTenants() { return Object.values(this.db.tenants); }
  getTenant(id) { return this.db.tenants[id] || null; }
  createTenant(data) {
    const id = uid('tn_');
    const t = {
      id, name: data.name, code: data.code || data.name.slice(0, 4).toUpperCase(),
      tier: data.tier || 'Managed', industry: data.industry || 'General',
      contactEmail: data.contactEmail || '', status: 'active', logoDataUrl: data.logoDataUrl || '',
      utmstack: {
        baseUrl: data.utmstack?.baseUrl || '',
        authMode: data.utmstack?.authMode || 'login',
        username: data.utmstack?.username || '',
        password: data.utmstack?.password || '',
        internalKey: data.utmstack?.internalKey || '',
        apiKey: data.utmstack?.apiKey || '',
        alertIndex: data.utmstack?.alertIndex || config.utmstack.alertIndex,
        logIndex: data.utmstack?.logIndex || config.utmstack.logIndex,
        insecureTls: data.utmstack?.insecureTls ?? true,
        connected: false, lastSync: null,
      sla: data.sla || {},
      },
      connectorType: data.connectorType || 'utmstack',
      wazuh: {
        indexerUrl: data.wazuh?.indexerUrl || '', indexerUser: data.wazuh?.indexerUser || '', indexerPass: data.wazuh?.indexerPass || '',
        apiUrl: data.wazuh?.apiUrl || '', apiUser: data.wazuh?.apiUser || '', apiPass: data.wazuh?.apiPass || '', apiToken: data.wazuh?.apiToken || '',
        alertIndex: data.wazuh?.alertIndex || 'wazuh-alerts-*', logIndex: data.wazuh?.logIndex || 'wazuh-alerts-*', insecureTls: data.wazuh?.insecureTls ?? true,
      },
      elk: {
        esUrl: data.elk?.esUrl || '', authMode: data.elk?.authMode || 'basic', username: data.elk?.username || '', password: data.elk?.password || '',
        apiKey: data.elk?.apiKey || '', alertIndex: data.elk?.alertIndex || '.alerts-security.alerts-*', logIndex: data.elk?.logIndex || 'filebeat-*', timeField: data.elk?.timeField || '@timestamp', insecureTls: data.elk?.insecureTls ?? true,
      },
      connected: false, lastSync: null,
      ai: { provider: data.ai?.provider || config.ai.provider, apiKey: data.ai?.apiKey || '', model: data.ai?.model || config.ai.model, baseUrl: data.ai?.baseUrl || '' },
      createdAt: now(),
    };
    this.db.tenants[id] = t;
    this.seedPolicies(id);
    this.seedIocs(id);
    ['alerts', 'incidents', 'correlations', 'audit', 'policies', 'chats', 'reviews', 'reports', 'iocs', 'approvals', 'suppressions', 'logs', 'executions']
      .forEach((c) => { this.db[c][id] = this.db[c][id] || []; });
    this.save();
    return t;
  }
  updateTenant(id, patch) {
    const t = this.db.tenants[id]; if (!t) return null;
    if (patch.utmstack) patch.utmstack = Object.assign({}, t.utmstack, patch.utmstack);
    if (patch.wazuh) patch.wazuh = Object.assign({}, t.wazuh, patch.wazuh);
    if (patch.elk) patch.elk = Object.assign({}, t.elk, patch.elk);
    if (patch.ai) patch.ai = Object.assign({}, t.ai, patch.ai);
    Object.assign(t, patch); this.save(); return t;
  }
  deleteTenant(id) {
    delete this.db.tenants[id];
    ['alerts', 'incidents', 'correlations', 'audit', 'policies', 'chats', 'reviews', 'reports', 'iocs', 'approvals', 'suppressions', 'logs', 'executions']
      .forEach((c) => { delete this.db[c][id]; });
    this.save(); return true;
  }

  // ---- Users / auth ----
  listUsers() { return Object.values(this.db.users).map(u => ({ ...u, password: undefined })); }
  findUserByEmail(email) { return Object.values(this.db.users).find(u => u.email.toLowerCase() === String(email).toLowerCase()) || null; }
  createUser(data) {
    const id = uid('us_');
    const u = {
      id, email: data.email, name: data.name || data.email, role: data.role || 'analyst',
      tenantScope: data.tenantScope || [], password: hashPassword(data.password || uid()),
      usesDefaultPw: KNOWN_DEFAULT_PASSWORDS.includes(String(data.password || '')),
      createdAt: now(), active: true,
    };
    this.db.users[id] = u; this.save(); return u;
  }
  updateUser(id, patch) {
    const u = this.db.users[id]; if (!u) return null;
    // Whitelist: a PUT must never be able to overwrite the password hash with
    // plaintext, or silently flip fields the API did not intend to expose.
    const allowed = ['name', 'email', 'role', 'tenantScope', 'active', 'mustChangePassword', 'avatarDataUrl'];
    for (const k of allowed) if (patch[k] !== undefined) u[k] = patch[k];
    if (patch.password) {
      u.password = hashPassword(String(patch.password));
      u.usesDefaultPw = KNOWN_DEFAULT_PASSWORDS.includes(String(patch.password));
    }
    this.save(); return { ...u, password: undefined };
  }
  deleteUser(id) { delete this.db.users[id]; this.save(); return true; }
  authenticate(email, password) {
    const u = this.findUserByEmail(email);
    if (!u || !u.active) return null;
    if (!verifyPassword(password, u.password)) return null;
    return { ...u, password: undefined };
  }

  // ---- Generic per-tenant collections ----
  _col(name, tenantId) { this.db[name][tenantId] = this.db[name][tenantId] || []; return this.db[name][tenantId]; }
  list(name, tenantId) { return this._col(name, tenantId); }
  /** Configured limit wins over the caller's legacy default. */
  capFor(name, fallback) {
    const r = (this.getSettings().retention) || {};
    const v = Number(r[name]);
    if (Number.isFinite(v) && v > 0) return v;
    return fallback || DEFAULT_RETENTION[name] || 2000;
  }

  auditPolicy() {
    const r = (this.getSettings().retention) || {};
    return ['cap', 'keep', 'archive'].includes(r.auditPolicy) ? r.auditPolicy : DEFAULT_RETENTION.auditPolicy;
  }

  push(name, tenantId, item, cap) {
    const arr = this._col(name, tenantId);
    arr.unshift(item);
    const limit = this.capFor(name, cap);

    if (name === 'audit') {
      const pol = this.auditPolicy();
      if (pol === 'keep') return item;                    // never trim the trail
      if (arr.length > limit) {
        const dropped = arr.splice(limit);
        if (pol === 'archive') this._archiveAudit(tenantId, dropped);
      }
      return item;
    }

    if (arr.length > limit) arr.length = limit;
    return item;
  }

  /** Append trimmed audit rows to disk so nothing is ever truly lost. */
  _archiveAudit(tenantId, entries) {
    if (!entries || !entries.length) return;
    try {
      const dir = path.join(path.dirname(this.file), 'audit-archive');
      fs.mkdirSync(dir, { recursive: true });
      const file = path.join(dir, (tenantId || 'global') + '.jsonl');
      fs.appendFileSync(file, entries.map((e) => JSON.stringify(e)).join('\n') + '\n');
    } catch (e) { console.error('[store] audit archive failed:', e.message); }
  }

  /** Per-collection usage, so "buffer full" is visible instead of invisible. */
  storageStats() {
    const names = ['alerts', 'incidents', 'correlations', 'audit', 'logs', 'executions', 'iocs', 'approvals', 'suppressions'];
    const out = { collections: [], file: { path: this.file, bytes: 0 }, archive: { bytes: 0, files: 0 }, auditPolicy: this.auditPolicy() };
    for (const n of names) {
      const perTenant = this.db[n] || {};
      let total = 0, atCap = [];
      const cap = this.capFor(n);
      for (const [tid, arr] of Object.entries(perTenant)) {
        const len = Array.isArray(arr) ? arr.length : 0;
        total += len;
        if (len >= cap) atCap.push(tid);
      }
      const capped = !(n === 'audit' && this.auditPolicy() === 'keep');
      out.collections.push({
        name: n, total, cap: capped ? cap : null,
        tenants: Object.keys(perTenant).length,
        full: capped ? atCap.length : 0,
        pct: capped && cap ? Math.min(100, Math.round((total / (cap * Math.max(1, Object.keys(perTenant).length))) * 100)) : null,
      });
    }
    try { out.file.bytes = fs.statSync(this.file).size; } catch (_) {}
    try {
      const dir = path.join(path.dirname(this.file), 'audit-archive');
      const files = fs.readdirSync(dir);
      out.archive.files = files.length;
      out.archive.bytes = files.reduce((a, f) => { try { return a + fs.statSync(path.join(dir, f)).size; } catch (_) { return a; } }, 0);
    } catch (_) {}
    return out;
  }

  /** Full snapshot for backup. */
  snapshot() {
    return {
      _meta: { app: 'mssp-soc-platform', createdAt: now(), version: 1,
               encrypted: true,
               tenants: Object.keys(this.db.tenants || {}).length,
               users: Object.keys(this.db.users || {}).length },
      // Downloaded backups leave the server, so their secrets are sealed too.
      db: secretbox.sealClone(this.db, this.secret),
    };
  }

  /**
   * Replace all data from a backup. Writes a safety copy of the CURRENT state
   * first — a restore must never be the thing that loses the data.
   */
  restore(payload) {
    const incoming = payload && payload.db ? payload.db : payload;
    if (!incoming || typeof incoming !== 'object') throw new Error('Berkas backup tidak valid');
    if (!incoming.users || !incoming.tenants) throw new Error('Backup tidak memuat users/tenants — ditolak');
    if (!Object.keys(incoming.users).length) throw new Error('Backup tidak memiliki user — ditolak agar Anda tidak terkunci');
    let safety = null;
    try {
      const dir = path.join(path.dirname(this.file), 'backups');
      fs.mkdirSync(dir, { recursive: true });
      safety = path.join(dir, 'pre-restore-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json');
      fs.writeFileSync(safety, JSON.stringify(this.snapshot()));
    } catch (e) { console.error('[store] safety copy failed:', e.message); }
    // A backup from this platform is sealed; open it back to plaintext in memory.
    secretbox.openInPlace(incoming, this.secret);
    this.db = incoming;
    this.save();
    return { ok: true, safetyCopy: safety,
             tenants: Object.keys(incoming.tenants).length, users: Object.keys(incoming.users).length };
  }

  /**
   * Append an entry to an incident's case history.
   *
   * `timeline` on an incident holds the correlated SIEM events; this is the
   * separate human/automation record — who did what, when — which is what a
   * customer asks for in a post-incident review.
   */
  caseEvent(tenantId, incidentId, actor, action, detail = {}) {
    const inc = this.find('incidents', tenantId, incidentId);
    if (!inc) return null;
    const entry = { at: now(), actor: actor || 'system', action, detail };
    const activity = [...(inc.activity || []), entry].slice(-200);
    const patch = { activity };
    // First human touch closes the "nobody has looked at this" gap.
    if (!inc.firstResponseAt && actor && actor !== 'system' && !String(actor).startsWith('ai-')) {
      patch.firstResponseAt = entry.at;
      patch.firstResponder = actor;
    }
    if (action === 'escalated') { patch.escalatedTo = detail.to || null; patch.escalatedAt = entry.at; }
    if (action === 'assigned') patch.assignedTo = detail.to || null;
    this.update('incidents', tenantId, incidentId, patch);
    return entry;
  }

  /** Self-service password change. Requires the current password. */
  changePassword(userId, current, next) {
    const u = this.db.users[userId];
    if (!u) return { error: 'user tidak ditemukan' };
    if (!verifyPassword(current, u.password)) return { error: 'Password saat ini salah' };
    const min = Number((this.getSettings().security || {}).minPasswordLength) || 10;
    if (!next || String(next).length < min) return { error: `Password baru minimal ${min} karakter` };
    if (verifyPassword(next, u.password)) return { error: 'Password baru harus berbeda dari yang lama' };
    u.password = hashPassword(String(next));
    u.usesDefaultPw = KNOWN_DEFAULT_PASSWORDS.includes(String(next));
    u.passwordChangedAt = now();
    u.mustChangePassword = false;
    this.save();
    return { ok: true };
  }

  /**
   * Which accounts still use a password published in the README.
   *
   * This reads a cached flag. It used to re-derive the answer by running scrypt
   * once per known password per user — 40 hashes for 10 users, ~1.2s of BLOCKING
   * CPU on every Settings load, which stalled the whole event loop for every
   * other request too. The flag is set when the password is set; never here.
   */
  defaultPasswordUsers() {
    return Object.values(this.db.users)
      .filter((u) => u.usesDefaultPw)
      .map((u) => ({ id: u.id, email: u.email, name: u.name, role: u.role }));
  }

  /** One-time backfill for stores created before the flag existed. */
  _migrateDefaultPwFlags() {
    const st = this.getSettings();
    if (st._pwFlagsV1) return;
    for (const u of Object.values(this.db.users)) {
      if (u.usesDefaultPw === undefined) {
        u.usesDefaultPw = KNOWN_DEFAULT_PASSWORDS.some((p) => verifyPassword(p, u.password));
      }
    }
    st._pwFlagsV1 = true;
    this.save();
  }
  find(name, tenantId, id) { return this._col(name, tenantId).find(x => x.id === id) || null; }
  update(name, tenantId, id, patch) {
    const x = this.find(name, tenantId, id); if (!x) return null;
    Object.assign(x, patch, { updatedAt: now() }); return x;
  }
  /** Remove one item from a collection. Returns true when something was removed. */
  remove(name, tenantId, id) {
    const arr = this._col(name, tenantId);
    const i = arr.findIndex((x) => x && x.id === id);
    if (i < 0) return false;
    arr.splice(i, 1);
    this.save();
    return true;
  }


  audit(tenantId, actor, action, detail = {}) {
    const entry = { id: uid('au_'), ts: now(), actor, action, detail, tenantId };
    this.push('audit', tenantId, entry, 5000);
    return entry;
  }

  seedPolicies(tenantId) {
    if ((this.db.policies[tenantId] || []).length) return;
    const { defaultPlaybooks } = require('./automation');
    defaultPlaybooks().forEach((p) => this.push('policies', tenantId, { id: uid('po_'), createdAt: now(), runs: 0, ...p }));
  }
  seedIocs(tenantId) {
    if ((this.db.iocs[tenantId] || []).length) return;
    const { defaultIocs } = require('./ioc');
    defaultIocs().forEach((i) => this.push('iocs', tenantId, { id: uid('ioc_'), addedAt: now(), status: 'active', hits: 0, lastHit: null, ...i }));
  }
}

module.exports = { Store, uid, now, hashPassword, verifyPassword, DEFAULT_RETENTION, KNOWN_DEFAULT_PASSWORDS };
