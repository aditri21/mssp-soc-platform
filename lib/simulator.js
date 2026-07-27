'use strict';
/**
 * Realtime telemetry simulator.
 * When a tenant has no live UTMStack API key, this produces a believable stream
 * of security events + alerts so the whole platform (charts, correlation,
 * triage, AI) is fully demonstrable offline. Shapes match normalizeAlert().
 *
 * It emits two kinds of traffic:
 *  - background noise (single random events), and
 *  - "campaigns": ordered multi-stage attack sequences on a single host/user
 *    that reliably trigger the correlation rules (kill-chain, brute force, etc.).
 */
const { uid, now } = require('./store');
const { connectorConfigured } = require('./connectors');

const rnd = (a) => a[Math.floor(Math.random() * a.length)];
const int = (min, max) => Math.floor(Math.random() * (max - min + 1)) + min;
const ip = () => `${int(1, 223)}.${int(0, 255)}.${int(0, 255)}.${int(1, 254)}`;
const chance = (p) => Math.random() < p;

const HOSTS = ['WIN-DC01', 'WIN-SQL02', 'srv-web-03', 'srv-app-07', 'jumpbox-01', 'k8s-node-11', 'fw-edge-01', 'vpn-gw-02', 'macbook-ceo', 'laptop-fin-14'];
const USERS = ['administrator', 'svc_backup', 'j.smith', 'dewi.p', 'root', 'system', 'a.wijaya', 'guest', 'sql_admin', 'okta_sync'];
const SOURCES = ['Windows Event Log', 'Linux Auditd', 'Palo Alto FW', 'Fortinet', 'AWS CloudTrail', 'O365', 'Suricata IDS', 'Sysmon', 'UTMStack Agent'];
const GEOS = ['RU', 'CN', 'US', 'ID', 'NL', 'BR', 'IR', 'KP', 'SG', 'DE'];

const CATALOG = [
  { name: 'Multiple failed authentication attempts', category: 'brute_force', tech: 'T1110', tactic: 'TA0006', sev: 3, w: 14 },
  { name: 'Successful login after brute force', category: 'brute_force', tech: 'T1078', tactic: 'TA0001', sev: 4, w: 4 },
  { name: 'Suspicious PowerShell encoded command', category: 'execution', tech: 'T1059.001', tactic: 'TA0002', sev: 3, w: 9 },
  { name: 'Malicious document macro execution', category: 'phishing', tech: 'T1566', tactic: 'TA0001', sev: 3, w: 7 },
  { name: 'Ransomware file-encryption behavior', category: 'ransomware', tech: 'T1486', tactic: 'TA0040', sev: 4, w: 2 },
  { name: 'Credential dumping (LSASS access)', category: 'credential_access', tech: 'T1003', tactic: 'TA0006', sev: 4, w: 3 },
  { name: 'Lateral movement via RDP', category: 'lateral', tech: 'T1021.001', tactic: 'TA0008', sev: 3, w: 6 },
  { name: 'Outbound C2 beacon detected', category: 'c2', tech: 'T1071', tactic: 'TA0011', sev: 4, w: 4 },
  { name: 'Data exfiltration over HTTPS', category: 'exfiltration', tech: 'T1041', tactic: 'TA0010', sev: 4, w: 3 },
  { name: 'Port scan from external host', category: 'recon', tech: 'T1595', tactic: 'TA0043', sev: 2, w: 12 },
  { name: 'New scheduled task created', category: 'persistence', tech: 'T1053', tactic: 'TA0003', sev: 2, w: 8 },
  { name: 'Defense evasion: security tooling disabled', category: 'evasion', tech: 'T1562', tactic: 'TA0005', sev: 3, w: 5 },
  { name: 'Privilege escalation exploit attempt', category: 'priv_esc', tech: 'T1068', tactic: 'TA0004', sev: 3, w: 5 },
  { name: 'Network service discovery sweep', category: 'discovery', tech: 'T1046', tactic: 'TA0007', sev: 2, w: 9 },
  { name: 'Anomalous data archive created', category: 'collection', tech: 'T1560', tactic: 'TA0009', sev: 2, w: 6 },
];
const WEIGHTED = CATALOG.flatMap((c) => Array(c.w).fill(c));
const SEV_NAME = { 1: 'low', 2: 'medium', 3: 'high', 4: 'critical' };
const find = (cat, tech) => CATALOG.find((c) => c.category === cat && (!tech || c.tech === tech)) || CATALOG.find((c) => c.category === cat);

// Ordered attack "playbooks" - each produces a correlated multi-stage incident.
const PLAYBOOKS = [
  { id: 'ransomware-intrusion', steps: [['phishing', 'T1566'], ['execution', 'T1059.001'], ['credential_access', 'T1003'], ['lateral', 'T1021.001'], ['ransomware', 'T1486']] },
  { id: 'account-takeover', steps: [['brute_force', 'T1110'], ['brute_force', 'T1110'], ['brute_force', 'T1110'], ['brute_force', 'T1110'], ['brute_force', 'T1078']] },
  { id: 'data-theft', steps: [['recon', 'T1595'], ['discovery', 'T1046'], ['collection', 'T1560'], ['exfiltration', 'T1041']] },
  { id: 'hands-on-keyboard', steps: [['execution', 'T1059.001'], ['priv_esc', 'T1068'], ['evasion', 'T1562'], ['persistence', 'T1053'], ['c2', 'T1071']] },
];

function baseEvent(tenant, c, over = {}) {
  return {
    id: uid('ev_'), tenantId: tenant.id, timestamp: now(),
    name: c.name, category: c.category, severity: SEV_NAME[c.sev], severityCode: c.sev,
    technique: c.tech, tactic: c.tactic, source: over.source || (chance(0.6) ? ip() : `${rnd(GEOS)}-${ip()}`),
    destination: ip(), host: over.host || rnd(HOSTS), user: over.user || rnd(USERS),
    logSource: rnd(SOURCES), geo: rnd(GEOS), status: 'open', statusCode: 2,
    tags: chance(0.15) ? ['auto'] : [], isAlert: c.sev >= 3 ? chance(0.7) : chance(0.12),
    ...over,
  };
}
function makeEvent(tenant) { return baseEvent(tenant, rnd(WEIGHTED)); }

// Returns an ordered list of events for one attack campaign on a fixed entity.
function makeCampaign(tenant, atMs = Date.now()) {
  const pb = rnd(PLAYBOOKS);
  const host = rnd(HOSTS), user = rnd(USERS), source = `${rnd(['RU', 'CN', 'IR', 'KP'])}-${ip()}`;
  return pb.steps.map((s, i) => {
    const c = find(s[0], s[1]);
    const ev = baseEvent(tenant, c, { host, user, source, isAlert: c.sev >= 3 });
    ev.timestamp = new Date(atMs + i * int(8000, 45000)).toISOString();
    ev.campaign = pb.id;
    return ev;
  });
}

class Simulator {
  constructor(store, { eps = 6 } = {}) {
    this.store = store; this.eps = eps; this.timer = null;
    this.handlers = { event: [], alert: [] };
  }
  get running() { return !!this.timer; }
  on(type, fn) { (this.handlers[type] = this.handlers[type] || []).push(fn); return this; }
  _emit(type, payload) { (this.handlers[type] || []).forEach((f) => { try { f(payload); } catch (e) { console.error(e); } }); }

  _dispatch(t, ev) {
    this.store.push('correlations', t.id, ev, 800);
    this._emit('event', ev);
    if (ev.isAlert) {
      const alert = {
        id: uid('al_'), tenantId: t.id, name: ev.name, timestamp: ev.timestamp,
        severity: ev.severity, severityCode: ev.severityCode, status: 'open', statusCode: 2,
        category: ev.category, technique: ev.technique, tactic: ev.tactic,
        source: ev.source, destination: ev.destination, host: ev.host, user: ev.user,
        logSource: ev.logSource, geo: ev.geo, tags: ev.tags, notes: '', assignedTo: null, aiScore: int(30, 98),
      };
      this.store.push('alerts', t.id, alert, 1200);
      this._emit('alert', alert);
    }
  }

  tick() {
    const sims = this.store.listTenants().filter((t) => t.status === 'active' && !connectorConfigured(t));
    if (!sims.length) return;
    const t = rnd(sims);
    if (chance(0.07)) { makeCampaign(t).forEach((ev) => this._dispatch(t, ev)); }
    else { this._dispatch(t, makeEvent(t)); }
  }

  start() {
    if (this.timer) return;
    const intervalMs = Math.max(120, Math.round(1000 / Math.max(1, this.eps)));
    this.timer = setInterval(() => this.tick(), intervalMs);
    console.log(`[simulator] started at ~${this.eps} eps (${intervalMs}ms)`);
  }
  stop() { if (this.timer) clearInterval(this.timer); this.timer = null; }

  /**
   * Backfill recent history so charts + investigations are populated on boot.
   * onEvent(ev) (optional) lets the caller run each event through the
   * correlation engine to materialize historical incidents.
   */
  backfill(tenantId, count = 140, onEvent) {
    const t = this.store.getTenant(tenantId); if (!t) return;
    const base = Date.now();
    const events = [];
    for (let i = count; i > 0; i--) events.push(makeEvent(t)); // noise, chronological later
    // sprinkle 3-5 campaigns across the window
    for (let k = 0; k < int(3, 5); k++) events.push(...makeCampaign(t, base - int(1, 20) * 3600_000));
    // assign timestamps to noise + sort all chronologically
    let noiseIdx = 0;
    events.forEach((ev) => { if (!ev.campaign) { ev.timestamp = new Date(base - (count - noiseIdx++) * int(20000, 90000)).toISOString(); } });
    events.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
    for (const ev of events) {
      this.store.push('correlations', tenantId, ev, 800);
      if (ev.isAlert) {
        this.store.push('alerts', tenantId, {
          id: uid('al_'), tenantId, name: ev.name, timestamp: ev.timestamp,
          severity: ev.severity, severityCode: ev.severityCode,
          status: rnd(['open', 'open', 'open', 'in_review', 'completed']), statusCode: 2,
          category: ev.category, technique: ev.technique, tactic: ev.tactic,
          source: ev.source, destination: ev.destination, host: ev.host, user: ev.user,
          logSource: ev.logSource, geo: ev.geo, tags: ev.tags, notes: '', assignedTo: null, aiScore: int(30, 98),
        }, 1200);
      }
      if (onEvent) onEvent(ev);
    }
  }
}

module.exports = { Simulator, makeEvent, makeCampaign, CATALOG, PLAYBOOKS };
