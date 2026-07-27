'use strict';
const { resolveGeo } = require('./geo');
const MITRE_N = require('./mitre');
/**
 * Multi-SIEM connector layer.
 * Unified interface (same as UTMStackClient): configured, health(), diagnose(),
 * searchAlerts(filters, opts) -> { items:[normalizedAlert], total }.
 *
 *  - WazuhConnector : Wazuh Indexer (OpenSearch :9200, wazuh-alerts-*) for alerts
 *                     + Wazuh API (manager :55000) for auth/manager/agents.
 *  - ELKConnector   : Elasticsearch (:9200) _search with Basic or ApiKey auth.
 *  - (UTMStack)     : handled by lib/utmstack.js (already conforms to the interface).
 *
 * Refs: https://documentation.wazuh.com/current/user-manual/api/reference.html
 *       https://documentation.wazuh.com/current/user-manual/indexer-api/
 */
const { httpRequest, UTMStackClient, utmConfigured } = require('./utmstack');

const basic = (u, p) => 'Basic ' + Buffer.from(`${u}:${p}`).toString('base64');
const LEVEL_SEV = (lvl) => (lvl >= 12 ? 'critical' : lvl >= 8 ? 'high' : lvl >= 4 ? 'medium' : 'low');
const SEV_CODE = { low: 1, medium: 2, high: 3, critical: 4 };

/** POST /{index}/_search on an ES/OpenSearch endpoint. */
async function esSearch(baseUrl, index, authHeader, body, insecureTls) {
  const url = baseUrl.replace(/\/+$/, '') + '/' + encodeURIComponent(index) + '/_search';
  const res = await httpRequest('POST', url, { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: authHeader }, JSON.stringify(body), { insecureTls, timeout: 12000 });
  if (res.status < 200 || res.status >= 300) { const e = new Error(`${res.status}: ${String(res.text).replace(/\s+/g, ' ').slice(0, 160)}`); e.status = res.status; throw e; }
  let j; try { j = JSON.parse(res.text); } catch { j = {}; }
  const hits = (j.hits && j.hits.hits) || [];
  const total = (j.hits && (typeof j.hits.total === 'object' ? j.hits.total.value : j.hits.total)) || hits.length;
  return { hits, total };
}

// ============================ WAZUH ============================
class WazuhConnector {
  constructor(cfg = {}) {
    this.type = 'wazuh';
    this.indexerUrl = (cfg.indexerUrl || '').replace(/\/+$/, '');
    this.indexerUser = cfg.indexerUser || '';
    this.indexerPass = cfg.indexerPass || '';
    this.apiUrl = (cfg.apiUrl || '').replace(/\/+$/, '');
    this.apiUser = cfg.apiUser || '';
    this.apiPass = cfg.apiPass || '';
    this.apiToken = cfg.apiToken || '';
    this.alertIndex = cfg.alertIndex || 'wazuh-alerts-*';
    this.logIndex = cfg.logIndex || 'wazuh-alerts-*';   // wazuh-archives-* if archiving is on
    this.insecureTls = cfg.insecureTls !== false;
  }
  static isConfigured(c = {}) { return Boolean(c.indexerUrl && c.indexerUser && c.indexerPass); }
  get configured() { return WazuhConnector.isConfigured(this); }

  async _apiToken() {
    if (this.apiToken) return this.apiToken;
    if (!this.apiUrl || !this.apiUser) throw new Error('Wazuh API not configured');
    const res = await httpRequest('POST', this.apiUrl + '/security/user/authenticate?raw=true',
      { Authorization: basic(this.apiUser, this.apiPass), Accept: 'application/json' }, undefined, { insecureTls: this.insecureTls, timeout: 10000 });
    if (res.status < 200 || res.status >= 300) { const e = new Error(`Wazuh API auth ${res.status}: ${String(res.text).slice(0, 120)}`); e.status = res.status; throw e; }
    let tok = (res.text || '').trim();
    if (tok.startsWith('{')) { try { tok = JSON.parse(tok).data.token; } catch (_) {} }
    if (!tok) throw new Error('Wazuh API: empty token');
    return tok;
  }

  async searchAlerts(_filters = [], opts = {}) {
    const size = opts.size || 25;
    const body = { size, query: { match_all: {} }, sort: [{ timestamp: { order: 'desc' } }] };
    let r;
    try { r = await esSearch(this.indexerUrl, this.alertIndex, basic(this.indexerUser, this.indexerPass), body, this.insecureTls); }
    catch (e) { if (e.status === 400) { delete body.sort; r = await esSearch(this.indexerUrl, this.alertIndex, basic(this.indexerUser, this.indexerPass), body, this.insecureTls); } else throw e; }
    return { items: r.hits.map(normalizeWazuh), total: r.total };
  }

  /** Raw log lines from the Wazuh indexer (full_log / message). */
  async searchLogs(_f = [], opts = {}) {
    const size = opts.size || 50;
    const body = { size, query: { match_all: {} }, sort: [{ timestamp: { order: 'desc' } }] };
    let r;
    try { r = await esSearch(this.indexerUrl, this.logIndex, basic(this.indexerUser, this.indexerPass), body, this.insecureTls); }
    catch (e) { if (e.status === 400) { delete body.sort; r = await esSearch(this.indexerUrl, this.logIndex, basic(this.indexerUser, this.indexerPass), body, this.insecureTls); } else throw e; }
    return { items: r.hits.map(normalizeWazuhLog), total: r.total };
  }

  async health() {
    const out = { connected: false, type: 'wazuh', openAlerts: 0, latencyMs: null, error: null, manager: null };
    const t0 = Date.now();
    try {
      const r = await this.searchAlerts([], { size: 1 });
      out.connected = true; out.openAlerts = r.total;
      if (this.apiUrl && this.apiUser) { try { const tok = await this._apiToken(); const info = await httpRequest('GET', this.apiUrl + '/manager/info', { Authorization: 'Bearer ' + tok, Accept: 'application/json' }, undefined, { insecureTls: this.insecureTls, timeout: 8000 }); if (info.status < 300) { try { out.manager = JSON.parse(info.text).data.affected_items[0].version; } catch (_) { out.manager = 'ok'; } } } catch (_) {} }
      out.latencyMs = Date.now() - t0;
    } catch (e) { out.error = e.message; out.latencyMs = Date.now() - t0; }
    return out;
  }

  async diagnose() {
    const probes = [];
    const add = async (label, fn) => { const t0 = Date.now(); try { const info = await fn(); probes.push({ label, ok: true, status: 200, ms: Date.now() - t0, info: String(info).slice(0, 40) }); } catch (e) { const c = (e.cause && (e.cause.code || e.cause.message)) || e.code; probes.push({ label, ok: false, status: e.status || 0, ms: Date.now() - t0, error: (c ? c + ' — ' : '') + (e.message || '').replace(/\s+/g, ' ').slice(0, 90) }); } };
    await add(`POST {indexer}/${this.alertIndex}/_search`, async () => { const r = await this.searchAlerts([], { size: 1 }); return r.total + ' alerts'; });
    if (this.apiUrl && this.apiUser) {
      await add('POST {api}/security/user/authenticate', async () => { await this._apiToken(); return 'JWT acquired'; });
      await add('GET {api}/manager/info', async () => { const tok = await this._apiToken(); const r = await httpRequest('GET', this.apiUrl + '/manager/info', { Authorization: 'Bearer ' + tok }, undefined, { insecureTls: this.insecureTls }); if (r.status >= 300) { const e = new Error(r.status + ''); e.status = r.status; throw e; } return 'manager ok'; });
    }
    return probes;
  }
  async setAlertStatus() { throw new Error('triage write-back not supported for Wazuh'); }
  async addNote() { throw new Error('not supported'); }
  async addTags() { throw new Error('not supported'); }
}

function normalizeWazuh(h = {}) {
  const s = h._source || h;
  const rule = s.rule || {};
  const level = Number(rule.level) || 0;
  const sev = LEVEL_SEV(level);
  const mitre = rule.mitre || {};
  return {
    id: h._id || s.id || (rule.id + '-' + (s.timestamp || '')),
    name: rule.description || 'Wazuh alert',
    timestamp: s.timestamp || s['@timestamp'] || new Date().toISOString(),
    severity: sev, severityCode: SEV_CODE[sev],
    status: 'open', statusCode: 2,
    category: (rule.groups && rule.groups[0]) || 'wazuh',
    tactic: MITRE_N.normTactic(mitre.tactic),
    technique: MITRE_N.normTechnique(mitre.id),
    ...resolveGeo(s, (s.data && (s.data.srcip || s.data.src_ip)) || null),
    source: (s.data && (s.data.srcip || s.data.src_ip)) || (s.agent && s.agent.ip) || null,
    destination: (s.data && s.data.dstip) || null,
    host: (s.agent && s.agent.name) || s.location || null,
    user: (s.data && (s.data.dstuser || s.data.srcuser)) || null,
    logSource: 'Wazuh', ruleId: rule.id, ruleLevel: level,
    tags: rule.groups || [], notes: '', raw: s,
  };
}

// ============================ ELK / Elasticsearch ============================
class ELKConnector {
  constructor(cfg = {}) {
    this.type = 'elk';
    this.esUrl = (cfg.esUrl || '').replace(/\/+$/, '');
    this.authMode = cfg.authMode || 'basic';   // basic | apikey
    this.username = cfg.username || '';
    this.password = cfg.password || '';
    this.apiKey = cfg.apiKey || '';
    this.alertIndex = cfg.alertIndex || '.alerts-security.alerts-*';
    this.logIndex = cfg.logIndex || 'filebeat-*';
    this.timeField = cfg.timeField || '@timestamp';
    this.insecureTls = cfg.insecureTls !== false;
  }
  static isConfigured(c = {}) {
    if (!c.esUrl) return false;
    const mode = c.authMode || 'basic';
    return mode === 'apikey' ? Boolean(c.apiKey) : Boolean(c.username && c.password);
  }
  get configured() { return ELKConnector.isConfigured(this); }
  _auth() { return this.authMode === 'apikey' ? 'ApiKey ' + this.apiKey : basic(this.username, this.password); }

  async searchAlerts(_filters = [], opts = {}) {
    const size = opts.size || 25;
    const body = { size, query: { match_all: {} }, sort: [{ [this.timeField]: { order: 'desc' } }] };
    let r;
    try { r = await esSearch(this.esUrl, this.alertIndex, this._auth(), body, this.insecureTls); }
    catch (e) { if (e.status === 400) { delete body.sort; r = await esSearch(this.esUrl, this.alertIndex, this._auth(), body, this.insecureTls); } else throw e; }
    return { items: r.hits.map(normalizeELK), total: r.total };
  }

  /** Raw log lines from Elasticsearch (message / event.original). */
  async searchLogs(_f = [], opts = {}) {
    const size = opts.size || 50;
    const idx = this.logIndex || this.alertIndex;
    const body = { size, query: { match_all: {} }, sort: [{ [this.timeField]: { order: 'desc' } }] };
    let r;
    try { r = await esSearch(this.esUrl, idx, this._auth(), body, this.insecureTls); }
    catch (e) { if (e.status === 400) { delete body.sort; r = await esSearch(this.esUrl, idx, this._auth(), body, this.insecureTls); } else throw e; }
    return { items: r.hits.map(normalizeELKLog), total: r.total };
  }

  async health() {
    const out = { connected: false, type: 'elk', openAlerts: 0, latencyMs: null, error: null, cluster: null };
    const t0 = Date.now();
    try {
      const root = await httpRequest('GET', this.esUrl + '/', { Authorization: this._auth(), Accept: 'application/json' }, undefined, { insecureTls: this.insecureTls, timeout: 8000 });
      if (root.status < 300) { try { out.cluster = JSON.parse(root.text).cluster_name; } catch (_) {} }
      const r = await this.searchAlerts([], { size: 1 });
      out.connected = true; out.openAlerts = r.total; out.latencyMs = Date.now() - t0;
    } catch (e) { out.error = e.message; out.latencyMs = Date.now() - t0; }
    return out;
  }

  async diagnose() {
    const probes = [];
    const add = async (label, fn) => { const t0 = Date.now(); try { const info = await fn(); probes.push({ label, ok: true, status: 200, ms: Date.now() - t0, info: String(info).slice(0, 40) }); } catch (e) { const c = (e.cause && (e.cause.code || e.cause.message)) || e.code; probes.push({ label, ok: false, status: e.status || 0, ms: Date.now() - t0, error: (c ? c + ' — ' : '') + (e.message || '').replace(/\s+/g, ' ').slice(0, 90) }); } };
    await add('GET {es}/ (cluster)', async () => { const r = await httpRequest('GET', this.esUrl + '/', { Authorization: this._auth() }, undefined, { insecureTls: this.insecureTls }); if (r.status >= 300) { const e = new Error(r.status + ''); e.status = r.status; throw e; } try { return JSON.parse(r.text).cluster_name || 'ok'; } catch { return 'ok'; } });
    await add(`POST {es}/${this.alertIndex}/_search`, async () => { const r = await this.searchAlerts([], { size: 1 }); return r.total + ' docs'; });
    return probes;
  }
  async setAlertStatus() { throw new Error('triage write-back not supported for ELK'); }
  async addNote() { throw new Error('not supported'); }
  async addTags() { throw new Error('not supported'); }
}

function normalizeELK(h = {}) {
  const s = h._source || h;
  const kb = s.kibana || {};
  const alert = (kb.alert) || {};
  const sevStr = (alert.severity || (s.event && s.event.severity) || '').toString().toLowerCase();
  let sev = ['low', 'medium', 'high', 'critical'].includes(sevStr) ? sevStr
    : (Number(s.event && s.event.severity) >= 73 ? 'critical' : Number(s.event && s.event.severity) >= 47 ? 'high' : Number(s.event && s.event.severity) >= 22 ? 'medium' : 'low');
  const threat = s.threat || {};
  const tech = threat.technique || (Array.isArray(threat) && threat[0] && threat[0].technique);
  return {
    id: h._id || s.id,
    name: (alert.rule && alert.rule.name) || (s.rule && s.rule.name) || (s.event && s.event.action) || s.message || 'ELK event',
    timestamp: s['@timestamp'] || s.timestamp || new Date().toISOString(),
    severity: sev, severityCode: SEV_CODE[sev], status: 'open', statusCode: 2,
    category: (s.event && (Array.isArray(s.event.category) ? s.event.category[0] : s.event.category)) || 'elastic',
    tactic: MITRE_N.normTactic(threat.tactic && (Array.isArray(threat.tactic) ? threat.tactic[0].name : threat.tactic.name)),
    technique: MITRE_N.normTechnique(tech && (Array.isArray(tech) ? tech[0].id : tech.id)),
    ...resolveGeo(s, (s.source && s.source.ip) || null),
    source: (s.source && s.source.ip) || null, destination: (s.destination && s.destination.ip) || null,
    host: (s.host && s.host.name) || (s.agent && s.agent.name) || null,
    user: (s.user && s.user.name) || null,
    logSource: 'Elasticsearch', tags: s.tags || [], notes: '', raw: s,
  };
}

function normalizeWazuhLog(h = {}) {
  const s = h._source || h; const rule = s.rule || {};
  const lvl = Number(rule.level) || 0;
  return { id: h._id || String(s.timestamp), timestamp: s.timestamp || s['@timestamp'] || new Date().toISOString(),
    host: (s.agent && s.agent.name) || s.manager && s.manager.name || null,
    source: (s.data && (s.data.srcip || s.data.src_ip)) || (s.agent && s.agent.ip) || null,
    user: (s.data && (s.data.dstuser || s.data.srcuser)) || null,
    logSource: s.location || (s.decoder && s.decoder.name) || 'wazuh',
    severity: lvl >= 12 ? 'critical' : lvl >= 8 ? 'high' : lvl >= 4 ? 'medium' : 'low',
    severityCode: lvl >= 12 ? 4 : lvl >= 8 ? 3 : lvl >= 4 ? 2 : 1,
    message: s.full_log || s.message || rule.description || '(no message)',
    technique: (rule.mitre && (Array.isArray(rule.mitre.id) ? rule.mitre.id[0] : rule.mitre.id)) || null, raw: s };
}
function normalizeELKLog(h = {}) {
  const s = h._source || h;
  const sev = String((s.log && s.log.level) || (s.event && s.event.severity) || '').toLowerCase();
  const sname = ['low','medium','high','critical'].includes(sev) ? sev
    : /err|crit|fatal/.test(sev) ? 'high' : /warn/.test(sev) ? 'medium' : 'low';
  return { id: h._id, timestamp: s['@timestamp'] || s.timestamp || new Date().toISOString(),
    host: (s.host && s.host.name) || (s.agent && s.agent.name) || null,
    source: (s.source && s.source.ip) || null, user: (s.user && s.user.name) || null,
    logSource: (s.event && s.event.dataset) || (s.service && s.service.type) || (s.agent && s.agent.type) || 'elastic',
    severity: sname, severityCode: { low: 1, medium: 2, high: 3, critical: 4 }[sname],
    message: s.message || (s.event && s.event.original) || '(no message)', technique: null, raw: s };
}

// ============================ FACTORY ============================
function createConnector(tenant) {
  const type = tenant.connectorType || 'utmstack';
  if (type === 'wazuh') return new WazuhConnector(tenant.wazuh || {});
  if (type === 'elk') return new ELKConnector(tenant.elk || {});
  return new UTMStackClient({ ...(tenant.utmstack || {}) });
}
function connectorConfigured(tenant) {
  const type = tenant.connectorType || 'utmstack';
  if (type === 'wazuh') return WazuhConnector.isConfigured(tenant.wazuh || {});
  if (type === 'elk') return ELKConnector.isConfigured(tenant.elk || {});
  return utmConfigured(tenant.utmstack || {});
}
/** Build a connector from a type + raw config (for test-connection with overrides). */
function connectorFrom(type, cfg) {
  if (type === 'wazuh') return new WazuhConnector(cfg || {});
  if (type === 'elk') return new ELKConnector(cfg || {});
  return new UTMStackClient({ ...(cfg || {}) });
}

module.exports = { WazuhConnector, ELKConnector, createConnector, connectorConfigured, connectorFrom, normalizeWazuh, normalizeELK };
