'use strict';
const { resolveGeo } = require('./geo');
const MITRE_U = require('./mitre');
/**
 * UTMStack client with THREE auth modes (login/JWT, internal key, api key).
 *
 * HTTP layer uses Node's native http/https modules (NOT global fetch) so that:
 *   - self-signed certs on on-prem UTMStack work (rejectUnauthorized toggle),
 *   - http->https redirects (301/302/307/308) are followed automatically.
 *
 * Docs: https://documentation.utmstack.com/v10/Getting%20started/api
 */
const http = require('http');
const https = require('https');
const { URL } = require('url');

const SEVERITY = { 1: 'low', 2: 'medium', 3: 'high', 4: 'critical' };
const STATUS = { 2: 'open', 3: 'in_review', 5: 'completed' };
const STATUS_CODE = { open: 2, in_review: 3, completed: 5 };

function utmConfigured(u) {
  if (!u || !u.baseUrl) return false;
  const mode = u.authMode || (u.apiKey ? 'apikey' : (u.internalKey ? 'internal' : (u.username ? 'login' : '')));
  if (mode === 'login') return Boolean(u.username && u.password);
  if (mode === 'internal') return Boolean(u.internalKey);
  if (mode === 'apikey') return Boolean(u.apiKey);
  return false;
}

/** Low-level request via http/https with redirect following + self-signed support. */
function httpRequest(method, urlStr, headers, body, { timeout = 12000, insecureTls = true, maxRedirects = 4 } = {}) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(urlStr); } catch (e) { return reject(new Error('bad URL: ' + urlStr)); }
    const mod = u.protocol === 'https:' ? https : http;
    const opts = {
      method, hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: (u.pathname || '/') + (u.search || ''),
      headers: { ...headers }, timeout,
    };
    if (u.protocol === 'https:') opts.rejectUnauthorized = !insecureTls;
    if (body != null) opts.headers['Content-Length'] = Buffer.byteLength(body);
    const req = mod.request(opts, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && maxRedirects > 0) {
        res.resume();
        const next = new URL(res.headers.location, urlStr).toString();
        // keep method+body for 307/308; for 301/302/303 also keep (http->https same API)
        return resolve(httpRequest(method, next, headers, body, { timeout, insecureTls, maxRedirects: maxRedirects - 1 }));
      }
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: data }));
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('request timeout'), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    if (body != null) req.write(body);
    req.end();
  });
}

class UTMStackClient {
  constructor(cfg = {}) {
    this.baseUrl = (cfg.baseUrl || '').replace(/\/+$/, '');
    this.authMode = cfg.authMode || (cfg.apiKey ? 'apikey' : (cfg.internalKey ? 'internal' : (cfg.username ? 'login' : 'apikey')));
    this.apiKey = cfg.apiKey || '';
    this.internalKey = cfg.internalKey || '';
    this.username = cfg.username || '';
    this.password = cfg.password || '';
    this.alertIndex = cfg.alertIndex || 'v11-alert-*';
    this.logIndex = cfg.logIndex || 'v11-log-*';
    this.insecureTls = cfg.insecureTls !== false;
    this._token = null;
    this._tokenExp = 0;
  }

  get configured() { return utmConfigured(this); }

  async _login() {
    const res = await httpRequest('POST', this.baseUrl + '/api/authenticate',
      { 'Content-Type': 'application/json', Accept: 'application/json' },
      JSON.stringify({ username: this.username, password: this.password, rememberMe: true }),
      { insecureTls: this.insecureTls, timeout: 12000 });
    const ok = res.status >= 200 && res.status < 300;
    if (!ok) { const e = new Error(`UTMStack login ${res.status}: ${String(res.text).replace(/\s+/g, ' ').slice(0, 160)}`); e.status = res.status; throw e; }
    let tok = '';
    try { const j = JSON.parse(res.text); tok = j.id_token || j.idToken || j.token || j.access_token || ''; } catch { tok = (res.text || '').trim(); }
    if (!tok && res.headers['authorization']) tok = String(res.headers['authorization']).replace(/^Bearer\s+/i, '');
    if (!tok) throw new Error('UTMStack login: no token in response body/headers');
    this._token = tok;
    this._tokenExp = decodeJwtExp(tok) || (Date.now() + 30 * 60_000);
    return tok;
  }
  async _bearer() {
    if (this._token && Date.now() < this._tokenExp - 60_000) return this._token;
    return this._login();
  }
  async _authHeaders() {
    if (this.authMode === 'apikey') return { 'Utm-Api-Key': this.apiKey };
    if (this.authMode === 'internal') return { 'Utm-Internal-Key': this.internalKey };
    return { Authorization: 'Bearer ' + (await this._bearer()) };
  }

  async _req(method, pathQ, body, { raw = false, timeout = 12000, _retry = true } = {}) {
    if (!this.baseUrl) throw new Error('UTMStack baseUrl not set');
    const headers = { 'Content-Type': 'application/json', Accept: 'application/json', ...(await this._authHeaders()) };
    const payload = body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined;
    const res = await httpRequest(method, this.baseUrl + pathQ, headers, payload, { timeout, insecureTls: this.insecureTls });
    const ok = res.status >= 200 && res.status < 300;
    const total = parseInt(res.headers['x-total-count'] || '-1', 10);
    if (res.status === 401 && this.authMode === 'login' && _retry) {
      this._token = null;
      return this._req(method, pathQ, body, { raw, timeout, _retry: false });
    }
    if (!ok) { const e = new Error(`UTMStack ${res.status} on ${method} ${pathQ}: ${String(res.text).replace(/\s+/g, ' ').slice(0, 200)}`); e.status = res.status; throw e; }
    if (raw) return { text: res.text, total, headers: res.headers };
    let json; try { json = res.text ? JSON.parse(res.text) : null; } catch { json = res.text; }
    return { json, total, headers: res.headers };
  }

  async ping() {
    try { const { text } = await this._req('GET', '/api/ping', undefined, { raw: true, timeout: 6000 }); return String(text).replace(/"/g, '').trim().toUpperCase() === 'OK'; }
    catch (e) { if (e.status === 404) return true; throw e; }
  }
  async countOpenAlerts() { const { json } = await this._req('GET', '/api/utm-alerts/count-open-alerts'); return parseInt(json, 10) || 0; }

  async search(indexPattern, filters = [], { page = 0, size = 25, top = 10000, sort = '@timestamp,desc' } = {}) {
    const qs = new URLSearchParams({ page, size, top, indexPattern, sort }).toString();
    const { json, total } = await this._req('POST', `/api/elasticsearch/search?${qs}`, filters);
    const items = Array.isArray(json) ? json : (json?.hits || json?.content || []);
    return { items, total };
  }
  async searchAlerts(filters = [], opts = {}) { const r = await this.search(this.alertIndex, filters, opts); return { items: r.items.map(normalizeAlert), total: r.total }; }
  async searchLogs(filters = [], opts = {}) {
    const r = await this.search(this.logIndex, filters, { size: opts.size || 50, sort: '@timestamp,desc' });
    return { items: r.items.map(normalizeUtmLog), total: r.total };
  }

  async setAlertStatus(alertIds, status, observation = '', addFalsePositiveTag = false) {
    const code = STATUS_CODE[status] || status;
    return this._req('POST', '/api/utm-alerts/status', { alertIds: [].concat(alertIds), status: code, statusObservation: observation, addFalsePositiveTag });
  }
  async addNote(alertId, note) { return this._req('POST', `/api/utm-alerts/notes?alertId=${encodeURIComponent(alertId)}`, JSON.stringify(note)); }
  async addTags(alertIds, tags, createRule = false) { return this._req('POST', '/api/utm-alerts/tags', { alertIds: [].concat(alertIds), tags, createRule }); }

  async diagnose() {
    const probes = [];
    const add = async (label, fn) => {
      const t0 = Date.now();
      try { const info = await fn(); probes.push({ label, ok: true, status: 200, ms: Date.now() - t0, info: String(info).slice(0, 40) }); }
      catch (e) { const cause = (e.cause && (e.cause.code || e.cause.message)) || e.code; probes.push({ label, ok: false, status: e.status || 0, ms: Date.now() - t0, error: (cause ? cause + ' — ' : '') + (e.message || '').replace(/\s+/g, ' ').slice(0, 90) }); }
    };
    if (this.authMode === 'login') await add('POST /api/authenticate (login)', async () => { await this._login(); return 'JWT acquired'; });
    await add('GET /api/account (whoami)', async () => { const { json } = await this._req('GET', '/api/account'); return (json && (json.login || json.email)) || 'ok'; });
    await add('GET /api/utm-alerts/count-open-alerts', async () => await this.countOpenAlerts());
    await add('POST /api/elasticsearch/search', async () => { const r = await this.search(this.alertIndex, [], { size: 1, top: 1 }); return r.total + ' alerts'; });
    return probes;
  }

  async health() {
    const out = { connected: false, authMode: this.authMode, openAlerts: 0, latencyMs: null, error: null };
    const t0 = Date.now();
    try {
      if (this.authMode === 'login') await this._bearer();
      try { out.openAlerts = await this.countOpenAlerts(); out.connected = true; }
      catch (_) { const r = await this.searchAlerts([], { size: 1, top: 1 }); out.connected = true; out.openAlerts = r.total > 0 ? r.total : 0; }
      out.latencyMs = Date.now() - t0;
    } catch (e) { out.error = e.message; out.latencyMs = Date.now() - t0; }
    return out;
  }
}

function normalizeUtmLog(a = {}) {
  const s = a._source || a.source || a;
  return { id: s.id || a._id, timestamp: s['@timestamp'] || s.timestamp || new Date().toISOString(),
    host: s['host.name'] || s.host || s.assetName || null,
    source: s['source.ip'] || s.sourceIp || s.source || null,
    user: s['user.name'] || s.userName || null,
    logSource: s.dataType || s.logType || s.dataSource || 'utmstack',
    severity: SEVERITY[s.severity] || 'low', severityCode: Number(s.severity) || 1,
    message: s.message || s.raw || s.logx || JSON.stringify(s).slice(0, 300), technique: null, raw: s };
}
function decodeJwtExp(tok) {
  try { const p = JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString('utf8')); return p.exp ? p.exp * 1000 : 0; } catch { return 0; }
}
function normalizeAlert(a = {}) {
  const src = a._source || a.source || a;
  return {
    id: src.id || a._id || a.id, name: src.name || src.alertName || 'Unnamed alert',
    timestamp: src['@timestamp'] || src.timestamp || src.time || new Date().toISOString(),
    severity: SEVERITY[src.severity] || (typeof src.severity === 'string' ? src.severity : 'medium'),
    severityCode: Number(src.severity) || 2, status: STATUS[src.status] || 'open', statusCode: Number(src.status) || 2,
    category: src.category || src.tactic || 'general',
    tactic: MITRE_U.normTactic(src.tactic), technique: MITRE_U.normTechnique(src.technique || src.techniqueId),
    ...resolveGeo(src, src.sourceIp || src.srcIp || src.source || null),
    source: src.source || src.sourceIp || src['source.ip'] || null, destination: src.destination || src.destinationIp || src['destination.ip'] || null,
    host: src.assetName || src.host || src['host.name'] || null, user: src.userName || src.user || src['user.name'] || null,
    tags: src.tags || [], notes: src.notes || '', raw: src,
  };
}

module.exports = { UTMStackClient, normalizeAlert, normalizeUtmLog, utmConfigured, httpRequest, SEVERITY, STATUS, STATUS_CODE };
