'use strict';
/**
 * Global threat feed aggregator — the data behind "Global Threat Map".
 *
 * WHAT THIS IS: live aggregation of PUBLIC threat-intelligence feeds, so the
 * map shows real, current, worldwide attack infrastructure.
 *
 * WHAT THIS IS NOT: it is not the customer's own telemetry, and it is not a
 * vendor sensor network. FortiGuard and Check Point render their own private
 * sensor data and publish no API for it, so this cannot and does not claim to
 * reproduce them. Everything here is attributed to the feed it came from, and
 * the UI keeps this strictly separate from customer alerts.
 *
 * Feeds used (free, no API key, redistributable for defensive use):
 *   · abuse.ch Feodo Tracker  — botnet C2 servers: IP, country, malware family, port
 *   · abuse.ch URLhaus        — malware distribution URLs: threat type + malware tags
 *   · SANS ISC DShield        — top attacked ports (optional; needs a descriptive UA)
 *
 * We cache aggressively and never hammer these volunteer-run services.
 */
const { httpRequest } = require('./utmstack');
const { iso2 } = require('./geo');

const UA = 'MSSP-SOC-AI-Platform/2.7 (SOC threat map; defensive use)';
const DEFAULT_TTL_MS = 15 * 60 * 1000;   // be polite to free services

const SOURCES = {
  feodo: {
    id: 'feodo', label: 'abuse.ch Feodo Tracker', kind: 'botnet_c2',
    url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.json',
    link: 'https://feodotracker.abuse.ch/',
    geo: true,
  },
  urlhaus: {
    id: 'urlhaus', label: 'abuse.ch URLhaus', kind: 'malware_url',
    url: 'https://urlhaus.abuse.ch/downloads/json_recent/',
    link: 'https://urlhaus.abuse.ch/',
    geo: false,
  },
  dshield: {
    id: 'dshield', label: 'SANS ISC DShield', kind: 'scanning',
    url: 'https://isc.sans.edu/api/topports/records/10?json',
    link: 'https://isc.sans.edu/',
    geo: false, optional: true,
  },
};

function getJson(url, timeout = 15000) {
  return httpRequest('GET', url, { Accept: 'application/json', 'User-Agent': UA }, undefined, { timeout })
    .then((r) => {
      if (r.status >= 300) { const e = new Error('HTTP ' + r.status); e.status = r.status; throw e; }
      const text = (r.text || '').trim();
      if (!text) throw new Error('respons kosong');
      try { return JSON.parse(text); } catch (_) { throw new Error('bukan JSON valid'); }
    });
}

/* ------------------------------------------------------------ parsers */
/** Feodo: array of C2 servers. The only feed that carries a country. */
function parseFeodo(data) {
  if (!Array.isArray(data)) return [];
  return data.map((d) => ({
    ip: d.ip_address || null,
    country: iso2(d.country),
    malware: d.malware || 'unknown',
    port: d.port || null,
    status: d.status || null,
    asName: d.as_name || null,
    firstSeen: d.first_seen || null,
    lastOnline: d.last_online || null,
    kind: 'botnet_c2',
  })).filter((x) => x.ip);
}

/** URLhaus: object keyed by id, each value an array with one entry. */
function parseUrlhaus(data) {
  if (!data || typeof data !== 'object') return [];
  const out = [];
  for (const key of Object.keys(data)) {
    const e = Array.isArray(data[key]) ? data[key][0] : data[key];
    if (!e || !e.url) continue;
    const tags = Array.isArray(e.tags) ? e.tags : [];
    // tags mix malware names with file/arch markers; keep the name-like ones
    const family = tags.find((t) => /^[A-Z]/.test(String(t)) && !/^\d/.test(String(t))) || null;
    let host = null;
    try { host = new URL(e.url).hostname; } catch (_) {}
    out.push({
      url: e.url, host,
      malware: family || (e.threat || 'malware').replace(/_/g, ' '),
      threat: e.threat || 'malware',
      status: e.url_status || null,
      addedAt: e.dateadded || null,
      kind: 'malware_url',
      country: null,
    });
  }
  return out;
}

/** DShield: top attacked ports. No geo, but answers "attacked how". */
function parseDshield(data) {
  const arr = Array.isArray(data) ? data : (data && data.topports) || [];
  return arr.map((d) => {
    const p = d.topports || d;
    return {
      port: Number(p.targetport || p.port) || null,
      records: Number(p.records || p.reports || 0) || 0,
      targets: Number(p.targets || 0) || 0,
      kind: 'scanning', country: null,
      malware: 'Port ' + (p.targetport || p.port) + ' scanning',
    };
  }).filter((x) => x.port);
}

const PARSERS = { feodo: parseFeodo, urlhaus: parseUrlhaus, dshield: parseDshield };

/* --------------------------------------------------------- aggregation */
const PORT_SERVICE = {
  22: 'SSH', 23: 'Telnet', 25: 'SMTP', 80: 'HTTP', 443: 'HTTPS', 445: 'SMB',
  1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC',
  6379: 'Redis', 8080: 'HTTP-alt', 8443: 'HTTPS-alt', 9200: 'Elasticsearch',
};

function aggregate(items, limitRecent = 40) {
  const byCountry = {};
  const byMalware = {};
  const byKind = {};
  const byPort = {};

  for (const it of items) {
    if (it.country) byCountry[it.country] = (byCountry[it.country] || 0) + 1;
    const m = it.malware || 'unknown';
    if (!byMalware[m]) byMalware[m] = { name: m, count: 0, kind: it.kind, countries: new Set(), ports: new Set() };
    byMalware[m].count++;
    if (it.country) byMalware[m].countries.add(it.country);
    if (it.port) byMalware[m].ports.add(it.port);
    byKind[it.kind] = (byKind[it.kind] || 0) + 1;
    if (it.port) byPort[it.port] = (byPort[it.port] || 0) + 1;
  }

  const attacks = Object.values(byMalware)
    .map((a) => ({
      name: a.name, count: a.count, kind: a.kind,
      countries: [...a.countries].slice(0, 6),
      ports: [...a.ports].slice(0, 4),
      services: [...a.ports].map((p) => PORT_SERVICE[p]).filter(Boolean).slice(0, 3),
    }))
    .sort((x, y) => y.count - x.count).slice(0, 20);

  const topPorts = Object.entries(byPort)
    .map(([p, c]) => ({ port: Number(p), count: c, service: PORT_SERVICE[p] || null }))
    .sort((a, b) => b.count - a.count).slice(0, 10);

  // Live ticker: prefer things currently online, newest first.
  const recent = items
    .filter((i) => i.ip || i.host)
    .sort((a, b) => {
      const on = (x) => (x.status === 'online' ? 1 : 0);
      if (on(b) !== on(a)) return on(b) - on(a);
      return String(b.lastOnline || b.addedAt || '').localeCompare(String(a.lastOnline || a.addedAt || ''));
    })
    .slice(0, limitRecent)
    .map((i) => ({
      target: i.ip || i.host, country: i.country, malware: i.malware,
      port: i.port || null, status: i.status || null, kind: i.kind,
      at: i.lastOnline || i.addedAt || i.firstSeen || null,
    }));

  return { byCountry, attacks, topPorts, byKind, recent, total: items.length };
}

/* ------------------------------------------------------------- engine */
class ThreatFeed {
  constructor(opts = {}) {
    this.ttl = opts.ttlMs || DEFAULT_TTL_MS;
    this.enabled = opts.enabled !== false;
    this.sources = opts.sources || ['feodo', 'urlhaus'];
    this.cache = null;
    this.fetchedAt = 0;
    this.inflight = null;
    this.urlOverrides = opts.urlOverrides || {};   // tests point these at a local mock
  }

  configure(patch = {}) {
    if (patch.enabled !== undefined) this.enabled = !!patch.enabled;
    if (Array.isArray(patch.sources) && patch.sources.length) {
      this.sources = patch.sources.filter((s) => SOURCES[s]);
    }
    if (patch.ttlMs) this.ttl = Math.max(60000, Number(patch.ttlMs) || this.ttl);
    return this.settings();
  }

  settings() {
    return {
      enabled: this.enabled, sources: this.sources, ttlMs: this.ttl,
      catalog: Object.values(SOURCES).map((s) => ({ id: s.id, label: s.label, kind: s.kind, link: s.link, geo: !!s.geo })),
    };
  }

  fresh() { return this.cache && (Date.now() - this.fetchedAt) < this.ttl; }

  /** Returns cached data unless stale. Never throws — a dead feed degrades. */
  async get(force = false) {
    if (!this.enabled) {
      return { enabled: false, byCountry: {}, attacks: [], topPorts: [], recent: [], total: 0,
        sources: [], fetchedAt: null, note: 'Feed ancaman global dimatikan di Settings.' };
    }
    if (!force && this.fresh()) return this.cache;
    if (this.inflight) return this.inflight;
    this.inflight = this._refresh().finally(() => { this.inflight = null; });
    return this.inflight;
  }

  async _refresh() {
    const meta = [];
    let items = [];
    for (const id of this.sources) {
      const src = SOURCES[id];
      if (!src) continue;
      const t0 = Date.now();
      try {
        const raw = await getJson(this.urlOverrides[id] || src.url);
        const parsed = (PARSERS[id] || (() => []))(raw);
        items = items.concat(parsed);
        meta.push({ id, label: src.label, link: src.link, ok: true, items: parsed.length, ms: Date.now() - t0, error: null });
      } catch (e) {
        meta.push({ id, label: src.label, link: src.link, ok: false, items: 0, ms: Date.now() - t0,
          error: (e.message || String(e)).slice(0, 120) });
      }
    }

    const agg = aggregate(items);
    const anyOk = meta.some((m) => m.ok);
    const out = {
      enabled: true, ...agg, sources: meta, fetchedAt: new Date().toISOString(),
      note: anyOk ? null : 'Semua feed gagal dihubungi — server ini mungkin tidak punya akses internet keluar.',
    };
    // Keep the previous good snapshot rather than blanking the map on a blip.
    if (!anyOk && this.cache) {
      return { ...this.cache, sources: meta, stale: true,
        note: 'Feed tidak dapat dihubungi; menampilkan data terakhir yang berhasil diambil.' };
    }
    this.cache = out;
    this.fetchedAt = Date.now();
    return out;
  }
}

module.exports = { ThreatFeed, SOURCES, aggregate, parseFeodo, parseUrlhaus, parseDshield, PORT_SERVICE };
