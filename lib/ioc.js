'use strict';
/**
 * IOC detection engine.
 *
 * Matches every incoming alert against the tenant's ACTIVE indicators and
 * enriches the alert when a known-bad indicator is seen:
 *   · tags it `ioc-match`
 *   · raises severity for high-confidence indicators
 *   · appends an analyst note naming the indicator and its source feed
 *   · increments the indicator's hit counter (so the feed shows what is live)
 *
 * A confirmed IOC hit is never suppressed by a noise rule — see server.js.
 */
const { now } = require('./store');

/** Which alert fields are meaningful for each indicator type. */
const IOC_FIELDS = {
  ip: ['source', 'destination'],
  domain: ['source', 'destination', 'name'],
  url: ['name', 'source', 'destination'],
  sha256: ['hash', 'fileHash', 'name'],
  md5: ['hash', 'fileHash', 'name'],
  hash: ['hash', 'fileHash', 'name'],
  host: ['host'],
  user: ['user'],
};
const DEFAULT_FIELDS = ['source', 'destination', 'host', 'user', 'name'];
const SEV_ORDER = ['low', 'medium', 'high', 'critical'];
const SEV_CODE = { low: 1, medium: 2, high: 3, critical: 4 };
const norm = (v) => String(v == null ? '' : v).trim().toLowerCase();

/** All indicator hits for one alert/event. */
function matchIocs(item, iocs) {
  const hits = [];
  for (const ioc of iocs || []) {
    if (ioc.status && ioc.status !== 'active') continue;
    const want = norm(ioc.value);
    if (want.length < 4) continue;                       // too short → false positives
    const fields = IOC_FIELDS[norm(ioc.type)] || DEFAULT_FIELDS;
    for (const f of fields) {
      const got = norm(item[f]);
      if (!got) continue;
      if (got === want || got.includes(want)) { hits.push({ ioc, field: f, value: item[f] }); break; }
    }
  }
  return hits;
}

/** Raise severity one level (high-confidence indicators only). */
function raiseSeverity(sev) {
  const i = SEV_ORDER.indexOf(sev);
  const next = SEV_ORDER[Math.min(SEV_ORDER.length - 1, (i < 0 ? 1 : i) + 1)];
  return { severity: next, severityCode: SEV_CODE[next] };
}

/**
 * Apply IOC enrichment to a stored alert. Returns the hit list ([] if none).
 * store.update is used so the change is persisted and visible in triage.
 */
function applyIocMatches(store, tenant, alert) {
  const iocs = store.list('iocs', tenant.id);
  if (!iocs.length) return [];
  const hits = matchIocs(alert, iocs);
  if (!hits.length) return [];

  const best = hits.reduce((a, b) => ((b.ioc.confidence || 0) > (a.ioc.confidence || 0) ? b : a));
  const escalate = (best.ioc.confidence || 0) >= 80 && alert.severity !== 'critical';
  const patch = {
    tags: [...new Set([...(alert.tags || []), 'ioc-match'])],
    iocMatches: hits.map((h) => ({ id: h.ioc.id, type: h.ioc.type, value: h.ioc.value, threat: h.ioc.threat,
      confidence: h.ioc.confidence, source: h.ioc.source, field: h.field, at: now() })),
    notes: (alert.notes ? alert.notes + '\n' : '') +
      `[${now()}] IOC match: ${best.ioc.type} ${best.ioc.value} (${best.ioc.threat || 'known bad'}, ` +
      `confidence ${best.ioc.confidence || '?'}%, feed ${best.ioc.source || 'internal'}) seen in field "${best.field}"`,
  };
  if (escalate) Object.assign(patch, raiseSeverity(alert.severity), { iocEscalated: true });
  store.update('alerts', tenant.id, alert.id, patch);

  hits.forEach((h) => store.update('iocs', tenant.id, h.ioc.id, {
    hits: (h.ioc.hits || 0) + 1, lastHit: now(), lastField: h.field,
  }));
  store.audit(tenant.id, 'ioc-engine', 'ioc.match', {
    alertId: alert.id, indicator: best.ioc.value, type: best.ioc.type, field: best.field, escalated: escalate,
  });
  return hits;
}

/** Indicators seeded for every new tenant (public, well-known feeds). */
function defaultIocs() {
  return [
    { type: 'ip', value: '185.220.101.47', threat: 'Tor exit node / C2 relay', confidence: 82, source: 'AbuseCH' },
    { type: 'ip', value: '45.155.205.233', threat: 'Brute-force botnet', confidence: 76, source: 'GreyNoise' },
    { type: 'domain', value: 'update-secure-login.co', threat: 'Credential phishing', confidence: 91, source: 'OpenPhish' },
    { type: 'sha256', value: 'e3b0c44298fc1c149afbf4c8996fb924', threat: 'Cobalt Strike beacon', confidence: 88, source: 'MalwareBazaar' },
    { type: 'ip', value: '103.45.12.9', threat: 'Known scanner infrastructure', confidence: 64, source: 'Internal' },
  ];
}

module.exports = { matchIocs, applyIocMatches, defaultIocs, IOC_FIELDS, raiseSeverity };
