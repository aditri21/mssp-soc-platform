'use strict';
/**
 * Noise reduction.
 *  - groupDuplicates : collapse identical alerts (rule + host + source) into one row
 *  - noisyRules      : rank rules by volume, with false-positive rate
 *  - recommendations : suggest safe suppression candidates (never critical/high)
 *  - matchSuppression: does an incoming alert match an active suppression?
 */
const keyOf = (a) => [a.name || '?', a.host || '-', a.source || '-'].join(' | ');

function groupDuplicates(alerts) {
  const map = new Map();
  alerts.forEach((a) => {
    const k = keyOf(a);
    if (!map.has(k)) map.set(k, { key: k, name: a.name, host: a.host, source: a.source,
      severity: a.severity, severityCode: a.severityCode || 0, technique: a.technique, category: a.category,
      count: 0, first: a.timestamp, last: a.timestamp, ids: [], status: a.status });
    const g = map.get(k);
    g.count++; if (g.ids.length < 50) g.ids.push(a.id);
    if (Date.parse(a.timestamp) < Date.parse(g.first)) g.first = a.timestamp;
    if (Date.parse(a.timestamp) > Date.parse(g.last)) g.last = a.timestamp;
    if ((a.severityCode || 0) > g.severityCode) { g.severity = a.severity; g.severityCode = a.severityCode; }
  });
  return [...map.values()].sort((x, y) => y.count - x.count);
}

function noisyRules(alerts) {
  const m = new Map();
  alerts.forEach((a) => {
    const k = a.name || 'unknown';
    if (!m.has(k)) m.set(k, { name: k, count: 0, fp: 0, suppressed: 0, critical: 0, high: 0,
      hosts: new Set(), category: a.category, technique: a.technique, maxSev: 0, sevName: 'low' });
    const r = m.get(k);
    r.count++;
    const tags = a.tags || [];
    if (tags.some((t) => /false positive/i.test(String(t)))) r.fp++;
    if (tags.includes('suppressed')) r.suppressed++;
    if (a.severity === 'critical') r.critical++;
    if (a.severity === 'high') r.high++;
    if (a.host) r.hosts.add(a.host);
    if ((a.severityCode || 0) > r.maxSev) { r.maxSev = a.severityCode || 0; r.sevName = a.severity; }
  });
  const total = alerts.length || 1;
  return [...m.values()]
    .map((r) => ({ name: r.name, count: r.count, fp: r.fp, suppressed: r.suppressed, critical: r.critical, high: r.high,
      category: r.category, technique: r.technique, maxSev: r.maxSev, sevName: r.sevName,
      hosts: r.hosts.size, pct: Math.round((r.count / total) * 100), fpRate: r.count ? Math.round((r.fp / r.count) * 100) : 0 }))
    .sort((a, b) => b.count - a.count);
}

/** Only ever recommends low/medium rules with no critical/high occurrences. */
function recommendations(rules, total) {
  const floor = Math.max(5, Math.round(total * 0.04));
  return rules
    .filter((r) => r.count >= floor && r.maxSev <= 2 && r.critical === 0 && r.high === 0)
    .slice(0, 6)
    .map((r) => ({ field: 'name', value: r.name, count: r.count, pct: r.pct, fpRate: r.fpRate, severity: r.sevName,
      reason: `${r.pct}% dari seluruh alert · severity ${r.sevName} · ${r.hosts} host` + (r.fpRate ? ` · ${r.fpRate}% ditandai false positive` : '') }));
}

function matchSuppression(alert, suppressions, nowMs = Date.now()) {
  for (const s of suppressions || []) {
    if (!s.enabled) continue;
    if (s.expiresAt && Date.parse(s.expiresAt) < nowMs) continue;
    const want = String(s.value == null ? '' : s.value).trim().toLowerCase();
    if (!want) continue;
    const got = String(alert[s.field] == null ? '' : alert[s.field]).toLowerCase();
    if (got === want) return s;
    if (want.endsWith('*') && got.startsWith(want.slice(0, -1))) return s;
  }
  return null;
}

function analyse(alerts, suppressions) {
  const groups = groupDuplicates(alerts);
  const rules = noisyRules(alerts);
  const total = alerts.length;
  const unique = groups.length;
  const suppressed = alerts.filter((a) => (a.tags || []).includes('suppressed')).length;
  return {
    total, unique, duplicates: total - unique,
    duplicateRatio: total ? Math.round(((total - unique) / total) * 100) : 0,
    suppressed, suppressionRules: (suppressions || []).length,
    groups: groups.slice(0, 50), rules: rules.slice(0, 20),
    recommendations: recommendations(rules, total),
  };
}

module.exports = { keyOf, groupDuplicates, noisyRules, recommendations, matchSuppression, analyse };
