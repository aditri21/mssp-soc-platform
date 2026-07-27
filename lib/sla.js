'use strict';
/**
 * SLA targets & measurement.
 * Targets are per severity: time-to-acknowledge and time-to-resolve, in MINUTES.
 * Everything here is computed from REAL timestamps recorded during triage —
 * no derived/estimated values. If an item was never acknowledged/resolved the
 * aggregate returns null rather than inventing a number.
 */
const DEFAULT_SLA = {
  critical: { ack: 15, resolve: 240 },
  high: { ack: 30, resolve: 480 },
  medium: { ack: 120, resolve: 1440 },
  low: { ack: 480, resolve: 4320 },
};
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const toMin = (ms) => ms / 60000;
const startOf = (i) => Date.parse(i.timestamp || i.createdAt) || null;

function targetsFor(tenant) {
  const t = (tenant && tenant.sla) || {};
  const out = {};
  SEVERITIES.forEach((s) => {
    const c = t[s] || {};
    out[s] = { ack: Number(c.ack) > 0 ? Number(c.ack) : DEFAULT_SLA[s].ack,
               resolve: Number(c.resolve) > 0 ? Number(c.resolve) : DEFAULT_SLA[s].resolve };
  });
  return out;
}

/** Evaluate one alert/incident against its SLA target. */
function evaluate(item, targets, nowMs = Date.now()) {
  const sev = SEVERITIES.includes(item.severity) ? item.severity : 'medium';
  const tgt = targets[sev];
  const created = startOf(item) || nowMs;
  const ackAt = item.acknowledgedAt ? Date.parse(item.acknowledgedAt) : null;
  const resAt = item.resolvedAt ? Date.parse(item.resolvedAt) : null;
  const ackMin = toMin((ackAt || nowMs) - created);
  const resMin = toMin((resAt || nowMs) - created);
  const ackBreached = ackMin > tgt.ack;
  const resBreached = resMin > tgt.resolve;
  const ackAtRisk = !ackAt && !ackBreached && ackMin > tgt.ack * 0.8;
  const resAtRisk = !resAt && !resBreached && resMin > tgt.resolve * 0.8;
  const state = resAt ? (resBreached ? 'breached' : 'met')
    : (ackBreached || resBreached) ? 'breached'
    : (ackAtRisk || resAtRisk) ? 'at_risk' : 'on_track';
  return {
    severity: sev, target: tgt, state,
    ackMin: Math.round(ackMin), resolveMin: Math.round(resMin),
    acknowledged: !!ackAt, resolved: !!resAt,
    ackBreached, resBreached, atRisk: ackAtRisk || resAtRisk,
    ackRemainingMin: Math.round(tgt.ack - ackMin),
    resolveRemainingMin: Math.round(tgt.resolve - resMin),
  };
}

/** Aggregate real MTTA / MTTR + SLA compliance across items. null = not enough data. */
function aggregate(items, targets, nowMs = Date.now()) {
  const dur = (i, field) => { const s = startOf(i); const e = i[field] ? Date.parse(i[field]) : null;
    return (s && e && e >= s) ? toMin(e - s) : null; };
  const ackDurs = items.map((i) => dur(i, 'acknowledgedAt')).filter((n) => n !== null);
  const resDurs = items.map((i) => dur(i, 'resolvedAt')).filter((n) => n !== null);
  const avg = (a) => (a.length ? Math.round(a.reduce((x, y) => x + y, 0) / a.length) : null);
  let met = 0, breached = 0, atRisk = 0, onTrack = 0;
  items.forEach((i) => {
    const e = evaluate(i, targets, nowMs);
    if (e.state === 'met') met++; else if (e.state === 'breached') breached++;
    else if (e.state === 'at_risk') atRisk++; else onTrack++;
  });
  const measured = met + breached;
  return {
    mttaMin: avg(ackDurs), mttrMin: avg(resDurs),
    acknowledgedCount: ackDurs.length, resolvedCount: resDurs.length,
    met, breached, atRisk, onTrack,
    compliancePct: measured ? Math.round((met / measured) * 100) : null,
  };
}

module.exports = { DEFAULT_SLA, SEVERITIES, targetsFor, evaluate, aggregate };
