'use strict';
/**
 * Operational analytics — the numbers a SOC actually runs on.
 *
 * Everything here is derived from stored timestamps (createdAt, acknowledgedAt,
 * firstResponseAt, resolvedAt). Nothing is modelled or estimated: if the data
 * to answer a question is missing, the answer is null and the UI shows "—".
 */
const { IR_STAGES, normStage } = require('./correlation');
const sla = require('./sla');

const MIN = 60000;
const mins = (a, b) => (a && b) ? Math.max(0, Math.round((Date.parse(b) - Date.parse(a)) / MIN)) : null;
const avg = (xs) => (xs.length ? Math.round(xs.reduce((a, b) => a + b, 0) / xs.length) : null);
const median = (xs) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
};

/**
 * Triage funnel: where work piles up.
 * Each stage counts items that reached AT LEAST that stage, so the drop between
 * bars is the real conversion loss — not a status snapshot.
 */
function funnel(alerts, incidents) {
  const received = alerts.length;
  const triaged = alerts.filter((a) => a.acknowledgedAt || a.assignedTo || a.status !== 'open').length;
  const escalated = incidents.length;
  const investigated = incidents.filter((i) => i.firstResponseAt || i.ai).length;
  const contained = incidents.filter((i) => ['mitigated', 'remediated', 'closed'].includes(normStage(i.status))).length;
  const closed = incidents.filter((i) => normStage(i.status) === 'closed').length;
  const steps = [
    { key: 'received', label: 'Alert diterima', value: received },
    { key: 'triaged', label: 'Ditriase', value: triaged },
    { key: 'escalated', label: 'Jadi insiden', value: escalated },
    { key: 'investigated', label: 'Diinvestigasi', value: investigated },
    { key: 'contained', label: 'Ditangani', value: contained },
    { key: 'closed', label: 'Ditutup', value: closed },
  ];
  const top = steps[0].value || 1;
  steps.forEach((s, i) => {
    s.pctOfTotal = Math.round((s.value / top) * 100);
    const prev = i ? steps[i - 1].value : s.value;
    s.dropFromPrev = prev ? Math.max(0, prev - s.value) : 0;
    s.conversionPct = prev ? Math.round((s.value / prev) * 100) : 100;
  });
  // The biggest absolute drop is the bottleneck worth naming.
  let worst = null;
  for (let i = 1; i < steps.length; i++) {
    if (!worst || steps[i].dropFromPrev > worst.drop) worst = { at: steps[i].label, from: steps[i - 1].label, drop: steps[i].dropFromPrev };
  }
  return { steps, bottleneck: worst };
}

/** Incidents ranked by how close they are to breaching SLA — the daily worklist. */
function aging(incidents, targets, nowMs = Date.now()) {
  const open = incidents.filter((i) => normStage(i.status) !== 'closed');
  const rows = open.map((i) => {
    const t = (targets && targets[i.severity]) || {};
    const ageMin = Math.max(0, Math.round((nowMs - Date.parse(i.createdAt)) / MIN));
    const resolveTarget = Number(t.resolve) || null;
    const remaining = resolveTarget != null ? resolveTarget - ageMin : null;
    let state = 'on_track';
    if (remaining != null) {
      if (remaining <= 0) state = 'breached';
      else if (remaining <= resolveTarget * 0.25) state = 'at_risk';
    }
    return {
      id: i.id, title: i.title, severity: i.severity, status: normStage(i.status),
      assignedTo: i.assignedTo || null, createdAt: i.createdAt,
      ageMin, targetMin: resolveTarget, remainingMin: remaining, state,
      firstResponseMin: mins(i.createdAt, i.firstResponseAt),
    };
  });
  const order = { breached: 0, at_risk: 1, on_track: 2 };
  rows.sort((a, b) => (order[a.state] - order[b.state]) ||
    ((a.remainingMin ?? 1e9) - (b.remainingMin ?? 1e9)) || (b.ageMin - a.ageMin));
  return {
    rows: rows.slice(0, 40),
    counts: {
      breached: rows.filter((r) => r.state === 'breached').length,
      atRisk: rows.filter((r) => r.state === 'at_risk').length,
      onTrack: rows.filter((r) => r.state === 'on_track').length,
      unassigned: rows.filter((r) => !r.assignedTo).length,
      oldestMin: rows.length ? Math.max(...rows.map((r) => r.ageMin)) : null,
    },
  };
}

/** Week-by-week MTTA/MTTR so a customer can see whether service is improving. */
function responseTrend(alerts, incidents, weeks = 8, nowMs = Date.now()) {
  const buckets = [];
  for (let w = weeks - 1; w >= 0; w--) {
    const end = nowMs - w * 7 * 24 * 3600e3;
    const start = end - 7 * 24 * 3600e3;
    const inWin = (ts) => { const t = Date.parse(ts); return t >= start && t < end; };
    const a = alerts.filter((x) => inWin(x.timestamp || x.createdAt));
    const i = incidents.filter((x) => inWin(x.createdAt));
    const mtta = a.map((x) => mins(x.timestamp, x.acknowledgedAt)).filter((v) => v != null);
    const mttr = a.map((x) => mins(x.timestamp, x.resolvedAt)).filter((v) => v != null);
    const ttfr = i.map((x) => mins(x.createdAt, x.firstResponseAt)).filter((v) => v != null);
    const d = new Date(start);
    buckets.push({
      label: `${d.getDate()}/${d.getMonth() + 1}`,
      alerts: a.length, incidents: i.length,
      mttaMin: avg(mtta), mttrMin: avg(mttr),
      mttrMedianMin: median(mttr),
      firstResponseMin: avg(ttfr),
    });
  }
  const withMttr = buckets.filter((b) => b.mttrMin != null);
  let direction = null;
  if (withMttr.length >= 2) {
    const first = withMttr[0].mttrMin, last = withMttr[withMttr.length - 1].mttrMin;
    direction = last < first ? 'improving' : last > first ? 'worsening' : 'flat';
  }
  return { buckets, direction };
}

/** Hour-of-day x day-of-week volume — drives shift planning. */
function hourHeatmap(items, tz) {
  const grid = Array.from({ length: 7 }, () => Array(24).fill(0));
  let max = 0;
  for (const it of items) {
    const ts = it.timestamp || it.createdAt;
    const d = new Date(ts);
    if (isNaN(d)) continue;
    let hour = d.getHours(), day = d.getDay();
    if (tz) {
      try {
        const p = new Intl.DateTimeFormat('en-US', { timeZone: tz, hour: 'numeric', hour12: false, weekday: 'short' }).formatToParts(d);
        const h = p.find((x) => x.type === 'hour'); if (h) hour = Number(h.value) % 24;
        const w = p.find((x) => x.type === 'weekday');
        if (w) day = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(w.value);
      } catch (_) {}
    }
    if (day < 0 || day > 6) continue;
    grid[day][hour]++;
    if (grid[day][hour] > max) max = grid[day][hour];
  }
  // Busiest window, so the chart comes with a conclusion attached.
  let peak = null;
  grid.forEach((row, d) => row.forEach((v, h) => { if (!peak || v > peak.count) peak = { day: d, hour: h, count: v }; }));
  return { grid, max, peak, timezone: tz || null };
}

/** Per-analyst workload. Only counts work that is actually attributed. */
function analystWorkload(alerts, incidents) {
  const by = {};
  const touch = (name) => (by[name] = by[name] || { analyst: name, alerts: 0, incidents: 0, closed: 0, responseMins: [], resolveMins: [] });
  for (const a of alerts) {
    if (!a.assignedTo) continue;
    const r = touch(a.assignedTo);
    r.alerts++;
    const ack = mins(a.timestamp, a.acknowledgedAt); if (ack != null) r.responseMins.push(ack);
    const res = mins(a.timestamp, a.resolvedAt); if (res != null) r.resolveMins.push(res);
    if (a.status === 'completed') r.closed++;
  }
  for (const i of incidents) {
    const who = i.assignedTo || i.firstResponder;
    if (!who) continue;
    const r = touch(who);
    r.incidents++;
    const ttfr = mins(i.createdAt, i.firstResponseAt); if (ttfr != null) r.responseMins.push(ttfr);
    if (normStage(i.status) === 'closed') r.closed++;
  }
  const rows = Object.values(by).map((r) => ({
    analyst: r.analyst, alerts: r.alerts, incidents: r.incidents, closed: r.closed,
    handled: r.alerts + r.incidents,
    avgResponseMin: avg(r.responseMins),
    medianResolveMin: median(r.resolveMins),
  })).sort((a, b) => b.handled - a.handled);
  const unassignedAlerts = alerts.filter((a) => !a.assignedTo && a.status === 'open').length;
  const unassignedIncidents = incidents.filter((i) => !i.assignedTo && normStage(i.status) !== 'closed').length;
  return {
    rows,
    totals: {
      analysts: rows.length,
      handled: rows.reduce((a, r) => a + r.handled, 0),
      unassignedAlerts, unassignedIncidents,
      // Honest: work with no owner is invisible in per-analyst numbers.
      note: (unassignedAlerts || unassignedIncidents)
        ? `${unassignedAlerts} alert dan ${unassignedIncidents} insiden belum punya penanggung jawab — tidak terhitung pada angka per analis.`
        : null,
    },
  };
}

function build(store, tenant, opts = {}) {
  const tid = tenant.id;
  const alerts = store.list('alerts', tid);
  const incidents = store.list('incidents', tid).map((i) => ({ ...i, status: normStage(i.status) }));
  const targets = sla.targetsFor(tenant);
  const tz = (tenant.businessHours && tenant.businessHours.timezone)
    || ((store.getSettings().businessHours || {}).timezone) || null;
  return {
    funnel: funnel(alerts, incidents),
    aging: aging(incidents, targets, opts.now || Date.now()),
    trend: responseTrend(alerts, incidents, opts.weeks || 8, opts.now || Date.now()),
    heatmap: hourHeatmap(alerts.length ? alerts : incidents, tz),
    workload: analystWorkload(alerts, incidents),
    stages: IR_STAGES,
    generatedAt: new Date().toISOString(),
  };
}

module.exports = { build, funnel, aging, responseTrend, hourHeatmap, analystWorkload };
