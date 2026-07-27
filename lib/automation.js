'use strict';
/**
 * Automation (SOAR) engine.
 *
 * Evaluates enabled playbooks against alerts / incidents / SLA state and executes
 * SAFE, in-platform orchestration actions:
 *    assign · open_incident · escalate · notify_email · tag · suppress
 *
 * Containment actions that would change the CUSTOMER's infrastructure
 * (isolate_host · block_ip · disable_user) are never executed directly.
 * They are queued as approval requests with a concrete runbook command,
 * and only released after an analyst approves them (full audit trail).
 */
const { uid, now } = require('./store');
const sla = require('./sla');
const mailer = require('./mailer');

const SAFE_ACTIONS = ['assign', 'open_incident', 'escalate', 'notify_email', 'tag', 'suppress'];
const CONTAINMENT_ACTIONS = ['isolate_host', 'block_ip', 'disable_user'];
const ACTION_LABELS = {
  assign: 'Assign to analyst', open_incident: 'Open incident', escalate: 'Escalate incident',
  notify_email: 'Notify by email', tag: 'Add tags', suppress: 'Suppress (noise)',
  isolate_host: 'Isolate host', block_ip: 'Block IP', disable_user: 'Disable user',
};

/** Default playbooks seeded for every tenant (structured triggers). */
function defaultPlaybooks() {
  return [
    { name: 'Auto-assign critical alerts', enabled: true, trigger: { severity: ['critical'] }, action: 'assign', params: { user: 'SOC Duty Analyst' } },
    { name: 'Open incident on ransomware signal', enabled: true, trigger: { category: ['ransomware'] }, action: 'open_incident', params: {} },
    { name: 'Escalate when SLA breached', enabled: true, trigger: { slaState: ['breached'], severity: ['critical', 'high'] }, action: 'escalate', params: {} },
    { name: 'Email customer on critical incident', enabled: false, trigger: { severity: ['critical'] }, action: 'notify_email', params: {} },
    { name: 'Tag external scanners as noise', enabled: true, trigger: { category: ['recon'], severity: ['low', 'medium'] }, action: 'tag', params: { tags: ['scanner', 'low-priority'] } },
    { name: 'Isolate host on confirmed ransomware (needs approval)', enabled: true, trigger: { category: ['ransomware'] }, action: 'isolate_host', params: {} },
    { name: 'Block brute-force source IP (needs approval)', enabled: true, trigger: { category: ['brute_force'], severity: ['critical', 'high'] }, action: 'block_ip', params: {} },
  ];
}

const arr = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);

/** Does an item match a playbook trigger? */
/* ------------------------------------------------ advanced trigger matching */
/**
 * Field conditions let a playbook say things the old severity/category filter
 * could not, e.g. "critical AND source not in the office subnet AND outside
 * business hours". Supported operators, all case-insensitive for strings:
 *   eq, ne, contains, not_contains, starts_with, in, not_in, regex,
 *   gt, gte, lt, lte, exists, not_exists, in_cidr, not_in_cidr
 */
const OPS = {
  eq:           (v, x) => norm(v) === norm(x),
  ne:           (v, x) => norm(v) !== norm(x),
  contains:     (v, x) => norm(v).includes(norm(x)),
  not_contains: (v, x) => !norm(v).includes(norm(x)),
  starts_with:  (v, x) => norm(v).startsWith(norm(x)),
  in:           (v, x) => arr(x).map(norm).includes(norm(v)),
  not_in:       (v, x) => !arr(x).map(norm).includes(norm(v)),
  regex:        (v, x) => { try { return new RegExp(String(x), 'i').test(String(v == null ? '' : v)); } catch (_) { return false; } },
  gt:           (v, x) => Number(v) > Number(x),
  gte:          (v, x) => Number(v) >= Number(x),
  lt:           (v, x) => Number(v) < Number(x),
  lte:          (v, x) => Number(v) <= Number(x),
  exists:       (v) => v !== undefined && v !== null && v !== '',
  not_exists:   (v) => v === undefined || v === null || v === '',
  in_cidr:      (v, x) => arr(x).some((c) => inCidr(v, c)),
  not_in_cidr:  (v, x) => !arr(x).some((c) => inCidr(v, c)),
};

function norm(v) { return String(v == null ? '' : v).trim().toLowerCase(); }

/** Read a possibly nested field, and flatten array entity fields. */
function fieldOf(item, path) {
  if (!path) return undefined;
  if (path === 'host')   return item.host   || (item.entities && (item.entities.hosts   || [])[0]);
  if (path === 'user')   return item.user   || (item.entities && (item.entities.users   || [])[0]);
  if (path === 'source') return item.source || (item.entities && (item.entities.sources || [])[0]);
  let cur = item;
  for (const seg of String(path).split('.')) { if (cur == null) return undefined; cur = cur[seg]; }
  return cur;
}

function inCidr(ip, cidr) {
  const [net, bitsRaw] = String(cidr).split('/');
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  const toLong = (s) => {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || '').trim());
    if (!m) return null;
    const o = m.slice(1).map(Number);
    if (o.some((n) => n > 255)) return null;
    return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
  };
  const a = toLong(ip), b = toLong(net);
  if (a === null || b === null || !(bits >= 0 && bits <= 32)) return false;
  if (bits === 0) return true;
  const mask = (~((1 << (32 - bits)) - 1)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

function testCondition(c, item) {
  if (!c || !c.field) return false;
  const op = OPS[c.op] || OPS.eq;
  return !!op(fieldOf(item, c.field), c.value);
}

/** Business-hours window, evaluated in the tenant's own timezone. */
function inBusinessHours(when, bh) {
  if (!bh) return true;
  const d = new Date(when || Date.now());
  let hour = d.getHours(), day = d.getDay();
  if (bh.timezone) {
    try {
      const p = new Intl.DateTimeFormat('en-US', { timeZone: bh.timezone, hour: 'numeric', hour12: false, weekday: 'short' })
        .formatToParts(d);
      const h = p.find((x) => x.type === 'hour'); if (h) hour = Number(h.value) % 24;
      const w = p.find((x) => x.type === 'weekday');
      if (w) day = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(w.value);
    } catch (_) { /* invalid tz -> fall back to server local */ }
  }
  const days = Array.isArray(bh.days) && bh.days.length ? bh.days : [1, 2, 3, 4, 5];
  const start = Number(bh.startHour ?? 9), end = Number(bh.endHour ?? 17);
  return days.includes(day) && hour >= start && hour < end;
}

/**
 * Evaluate a trigger.
 * Base filters are AND (unchanged, so existing playbooks behave identically).
 * Then, optionally:
 *   all:  [conditions]  every one must match
 *   any:  [conditions]  at least one must match
 *   none: [conditions]  none may match
 *   when: 'business_hours' | 'outside_business_hours'
 */
function matches(trigger, item, slaState, ctx = {}) {
  if (!trigger || typeof trigger !== 'object') return false; // legacy string triggers never auto-fire
  const t = trigger;
  if (t.severity && !arr(t.severity).includes(item.severity)) return false;
  if (t.category && !arr(t.category).includes(item.category)) return false;
  if (t.technique && !arr(t.technique).includes(item.technique)) return false;
  if (t.minRiskScore != null && Number(item.riskScore || item.aiScore || 0) < Number(t.minRiskScore)) return false;
  if (t.slaState && !arr(t.slaState).includes(slaState)) return false;

  if (Array.isArray(t.all) && t.all.length && !t.all.every((c) => testCondition(c, item))) return false;
  if (Array.isArray(t.any) && t.any.length && !t.any.some((c) => testCondition(c, item))) return false;
  if (Array.isArray(t.none) && t.none.length && t.none.some((c) => testCondition(c, item))) return false;

  if (t.when === 'business_hours' || t.when === 'outside_business_hours') {
    const inside = inBusinessHours(item.timestamp || item.createdAt, ctx.businessHours);
    if (t.when === 'business_hours' && !inside) return false;
    if (t.when === 'outside_business_hours' && inside) return false;
  }
  return true;
}

/** Dry-run a trigger against recent items — lets an analyst test before enabling. */
function simulate(trigger, items, ctx = {}) {
  const matched = [];
  for (const it of items || []) {
    try { if (matches(trigger, it, ctx.slaState, ctx)) matched.push(it); } catch (_) {}
  }
  return {
    total: (items || []).length,
    matched: matched.length,
    pct: (items || []).length ? Math.round((matched.length / items.length) * 100) : 0,
    samples: matched.slice(0, 8).map((m) => ({
      id: m.id, name: m.name || m.title, severity: m.severity,
      host: fieldOf(m, 'host') || null, source: fieldOf(m, 'source') || null,
      at: m.timestamp || m.createdAt,
    })),
  };
}

/** Build the concrete runbook command shown to the approver. */
function runbookFor(action, target) {
  if (action === 'isolate_host') return `Isolate host "${target}" (EDR/agent quarantine or switch-port shutdown)`;
  if (action === 'block_ip') return `Block source IP ${target} at the perimeter firewall (deny inbound/outbound)`;
  if (action === 'disable_user') return `Disable account "${target}" in the identity provider and revoke sessions`;
  return `${ACTION_LABELS[action] || action} on ${target}`;
}

class AutomationEngine {
  constructor(store, deps = {}) {
    this.store = store;
    this.onIncident = deps.onIncident || (() => {});   // broadcast hook
    this.onAlert = deps.onAlert || (() => {});
  }

  playbooks(tenantId) {
    return this.store.list('policies', tenantId).filter((p) => p.enabled && p.action);
  }

  /** Evaluate one alert. Returns list of executed/queued actions. */
  evaluateAlert(tenant, alert) {
    const targets = sla.targetsFor(tenant);
    const state = sla.evaluate(alert, targets).state;
    const done = [];
    for (const p of this.playbooks(tenant.id)) {
      if (!matches(p.trigger, alert, state)) continue;
      const r = this._execute(tenant, p, { kind: 'alert', item: alert });
      if (r) done.push(r);
    }
    return done;
  }

  /** Evaluate one incident (severity/risk/SLA driven playbooks). */
  evaluateIncident(tenant, incident) {
    const targets = sla.targetsFor(tenant);
    const state = sla.evaluate(incident, targets).state;
    const done = [];
    for (const p of this.playbooks(tenant.id)) {
      if (!matches(p.trigger, incident, state)) continue;
      const r = this._execute(tenant, p, { kind: 'incident', item: incident });
      if (r) done.push(r);
    }
    return done;
  }

  /** Periodic: fire SLA-driven playbooks on still-open items. */
  slaWatchdog(tenant) {
    const targets = sla.targetsFor(tenant);
    const fired = [];
    const openIncidents = this.store.list('incidents', tenant.id).filter((i) => !['closed', 'remediated'].includes(i.status));
    openIncidents.forEach((i) => {
      const state = sla.evaluate(i, targets).state;
      if (state !== 'breached' && state !== 'at_risk') return;
      if (i.slaFiredState === state) return;                 // fire once per state change
      for (const p of this.playbooks(tenant.id)) {
        if (!p.trigger || !p.trigger.slaState) continue;
        if (!matches(p.trigger, i, state)) continue;
        const r = this._execute(tenant, p, { kind: 'incident', item: i });
        if (r) fired.push(r);
      }
      this.store.update('incidents', tenant.id, i.id, { slaFiredState: state });
    });
    return fired;
  }

  _execute(tenant, playbook, ctx) {
    const { kind, item } = ctx;
    const action = playbook.action;
    const needsApproval = CONTAINMENT_ACTIONS.includes(action);
    const ent = item.entities || {};
    const pick = {
      isolate_host: item.host || (ent.hosts || [])[0],
      block_ip: item.source || (ent.sources || [])[0],
      disable_user: item.user || (ent.users || [])[0],
    };
    const target = (needsApproval ? pick[action] : (item.host || item.source || (ent.hosts || [])[0] || item.user)) || '-';

    // guard: don't repeat the same playbook on the same item
    const key = playbook.id + ':' + item.id;
    const prior = (item.autoActions || []).some((a) => a.key === key);
    if (prior) return null;

    let result = '', status = 'executed';
    try {
      if (needsApproval) {
        const ap = {
          id: uid('ap_'), tenantId: tenant.id, playbookId: playbook.id, playbookName: playbook.name,
          action, actionLabel: ACTION_LABELS[action] || action, target,
          runbook: runbookFor(action, target),
          itemKind: kind, itemId: item.id, itemTitle: item.name || item.title || '',
          severity: item.severity, status: 'pending', requestedAt: now(), decidedAt: null, decidedBy: null, note: '',
        };
        this.store.push('approvals', tenant.id, ap, 500);
        status = 'awaiting_approval'; result = 'queued for approval';
      } else if (action === 'assign') {
        const who = (playbook.params && playbook.params.user) || 'SOC Duty Analyst';
        const patch = { assignedTo: who, status: 'in_review', stage: 'investigation' };
        if (!item.acknowledgedAt) patch.acknowledgedAt = now();
        this.store.update(kind === 'alert' ? 'alerts' : 'incidents', tenant.id, item.id, patch);
        result = 'assigned to ' + who;
      } else if (action === 'tag') {
        const tags = (playbook.params && playbook.params.tags) || ['auto'];
        const cur = Array.isArray(item.tags) ? item.tags : [];
        this.store.update(kind === 'alert' ? 'alerts' : 'incidents', tenant.id, item.id, { tags: [...new Set([...cur, ...tags])] });
        result = 'tagged ' + tags.join(',');
      } else if (action === 'suppress') {
        this.store.update('alerts', tenant.id, item.id, { status: 'completed', resolvedAt: now(), acknowledgedAt: item.acknowledgedAt || now(), tags: [...new Set([...(item.tags || []), 'suppressed'])] });
        result = 'suppressed as noise';
      } else if (action === 'open_incident' && kind === 'alert') {
        if (item.incidentId) return null;
        const inc = {
          id: uid('inc_'), tenantId: tenant.id, title: item.name, ruleId: 'AUTOMATION:' + playbook.id,
          createdAt: now(), status: 'detected', severity: item.severity, riskScore: item.aiScore || ((item.severityCode || 2) * 22),
          entities: { hosts: [item.host].filter(Boolean), users: [item.user].filter(Boolean), sources: [item.source].filter(Boolean) },
          tactics: [item.tactic].filter(Boolean), techniques: [item.technique].filter(Boolean), eventCount: 1,
          timeline: [{ ts: item.timestamp, name: item.name, tactic: item.tactic, technique: item.technique, host: item.host, user: item.user, source: item.source }],
          causalityChain: [], triggerEvent: { id: item.id, name: item.name }, fromAlertId: item.id, automated: true, ai: null,
        };
        this.store.push('incidents', tenant.id, inc, 500);
        this.store.update('alerts', tenant.id, item.id, { incidentId: inc.id, stage: 'incident_response', acknowledgedAt: item.acknowledgedAt || now() });
        this.onIncident(inc);
        result = 'incident ' + inc.id + ' opened';
      } else if (action === 'escalate' && kind === 'incident') {
        if (item.status === 'escalated') return null;
        this.store.update('incidents', tenant.id, item.id, { status: 'escalated', acknowledgedAt: item.acknowledgedAt || now(), statusNote: 'auto-escalated by ' + playbook.name });
        result = 'escalated';
      } else if (action === 'notify_email') {
        const to = tenant.contactEmail;
        const s = this.store.getSettings().smtp;
        if (to) {
          mailer.sendReport({ to, subject: `[${String(item.severity || '').toUpperCase()}] ${item.name || item.title}`,
            html: `<p>Automated notification from your MSSP SOC.</p><p><b>${item.name || item.title}</b><br>Host: ${item.host || '-'}<br>Source: ${item.source || '-'}</p>`,
            smtpSettings: s }).catch(() => {});
          result = 'email queued to ' + to;
        } else { status = 'skipped'; result = 'no contact email'; }
      } else { return null; }
    } catch (e) { status = 'error'; result = e.message; }

    // record on the item (drives the REAL automation rate) + bump run counter + audit
    const rec = { key, playbookId: playbook.id, playbook: playbook.name, action, status, result, at: now() };
    const col = kind === 'alert' ? 'alerts' : 'incidents';
    const fresh = this.store.find(col, tenant.id, item.id);
    if (fresh) this.store.update(col, tenant.id, item.id, { autoActions: [...(fresh.autoActions || []), rec] });
    this.store.update('policies', tenant.id, playbook.id, { runs: (playbook.runs || 0) + 1, lastRunAt: now() });
    this.store.audit(tenant.id, 'automation-engine', 'automation.' + status, { playbook: playbook.name, action, item: item.id, result });
    return rec;
  }

  /** Approve / reject a queued containment action. */
  decide(tenant, approvalId, decision, user, note) {
    const ap = this.store.find('approvals', tenant.id, approvalId);
    if (!ap) return null;
    if (ap.status !== 'pending') return ap;
    const status = decision === 'approve' ? 'approved' : 'rejected';
    this.store.update('approvals', tenant.id, approvalId, { status, decidedAt: now(), decidedBy: user, note: note || '' });
    this.store.audit(tenant.id, user, 'automation.approval.' + status, { approvalId, action: ap.action, target: ap.target });
    return this.store.find('approvals', tenant.id, approvalId);
  }
}

module.exports = { AutomationEngine, defaultPlaybooks, SAFE_ACTIONS, CONTAINMENT_ACTIONS, ACTION_LABELS, matches, runbookFor, simulate, testCondition, inBusinessHours, fieldOf, OPS };
