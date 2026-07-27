'use strict';
/**
 * Real-time event correlation engine.
 * Groups raw events into correlated incidents ("cases") using sliding-window
 * rules over shared entities (host/user/source). Produces a causality chain
 * (attack tree) and MITRE tactic coverage for each correlated incident.
 *
 * This mirrors how UTMStack's own correlation engine reasons, but operates on
 * the normalized stream so it works for both live and simulated telemetry.
 */
const { uid, now } = require('./store');
const MITRE = require('./mitre');

// Ordered kill-chain weighting for scoring how "deep" an attack has progressed.
const KILLCHAIN_ORDER = [
  'TA0043', 'TA0042', 'TA0001', 'TA0002', 'TA0003', 'TA0004', 'TA0005',
  'TA0006', 'TA0007', 'TA0008', 'TA0009', 'TA0011', 'TA0010', 'TA0040',
];

const RULES = [
  { id: 'R-BF-ESCALATE', name: 'Brute force -> successful login', window: 5 * 60_000, minCount: 4,
    match: (e) => e.category === 'brute_force', key: (e) => `${e.host}|${e.user}`, sev: 4 },
  { id: 'R-KILLCHAIN', name: 'Multi-stage kill chain on host', window: 30 * 60_000, minCount: 3,
    match: () => true, key: (e) => e.host, distinctTactics: 3, sev: 4 },
  { id: 'R-LATERAL', name: 'Lateral movement burst', window: 10 * 60_000, minCount: 3,
    match: (e) => e.tactic === 'TA0008', key: (e) => e.user, sev: 3 },
  { id: 'R-EXFIL', name: 'Collection then exfiltration', window: 20 * 60_000, minCount: 2,
    match: (e) => ['TA0009', 'TA0010'].includes(e.tactic), key: (e) => e.host, distinctTactics: 2, sev: 4 },
  { id: 'R-C2', name: 'Repeated C2 beaconing', window: 15 * 60_000, minCount: 3,
    match: (e) => e.tactic === 'TA0011', key: (e) => e.source, sev: 3 },
];

class CorrelationEngine {
  constructor(store) {
    this.store = store;
    this.windows = new Map(); // ruleKey -> [events]
  }

  /** Feed one event; returns a correlated incident if a rule fired, else null. */
  ingest(event) {
    const tNow = Date.parse(event.timestamp) || Date.now();
    let fired = null;
    for (const rule of RULES) {
      if (!rule.match(event)) continue;
      const wkey = `${event.tenantId}|${rule.id}|${rule.key(event)}`;
      const arr = (this.windows.get(wkey) || []).filter((e) => tNow - (Date.parse(e.timestamp) || 0) <= rule.window);
      arr.push(event);
      this.windows.set(wkey, arr);

      const distinctTactics = new Set(arr.map((e) => e.tactic)).size;
      const passCount = arr.length >= rule.minCount;
      const passTactics = rule.distinctTactics ? distinctTactics >= rule.distinctTactics : true;
      if (passCount && passTactics) {
        fired = this._buildIncident(rule, event, arr);
        this.windows.set(wkey, []); // reset window after firing
        break;
      }
    }
    return fired;
  }

  _buildIncident(rule, trigger, events) {
    const tactics = [...new Set(events.map((e) => e.tactic))].filter(Boolean)
      .sort((a, b) => KILLCHAIN_ORDER.indexOf(a) - KILLCHAIN_ORDER.indexOf(b));
    const techniques = [...new Set(events.map((e) => e.technique))].filter(Boolean);
    const chain = this._causalityChain(events, tactics);
    const depth = tactics.length ? (KILLCHAIN_ORDER.indexOf(tactics[tactics.length - 1]) + 1) / KILLCHAIN_ORDER.length : 0;
    const sevScore = Math.min(100, Math.round((rule.sev / 4) * 55 + depth * 30 + Math.min(events.length, 12) * 1.25));
    const incident = {
      id: uid('inc_'),
      tenantId: trigger.tenantId,
      title: rule.name,
      ruleId: rule.id,
      createdAt: now(),
      status: 'detected',
      severity: sevScore >= 80 ? 'critical' : sevScore >= 55 ? 'high' : sevScore >= 30 ? 'medium' : 'low',
      riskScore: sevScore,
      entities: {
        hosts: [...new Set(events.map((e) => e.host))].filter(Boolean),
        users: [...new Set(events.map((e) => e.user))].filter(Boolean),
        sources: [...new Set(events.map((e) => e.source))].filter(Boolean),
      },
      tactics, techniques,
      eventCount: events.length,
      timeline: events.map((e) => ({ ts: e.timestamp, name: e.name, tactic: e.tactic, technique: e.technique, host: e.host, user: e.user, source: e.source })),
      causalityChain: chain,
      triggerEvent: { id: trigger.id, name: trigger.name },
      ai: null, // filled by AI engine on demand
    };
    this.store.push('incidents', trigger.tenantId, incident, 500);
    this.store.audit(trigger.tenantId, 'correlation-engine', 'incident.correlated', { ruleId: rule.id, incidentId: incident.id, riskScore: sevScore });
    return incident;
  }

  /** Build a parent->child attack tree ordered by kill-chain progression. */
  _causalityChain(events, tactics) {
    const nodes = [];
    const stageByTactic = new Map();
    tactics.forEach((tac, i) => {
      const evs = events.filter((e) => e.tactic === tac);
      const node = {
        id: `n${i}`,
        tactic: tac,
        tacticName: MITRE.tacticById[tac]?.name || tac,
        stage: i + 1,
        techniques: [...new Set(evs.map((e) => e.technique))],
        events: evs.map((e) => ({ name: e.name, ts: e.timestamp, host: e.host, source: e.source })),
        parent: i > 0 ? `n${i - 1}` : null,
      };
      stageByTactic.set(tac, node);
      nodes.push(node);
    });
    return nodes;
  }

  /** Aggregate MITRE technique frequency for the heatmap over a set of events. */
  static heatmap(events) {
    const counts = {};
    for (const e of events) if (e.technique) counts[e.technique] = (counts[e.technique] || 0) + 1;
    return counts;
  }
}

const IR_STAGES = [
  { id: 'detected', label: 'Detected / Open' },
  { id: 'investigating', label: 'In Investigation' },
  { id: 'awaiting_client', label: 'Awaiting Client' },
  { id: 'escalated', label: 'Escalated' },
  { id: 'mitigated', label: 'Mitigated' },
  { id: 'remediated', label: 'Remediated' },
  { id: 'closed', label: 'Closed' },
];
const LEGACY_STATUS = { open: 'detected', in_review: 'investigating', completed: 'closed' };
const normStage = (s) => (IR_STAGES.some((x) => x.id === s) ? s : (LEGACY_STATUS[s] || 'detected'));

module.exports = { CorrelationEngine, RULES, KILLCHAIN_ORDER, IR_STAGES, normStage };
