'use strict';
/**
 * REST API for the MSSP SOC AI platform.
 * Every tenant-scoped route enforces RBAC + tenant isolation.
 */
const express = require('express');
const { uid, now } = require('./lib/store');
const storeMod = require('./lib/store');
const auth = require('./lib/auth');
const rbac = require('./lib/rbac');
const config = require('./config');
const MITRE = require('./lib/mitre');
const { AIEngine } = require('./lib/ai');
const { UTMStackClient, utmConfigured } = require('./lib/utmstack');
const { createConnector, connectorConfigured, connectorFrom } = require('./lib/connectors');
const { CorrelationEngine, RULES, IR_STAGES, normStage } = require('./lib/correlation');
const mailer = require('./lib/mailer');
const sla = require('./lib/sla');
const automation = require('./lib/automation');
const noise = require('./lib/noise');
const { resolveGeo } = require('./lib/geo');
const guard = require('./lib/loginguard');
const ops = require('./lib/opsanalytics');
const notify = require('./lib/notify');
const response = require('./lib/response');
const { buildIncidentPdf, buildTenantReportPdf } = require('./lib/pdf');

module.exports = function buildRouter({ store, engine, sim, auto, threatFeed, enrichment, queueInvestigation }) {
  const r = express.Router();

  // ---- auth middleware ----
  r.use((req, _res, next) => {
    const h = req.headers.authorization || '';
    const tok = h.startsWith('Bearer ') ? h.slice(7) : (req.query.token || '');
    const p = auth.verify(tok);
    if (p) { const u = store.db.users[p.uid]; if (u) req.user = { ...u, password: undefined }; }
    next();
  });
  const authed = (req, res, next) => (req.user ? next() : res.status(401).json({ error: 'unauthenticated' }));
  const tenantGuard = (req, res, next) => {
    const id = req.params.tid;
    if (!store.getTenant(id)) return res.status(404).json({ error: 'tenant not found' });
    if (!rbac.assertTenantAccess(req.user, id)) return res.status(403).json({ error: 'tenant forbidden' });
    req.tenant = store.getTenant(id);
    next();
  };
  const aiFor = (tenant) => new AIEngine(tenant.ai || {}, config.ai);
  const clientFor = (tenant) => createConnector(tenant);

  // ============================ AUTH ============================
  // Deliver an MFA code. Returns null on success, or a user-facing error string.
  async function sendMfaCode(user, code, cfg) {
    const st = store.getSettings();
    const smtp = st.smtp || {};
    if (!smtp.transport || smtp.transport === 'none') {
      return 'MFA aktif tetapi SMTP belum dikonfigurasi, sehingga kode tidak dapat dikirim. Hubungi administrator.';
    }
    try {
      await mailer.sendReport({
        to: user.email,
        subject: 'Kode verifikasi login',
        html: guard.codeEmailHtml(code, user, cfg, st.branding),
        smtpSettings: smtp,
      });
      return null;
    } catch (e) {
      return 'Gagal mengirim kode ke email: ' + (e.message || 'kesalahan SMTP');
    }
  }

  r.post('/auth/login', async (req, res) => {
    const { email, password } = req.body || {};
    const cfg = guard.settingsFor(store);

    const lock = guard.isLocked(store, email);
    if (lock.locked) {
      store.audit('_global', String(email || '-'), 'auth.locked_attempt', {});
      return res.status(429).json({ error: `Akun terkunci sementara. Coba lagi dalam ${Math.ceil(lock.retryInSec / 60)} menit.`, lockedFor: lock.retryInSec });
    }

    const u = store.authenticate(email, password);
    if (!u) {
      const r2 = guard.recordFailure(store, email, cfg);
      store.audit('_global', String(email || '-'), 'auth.login_failed', { locked: r2.locked });
      // Same message whether the account exists or not — no user enumeration.
      return res.status(401).json(r2.locked
        ? { error: `Terlalu banyak percobaan gagal. Akun dikunci ${cfg.lockoutMinutes} menit.` }
        : { error: 'Email atau password salah.' });
    }
    guard.clearFailures(store, email);

    if (guard.mfaAppliesTo(cfg, u)) {
      const ch = guard.createChallenge(store, u, cfg);
      const errMsg = await sendMfaCode(u, ch.code, cfg);
      if (errMsg) {
        store.audit('_global', u.email, 'auth.mfa_send_failed', {});
        return res.status(503).json({ error: errMsg });
      }
      store.audit('_global', u.email, 'auth.mfa_sent', { role: u.role });
      const masked = String(u.email).replace(/^(.).*(@.*)$/, (_m, a, b) => a + '•••' + b);
      return res.json({ mfaRequired: true, challengeId: ch.id, sentTo: masked, expiresInSec: cfg.codeTtlSec });
    }

    const token = auth.issue(u);
    store.audit('_global', u.email, 'auth.login', { role: u.role });
    res.json({ token, user: publicUser(u, store) });
  });

  r.post('/auth/mfa/verify', (req, res) => {
    const { challengeId, code } = req.body || {};
    const cfg = guard.settingsFor(store);
    const out = guard.verifyChallenge(store, challengeId, code, cfg);
    if (out.error) {
      store.audit('_global', '-', 'auth.mfa_failed', {});
      return res.status(401).json(out);
    }
    const u = store.db.users[out.userId];
    if (!u || !u.active) return res.status(401).json({ error: 'Akun tidak aktif.' });
    const safe = { ...u, password: undefined };
    const token = auth.issue(safe);
    store.audit('_global', u.email, 'auth.login', { role: u.role, mfa: true });
    res.json({ token, user: publicUser(safe, store) });
  });

  r.post('/auth/mfa/resend', async (req, res) => {
    const cfg = guard.settingsFor(store);
    const out = guard.resendChallenge(store, (req.body || {}).challengeId, cfg);
    if (out.error) return res.status(429).json(out);
    const ch = (store.db.mfaChallenges || {})[(req.body || {}).challengeId];
    const u = ch && store.db.users[ch.userId];
    if (!u) return res.status(400).json({ error: 'Sesi verifikasi tidak valid.' });
    const errMsg = await sendMfaCode(u, out.code, cfg);
    if (errMsg) return res.status(503).json({ error: errMsg });
    res.json({ ok: true, expiresInSec: cfg.codeTtlSec });
  });
  r.get('/auth/me', authed, (req, res) => res.json({ user: publicUser(req.user, store) }));
  r.post('/auth/logout', authed, (req, res) => res.json({ ok: true }));

  // ============================ META ============================
  r.get('/meta', authed, (req, res) => {
    res.json({
      roles: rbac.ROLES,
      mitre: { tactics: MITRE.TACTICS, techniques: MITRE.TECHNIQUES },
      integrations: {
        aiProvider: config.ai.provider, aiLive: config.ai.provider !== 'none' && !!config.ai.apiKey,
        mailTransport: config.mail.transport, simulator: config.simulator.enabled,
      },
      irStages: IR_STAGES,
      version: '1.9.0',
    });
  });

  // ============================ TENANTS ============================
  r.get('/tenants', authed, (req, res) => {
    const all = store.listTenants();
    const scoped = rbac.tenantsFor(req.user, all).map((t) => decorateTenant(t, store));
    res.json({ tenants: scoped });
  });
  r.post('/tenants', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const t = store.createTenant(req.body || {});
    store.audit(t.id, req.user.email, 'tenant.created', { name: t.name });
    res.status(201).json({ tenant: decorateTenant(t, store) });
  });
  r.get('/tenants/:tid', authed, tenantGuard, (req, res) => res.json({ tenant: decorateTenant(req.tenant, store) }));
  r.put('/tenants/:tid', authed, tenantGuard, rbac.requirePerm('tenant:write'), (req, res) => {
    const t = store.updateTenant(req.params.tid, req.body || {});
    store.audit(t.id, req.user.email, 'tenant.updated', { keys: Object.keys(req.body || {}) });
    res.json({ tenant: decorateTenant(t, store) });
  });
  r.delete('/tenants/:tid', authed, tenantGuard, rbac.requirePerm('tenant:write'), (req, res) => {
    store.audit(req.params.tid, req.user.email, 'tenant.offboarded', { name: req.tenant.name });
    store.deleteTenant(req.params.tid);
    res.json({ ok: true });
  });
  r.post('/tenants/:tid/test-connection', authed, tenantGuard, rbac.requirePerm('tenant:write'), async (req, res) => {
    const type = (req.body && req.body.connectorType) || req.tenant.connectorType || 'utmstack';
    const storedCfg = type === 'wazuh' ? (req.tenant.wazuh || {}) : type === 'elk' ? (req.tenant.elk || {}) : (req.tenant.utmstack || {});
    const override = (req.body && (req.body.config || req.body.utmstack)) || {};
    const client = connectorFrom(type, { ...storedCfg, ...override });
    if (!client.configured) return res.json({ connected: false, error: 'Connection credentials not set for ' + type, simulated: true, connectorType: type });
    const diagnostics = await client.diagnose();
    const health = await client.health();
    const proxyBlocked = diagnostics.some((d) => !d.ok && String(d.status) === '403');
    const unauthorized = diagnostics.some((d) => !d.ok && String(d.status) === '401');
    const unreachable = diagnostics.every((d) => !d.ok && (d.status === 0 || /fetch failed|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|timeout|abort/i.test(d.error || '')));
    let hint = null;
    if (unreachable) hint = 'Cannot reach the endpoint — verify URL:PORT and that this SOC server can reach it (firewall / Docker host-network). For self-signed certs keep "Verify TLS" OFF.';
    else if (unauthorized) hint = type === 'wazuh' ? 'Auth failed (401) — check Indexer admin/password and Wazuh API user (wazuh-wui).' : type === 'elk' ? 'Auth failed (401) — check Elasticsearch username/password or API key.' : 'Auth failed (401) — check credentials.';
    else if (proxyBlocked && type === 'utmstack' && client.authMode !== 'login') hint = 'UTMStack nginx 403 on header auth — switch Authentication Mode to "Login (user/pass)".';
    else if (!health.connected) hint = 'Endpoint reachable but a data query failed — verify the alert index name (Wazuh: wazuh-alerts-*, Elastic Security: .alerts-security.alerts-*).';
    const out = { ...health, connectorType: type, diagnostics, proxyBlocked, unreachable, hint };
    store.updateTenant(req.params.tid, { connected: health.connected, lastSync: now() });
    store.audit(req.params.tid, req.user.email, 'connector.test', { type, connected: health.connected });
    res.json(out);
  });
  r.post('/tenants/:tid/sync', authed, tenantGuard, async (req, res) => {
    const client = clientFor(req.tenant);
    if (!client.configured) return res.json({ synced: 0, simulated: true, note: 'No live SIEM connection - tenant runs on realtime simulator.' });
    try {
      const { items, total } = await client.searchAlerts([{ field: 'status', operator: 'IS_NOT', value: '5' }], { size: 50, sort: '@timestamp,desc' });
      items.forEach((a) => { if (!store.find('alerts', req.tenant.id, a.id)) store.push('alerts', req.tenant.id, { ...a, tenantId: req.tenant.id, aiScore: null }); });
      store.updateTenant(req.tenant.id, { connected: true, lastSync: now() });
      store.audit(req.tenant.id, req.user.email, 'utmstack.sync', { pulled: items.length, total });
      res.json({ synced: items.length, total, simulated: false });
    } catch (e) { res.status(502).json({ error: e.message, synced: 0 }); }
  });

  // ============================ OVERVIEW / DASHBOARD ============================
  r.get('/tenants/:tid/overview', authed, tenantGuard, (req, res) => res.json(computeOverview(store, req.tenant.id, req.query.range)));

  r.get('/mssp/overview', authed, rbac.requirePerm('dashboard:read'), (req, res) => {
    const tenants = rbac.tenantsFor(req.user, store.listTenants());
    const range = req.query.range;
    const geo = {}; const geoAgg = { total: 0, resolved: 0, internal: 0, unknown: 0 }; const ir = {}; IR_STAGES.forEach((s) => (ir[s.id] = 0));
    const perTenant = tenants.map((t) => {
      const o = computeOverview(store, t.id, range);
      Object.entries(o.byGeo || {}).forEach(([k, v]) => { geo[k] = (geo[k] || 0) + v; });
      if (o.geoDiag) { ['total','resolved','internal','unknown'].forEach((k) => { geoAgg[k] = (geoAgg[k] || 0) + (o.geoDiag[k] || 0); }); }
      Object.entries(o.irStatus || {}).forEach(([k, v]) => { ir[k] = (ir[k] || 0) + v; });
      return { id: t.id, name: t.name, code: t.code, tier: t.tier, industry: t.industry, logoDataUrl: t.logoDataUrl || '',
        connectorType: t.connectorType || 'utmstack', connected: connectorConfigured(t), openAlerts: o.stats.openAlerts,
        critical: o.stats.criticalAlerts, high: o.stats.highAlerts, medium: o.stats.mediumAlerts, low: o.stats.lowAlerts,
        incidents: o.stats.openIncidents, risk: o.stats.riskIndex, mttrMin: o.stats.mttrMin,
        mttaMin: o.stats.mttaMin, slaCompliancePct: o.stats.slaCompliancePct, slaBreached: o.stats.slaBreached };
    });
    const agg = perTenant.reduce((a, t) => {
      a.openAlerts += t.openAlerts; a.critical += t.critical; a.high += t.high; a.medium += t.medium; a.low += t.low;
      a.incidents += t.incidents; a.risk += t.risk; return a;
    }, { openAlerts: 0, critical: 0, high: 0, medium: 0, low: 0, incidents: 0, risk: 0 });
    agg.tenants = perTenant.length;
    agg.avgRisk = perTenant.length ? Math.round(agg.risk / perTenant.length) : 0;
    res.json({ aggregate: agg, tenants: perTenant, byGeo: geo, geoDiag: geoAgg, irStatus: ir, irStages: IR_STAGES });
  });

  // ============================ ALERTS / TRIAGE ============================
  r.get('/tenants/:tid/alerts', authed, tenantGuard, rbac.requirePerm('alert:read'), (req, res) => {
    let list = store.list('alerts', req.tenant.id);
    const { status, severity, q } = req.query;
    const rb = rangeBounds(req.query);
    if (rb.active) list = list.filter((a) => inRange(a.timestamp || a.createdAt, rb));
    if (status) list = list.filter((a) => a.status === status);
    if (severity) list = list.filter((a) => a.severity === severity);
    if (q) { const s = q.toLowerCase(); list = list.filter((a) => JSON.stringify(a).toLowerCase().includes(s)); }
    if (String(req.query.group) === '1') {
      const groups = noise.groupDuplicates(list);
      return res.json({ grouped: true, groups: groups.slice(0, 200), total: list.length, unique: groups.length });
    }
    res.json({ alerts: list.slice(0, 200), total: list.length });
  });
  r.post('/tenants/:tid/alerts/:aid/status', authed, tenantGuard, rbac.requirePerm('alert:write'), async (req, res) => {
    const { status, observation, falsePositive } = req.body || {};
    const cur = store.find('alerts', req.tenant.id, req.params.aid);
    const stamp = { status, statusObservation: observation || '' };
    if (status === 'in_review' && !(cur && cur.acknowledgedAt)) stamp.acknowledgedAt = now();
    if (status === 'completed') { stamp.resolvedAt = now(); if (!(cur && cur.acknowledgedAt)) stamp.acknowledgedAt = now(); }
    const a = store.update('alerts', req.tenant.id, req.params.aid, stamp);
    if (!a) return res.status(404).json({ error: 'alert not found' });
    const client = clientFor(req.tenant);
    let pushed = false;
    if (client.configured) { try { await client.setAlertStatus(a.id, status, observation, !!falsePositive); pushed = true; } catch (_) {} }
    store.audit(req.tenant.id, req.user.email, 'alert.status', { alertId: a.id, status, pushedToUTMStack: pushed });
    res.json({ alert: a, pushedToUTMStack: pushed });
  });
  r.post('/tenants/:tid/alerts/:aid/assign', authed, tenantGuard, rbac.requirePerm('alert:write'), (req, res) => {
    const cur = store.find('alerts', req.tenant.id, req.params.aid);
    const a = store.update('alerts', req.tenant.id, req.params.aid, { assignedTo: req.body.user || req.user.name, status: 'in_review', acknowledgedAt: (cur && cur.acknowledgedAt) || now() });
    if (!a) return res.status(404).json({ error: 'alert not found' });
    store.audit(req.tenant.id, req.user.email, 'alert.assign', { alertId: a.id, to: a.assignedTo });
    res.json({ alert: a });
  });
  r.post('/tenants/:tid/alerts/:aid/notes', authed, tenantGuard, rbac.requirePerm('alert:write'), async (req, res) => {
    const a = store.find('alerts', req.tenant.id, req.params.aid);
    if (!a) return res.status(404).json({ error: 'alert not found' });
    a.notes = ((a.notes ? a.notes + '\n' : '') + `[${now()}] ${req.user.name}: ${req.body.note || ''}`);
    const client = clientFor(req.tenant);
    if (client.configured) { try { await client.addNote(a.id, req.body.note || ''); } catch (_) {} }
    res.json({ alert: a });
  });

  // ============================ INCIDENTS / INVESTIGATIONS ============================
  r.get('/tenants/:tid/incidents', authed, tenantGuard, rbac.requirePerm('incident:read'), (req, res) => {
    const rb = rangeBounds(req.query);
    const all = store.list('incidents', req.tenant.id).map((i) => ({ ...i, status: normStage(i.status) }))
      .filter((i) => inRange(i.createdAt, rb));
    const inProgress = ['investigating', 'awaiting_client', 'escalated'];
    const stats = {
      total: all.length,
      critical: all.filter((i) => i.severity === 'critical').length,
      detected: all.filter((i) => i.status === 'detected').length,
      inProgress: all.filter((i) => inProgress.includes(i.status)).length,
      resolved: all.filter((i) => ['mitigated', 'remediated', 'closed'].includes(i.status)).length,
      analyzed: all.filter((i) => i.ai).length,
    };
    res.json({ incidents: all.slice(0, 200), total: all.length, stats, range: { from: req.query.from || null, to: req.query.to || null } });
  });
  r.get('/tenants/:tid/incidents/:iid', authed, tenantGuard, rbac.requirePerm('incident:read'), (req, res) => {
    const i = store.find('incidents', req.tenant.id, req.params.iid);
    if (!i) return res.status(404).json({ error: 'incident not found' });
    res.json({ incident: i });
  });
  r.post('/tenants/:tid/incidents/:iid/analyze', authed, tenantGuard, rbac.requirePerm('incident:read'), async (req, res) => {
    const i = store.find('incidents', req.tenant.id, req.params.iid);
    if (!i) return res.status(404).json({ error: 'incident not found' });
    const analysis = await aiFor(req.tenant).analyzeIncident(i);
    store.update('incidents', req.tenant.id, i.id, { ai: analysis });
    store.audit(req.tenant.id, req.user.email, 'incident.analyzed', { incidentId: i.id, by: analysis.generatedBy });
    res.json({ incident: i, analysis });
  });
  r.post('/tenants/:tid/incidents/:iid/status', authed, tenantGuard, rbac.requirePerm('incident:write'), (req, res) => {
    const stage = normStage(req.body.status);
    const curI = store.find('incidents', req.tenant.id, req.params.iid);
    const patch = { status: stage, statusNote: req.body.note || '' };
    if (['investigating', 'awaiting_client', 'escalated'].includes(stage) && !(curI && curI.acknowledgedAt)) patch.acknowledgedAt = now();
    if (['mitigated', 'remediated', 'closed'].includes(stage)) { patch.resolvedAt = now(); if (!(curI && curI.acknowledgedAt)) patch.acknowledgedAt = now(); }
    const i = store.update('incidents', req.tenant.id, req.params.iid, patch);
    if (!i) return res.status(404).json({ error: 'incident not found' });
    store.audit(req.tenant.id, req.user.email, 'incident.status', { incidentId: i.id, status: i.status });
    store.caseEvent(req.tenant.id, req.params.iid, req.user.name, 'status_change', { note: 'Status: ' + (req.body && req.body.status) });
    res.json({ incident: i });
  });

  // ---- promote an alert into the Incident Response queue ----
  r.post('/tenants/:tid/alerts/:aid/to-incident', authed, tenantGuard, rbac.requirePerm('incident:write'), (req, res) => {
    const a = store.find('alerts', req.tenant.id, req.params.aid);
    if (!a) return res.status(404).json({ error: 'alert not found' });
    const inc = {
      id: uid('inc_'), tenantId: req.tenant.id, title: a.name, ruleId: 'MANUAL-PROMOTION',
      createdAt: now(), status: 'detected', severity: a.severity,
      riskScore: a.aiScore || ((a.severityCode || 2) * 22),
      entities: { hosts: [a.host].filter(Boolean), users: [a.user].filter(Boolean), sources: [a.source].filter(Boolean) },
      tactics: [a.tactic].filter(Boolean), techniques: [a.technique].filter(Boolean), eventCount: 1,
      timeline: [{ ts: a.timestamp, name: a.name, tactic: a.tactic, technique: a.technique, host: a.host, user: a.user, source: a.source }],
      causalityChain: [], triggerEvent: { id: a.id, name: a.name }, fromAlertId: a.id, ai: null,
    };
    store.push('incidents', req.tenant.id, inc, 500);
    store.caseEvent(req.tenant.id, inc.id, req.user.name, 'escalated',
      { note: `Dieskalasi dari alert triage: ${a.name || a.id}`, to: 'Incident Response' });
    if (typeof queueInvestigation === 'function') {
      try { queueInvestigation(req.tenant, inc); } catch (_) {}
    }
    store.update('alerts', req.tenant.id, a.id, { status: 'in_review', stage: 'incident_response', incidentId: inc.id, acknowledgedAt: a.acknowledgedAt || now() });
    store.audit(req.tenant.id, req.user.email, 'alert.to_incident', { alertId: a.id, incidentId: inc.id });
    res.status(201).json({ incident: inc });
  });

  // ---- mark alert as under investigation ----
  r.post('/tenants/:tid/alerts/:aid/to-investigation', authed, tenantGuard, rbac.requirePerm('alert:write'), (req, res) => {
    const cur0 = store.find('alerts', req.tenant.id, req.params.aid);
    const a = store.update('alerts', req.tenant.id, req.params.aid, { assignedTo: req.body.user || req.user.name, status: 'in_review', stage: 'investigation', acknowledgedAt: (cur0 && cur0.acknowledgedAt) || now() });
    if (!a) return res.status(404).json({ error: 'alert not found' });
    store.audit(req.tenant.id, req.user.email, 'alert.to_investigation', { alertId: a.id, to: a.assignedTo });
    res.json({ alert: a });
  });

  // ---- Raw log stream (real SIEM logs, falls back to simulated events) ----
  r.get('/tenants/:tid/logs', authed, tenantGuard, rbac.requirePerm('alert:read'), (req, res) => {
    const q = String(req.query.q || '').toLowerCase();
    const src = String(req.query.source || '').toLowerCase();
    let items = store.list('logs', req.tenant.id);
    let origin = 'siem';
    if (!items.length) {
      origin = connectorConfigured(req.tenant) ? 'none' : 'simulator';
      items = store.list('correlations', req.tenant.id).map((e) => ({
        id: e.id, timestamp: e.timestamp, host: e.host, source: e.source, user: e.user,
        logSource: e.logSource, severity: e.severity, severityCode: e.severityCode,
        message: e.name, technique: e.technique }));
    }
    const rb = rangeBounds(req.query);
    if (rb.active) items = items.filter((l) => inRange(l.timestamp, rb));
    if (src) items = items.filter((l) => String(l.logSource || '').toLowerCase().includes(src));
    if (q) items = items.filter((l) => JSON.stringify(l).toLowerCase().includes(q));
    // Oldest data is capped by retention — say so instead of implying nothing happened.
    const all = store.list('logs', req.tenant.id);
    const oldest = all.length ? all[all.length - 1].timestamp : null;
    res.json({ origin, index: logIndexFor(req.tenant), logs: items.slice(0, Number(req.query.limit) || 200),
      total: items.length, oldestStored: oldest, ranged: rb.active });
  });

  // ---- Detection rules (real counts, replaces the old static YARA panel) ----
  r.get('/tenants/:tid/detections', authed, tenantGuard, rbac.requirePerm('threat:read'), (req, res) => {
    const sp = RANGES[req.query.range] || RANGES['24h'];
    const from = Date.now() - sp.ms;
    const incidents = store.list('incidents', req.tenant.id).filter((i) => (Date.parse(i.createdAt) || 0) >= from);
    const alerts = store.list('alerts', req.tenant.id).filter((a) => (Date.parse(a.timestamp) || 0) >= from);

    const byRule = {};
    incidents.forEach((i) => { const k = i.ruleId || 'unknown'; byRule[k] = (byRule[k] || 0) + 1; });
    const correlation = RULES.map((rl) => ({ id: rl.id, name: rl.name, kind: 'correlation',
      windowMin: Math.round(rl.window / 60000), minCount: rl.minCount, distinctTactics: rl.distinctTactics || null,
      fired: byRule[rl.id] || 0 }));
    const extra = Object.entries(byRule)
      .filter(([k]) => !RULES.some((rl) => rl.id === k))
      .map(([k, v]) => ({ id: k, name: k.startsWith('AUTOMATION:') ? 'Automation playbook' : k, kind: 'other', fired: v }));

    const sig = {};
    alerts.forEach((a) => {
      const k = a.ruleId ? 'rule ' + a.ruleId : a.name;
      if (!k) return;
      if (!sig[k]) sig[k] = { key: k, ruleId: a.ruleId || null, name: a.name, count: 0,
        maxLevel: a.ruleLevel || null, severity: a.severity, source: a.logSource || null, technique: a.technique || null };
      sig[k].count++;
      if ((a.ruleLevel || 0) > (sig[k].maxLevel || 0)) sig[k].maxLevel = a.ruleLevel;
      if ((a.severityCode || 0) > ({ low: 1, medium: 2, high: 3, critical: 4 }[sig[k].severity] || 0)) sig[k].severity = a.severity;
    });
    const siem = Object.values(sig).sort((a, b) => b.count - a.count).slice(0, 10);

    const iocs = store.list('iocs', req.tenant.id);
    res.json({ range: req.query.range || '24h',
      correlation: correlation.concat(extra).sort((a, b) => b.fired - a.fired), siem,
      iocSummary: { total: iocs.length, active: iocs.filter((i) => i.status === 'active').length,
        hits: iocs.reduce((a, i) => a + (i.hits || 0), 0), withHits: iocs.filter((i) => (i.hits || 0) > 0).length },
      alertsMatchedByIoc: alerts.filter((a) => (a.tags || []).includes('ioc-match')).length });
  });

  // ---- Noise reduction ----
  r.get('/tenants/:tid/noise', authed, tenantGuard, rbac.requirePerm('alert:read'), (req, res) => {
    const sp = RANGES[req.query.range] || RANGES['24h'];
    const from = Date.now() - sp.ms;
    const alerts = store.list('alerts', req.tenant.id).filter((a) => (Date.parse(a.timestamp) || 0) >= from);
    const sups = store.list('suppressions', req.tenant.id);
    res.json({ range: req.query.range || '24h', ...noise.analyse(alerts, sups), suppressions: sups });
  });
  r.get('/tenants/:tid/suppressions', authed, tenantGuard, rbac.requirePerm('alert:read'), (req, res) =>
    res.json({ suppressions: store.list('suppressions', req.tenant.id) }));
  r.post('/tenants/:tid/suppressions', authed, tenantGuard, rbac.requirePerm('policy:write'), (req, res) => {
    const b = req.body || {};
    const field = ['name', 'host', 'source', 'technique', 'category'].includes(b.field) ? b.field : 'name';
    if (!b.value) return res.status(400).json({ error: 'value required' });
    let expiresAt = null;
    if (b.durationHours && Number(b.durationHours) > 0) expiresAt = new Date(Date.now() + Number(b.durationHours) * 3600e3).toISOString();
    const s = store.push('suppressions', req.tenant.id, { id: uid('sp_'), field, value: String(b.value).slice(0, 200),
      reason: String(b.reason || '').slice(0, 200), enabled: true, matched: 0, lastMatch: null,
      createdAt: now(), createdBy: req.user.name, expiresAt }, 200);
    store.audit(req.tenant.id, req.user.email, 'noise.suppression.created', { field, value: s.value, expiresAt });
    res.status(201).json({ suppression: s });
  });
  r.put('/tenants/:tid/suppressions/:sid', authed, tenantGuard, rbac.requirePerm('policy:write'), (req, res) => {
    const s = store.update('suppressions', req.tenant.id, req.params.sid, req.body || {});
    if (!s) return res.status(404).json({ error: 'not found' });
    store.audit(req.tenant.id, req.user.email, 'noise.suppression.updated', { id: s.id, enabled: s.enabled });
    res.json({ suppression: s });
  });
  r.delete('/tenants/:tid/suppressions/:sid', authed, tenantGuard, rbac.requirePerm('policy:write'), (req, res) => {
    const list = store.list('suppressions', req.tenant.id);
    const i = list.findIndex((x) => x.id === req.params.sid);
    if (i < 0) return res.status(404).json({ error: 'not found' });
    const [gone] = list.splice(i, 1); store.save();
    store.audit(req.tenant.id, req.user.email, 'noise.suppression.deleted', { value: gone.value });
    res.json({ ok: true });
  });

  // ---- Customer / tenant reporting ----
  r.post('/tenants/:tid/report', authed, tenantGuard, rbac.requirePerm('report:read'), (req, res) => {
    const range = (req.body && req.body.range) || S_RANGE(req);
    const o = computeOverview(store, req.tenant.id, range);
    const html = tenantReportHtml(req.tenant, o, range, store);
    const saved = store.push('reports', req.tenant.id, { id: uid('rp_'), kind: 'tenant', range,
      subject: `${req.tenant.name} — Managed SOC Report (${range})`, createdAt: now(), by: req.user.name });
    store.audit(req.tenant.id, req.user.email, 'report.tenant', { range, reportId: saved.id });
    res.json({ report: { ...saved, html } });
  });
  r.get('/tenants/:tid/report.pdf', authed, tenantGuard, rbac.requirePerm('report:read'), async (req, res) => {
    const range = req.query.range || '7d';
    const o = computeOverview(store, req.tenant.id, range);
    const pdf = await buildTenantReportPdf(req.tenant, o, range);
    store.audit(req.tenant.id, req.user.email, 'report.tenant.pdf', { range, bytes: pdf.length });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="soc-report-${req.tenant.code}-${range}.pdf"`);
    res.send(pdf);
  });

  // ---- Containment approvals ----
  r.get('/tenants/:tid/approvals', authed, tenantGuard, rbac.requirePerm('policy:read'), (req, res) => {
    const list = store.list('approvals', req.tenant.id);
    res.json({ approvals: list, pending: list.filter((a) => a.status === 'pending').length });
  });
  r.post('/tenants/:tid/approvals/:aid/decide', authed, tenantGuard, rbac.requirePerm('policy:write'), async (req, res) => {
    const decision = (req.body && req.body.decision) === 'approve' ? 'approve' : 'reject';
    const out = auto ? auto.decide(req.tenant, req.params.aid, decision, req.user.name, req.body && req.body.note) : null;
    if (!out) return res.status(404).json({ error: 'approval not found' });
    // Approval is the ONLY path to execution. Rejection never executes.
    let execution = null;
    if (decision === 'approve') {
      try {
        execution = await response.executeApproval(store, req.tenant, out, req.user.name);
        store.update('approvals', req.tenant.id, out.id, {
          executionId: execution.id, executionStatus: execution.status, executionDetail: execution.detail,
        });
      } catch (e) {
        execution = { status: 'failed', reason: 'internal', detail: e.message };
      }
    }
    res.json({ approval: store.find('approvals', req.tenant.id, out.id) || out, execution });
  });

  // ---- Active Response execution ----
  r.get('/tenants/:tid/response', authed, tenantGuard, (req, res) => res.json({
    config: response.responseConfig(req.tenant),
    defaults: response.DEFAULT_RESPONSE,
    modes: response.RESPONSE_MODES,
  }));
  r.put('/tenants/:tid/response', authed, tenantGuard, rbac.requirePerm('policy:write'), (req, res) => {
    const body = req.body || {};
    const cur = response.responseConfig(req.tenant);
    const next = { ...cur };
    if (body.mode && response.RESPONSE_MODES.includes(body.mode)) next.mode = body.mode;
    if (body.commands) next.commands = { ...cur.commands, ...body.commands };
    if (body.revertCommands) next.revertCommands = { ...cur.revertCommands, ...body.revertCommands };
    for (const k of ['timeoutSec', 'maxPerHour']) if (body[k] !== undefined) next[k] = Math.max(0, Number(body[k]) || 0);
    if (body.allowPrivateIps !== undefined) next.allowPrivateIps = !!body.allowPrivateIps;
    for (const k of ['ipAllowlist', 'protectedHosts', 'protectedUsers']) {
      if (body[k] !== undefined) {
        next[k] = (Array.isArray(body[k]) ? body[k] : String(body[k]).split(/[,\n]/))
          .map((v) => String(v).trim()).filter(Boolean);
      }
    }
    store.updateTenant(req.tenant.id, { response: next });
    store.audit(req.tenant.id, req.user.name, 'response.config', { mode: next.mode, maxPerHour: next.maxPerHour });
    res.json({ config: next });
  });
  r.get('/tenants/:tid/response/executions', authed, tenantGuard, (req, res) => {
    const list = store.list('executions', req.tenant.id);
    res.json({
      executions: list.slice(0, 200),
      stats: {
        total: list.length,
        executed: list.filter((e) => e.status === 'executed').length,
        blocked: list.filter((e) => e.status === 'blocked').length,
        dryRun: list.filter((e) => e.status === 'dry_run').length,
        failed: list.filter((e) => e.status === 'failed').length,
        lastHour: response.recentCount(store, req.tenant.id),
      },
    });
  });
  r.post('/tenants/:tid/response/executions/:eid/revert', authed, tenantGuard, rbac.requirePerm('policy:write'), async (req, res) => {
    const out = await response.revertExecution(store, req.tenant, req.params.eid, req.user.name, req.body && req.body.note);
    if (out && out.error) return res.status(400).json(out);
    res.json({ execution: out });
  });
  r.post('/tenants/:tid/response/preflight', authed, tenantGuard, rbac.requirePerm('policy:read'), async (req, res) => {
    try { res.json(await response.preflight(store, req.tenant)); }
    catch (e) { res.status(500).json({ error: e.message }); }
  });

  // ---- Operational analytics: funnel, aging, trend, heatmap, workload ----
  r.get('/tenants/:tid/ops-analytics', authed, tenantGuard, rbac.requirePerm('dashboard:read'), (req, res) => {
    try { res.json(ops.build(store, req.tenant, { weeks: Math.min(26, Math.max(4, Number(req.query.weeks) || 8)) })); }
    catch (e) { res.status(500).json({ error: e.message }); }
  });

  // ---- Notifications (Slack / Telegram / Teams / webhook) ----
  r.get('/system/notify', authed, rbac.requirePerm('tenant:write'), (_req, res) => {
    const c = notify.settingsFor(store);
    res.json({ config: { ...c, url: c.url ? '••••••' + String(c.url).slice(-6) : '' },
      kinds: notify.KINDS, defaults: notify.DEFAULTS });
  });
  r.put('/system/notify', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const cur = notify.settingsFor(store);
    const b = req.body || {};
    const next = { ...cur };
    if (b.enabled !== undefined) next.enabled = !!b.enabled;
    if (notify.KINDS.includes(b.kind)) next.kind = b.kind;
    if (typeof b.url === 'string' && !/^•+/.test(b.url)) next.url = b.url.trim();
    if (typeof b.chatId === 'string') next.chatId = b.chatId.trim();
    if (['low', 'medium', 'high', 'critical'].includes(b.minSeverity)) next.minSeverity = b.minSeverity;
    if (Array.isArray(b.events)) next.events = b.events.filter((x) => ['alert', 'incident', 'sla_breach', 'containment'].includes(x));
    if (next.enabled && !next.url) return res.status(400).json({ error: 'Isi URL webhook dulu sebelum mengaktifkan.' });
    store.updateSettings({ notify: next });
    store.audit('_global', req.user.name, 'system.notify', { enabled: next.enabled, kind: next.kind });
    res.json({ ok: true });
  });
  r.post('/system/notify/test', authed, rbac.requirePerm('tenant:write'), async (req, res) => {
    const cfg = notify.settingsFor(store);
    if (!cfg.url) return res.status(400).json({ error: 'URL webhook belum diisi.' });
    const out = await notify.send(cfg, 'alert', {
      severity: 'critical', title: 'Uji notifikasi dari MSSP SOC', tenantName: req.tenant ? req.tenant.name : 'Platform',
      detail: 'Jika Anda menerima pesan ini, integrasi notifikasi bekerja.',
    }, config.publicBaseUrl);
    res.status(out.ok ? 200 : 502).json(out);
  });

  // ---- Scheduled customer reports ----
  r.get('/system/report-schedule', authed, rbac.requirePerm('tenant:write'), (_req, res) => {
    const sc = store.getSettings().reportSchedule || {};
    res.json({ enabled: !!sc.enabled, frequency: sc.frequency || 'weekly',
      hour: sc.hour ?? 7, dayOfWeek: sc.dayOfWeek ?? 1, range: sc.range || '7d',
      lastRunAt: sc.lastRunAt || null, lastResult: sc.lastResult || null });
  });
  r.put('/system/report-schedule', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const cur = store.getSettings().reportSchedule || {};
    const b = req.body || {};
    const next = { ...cur };
    if (b.enabled !== undefined) next.enabled = !!b.enabled;
    if (['daily', 'weekly', 'monthly'].includes(b.frequency)) next.frequency = b.frequency;
    if (b.hour !== undefined) next.hour = Math.max(0, Math.min(23, Number(b.hour) || 0));
    if (b.dayOfWeek !== undefined) next.dayOfWeek = Math.max(0, Math.min(6, Number(b.dayOfWeek) || 0));
    if (['24h', '7d', '30d'].includes(b.range)) next.range = b.range;
    const smtp = store.getSettings().smtp || {};
    if (next.enabled && (!smtp.transport || smtp.transport === 'none')) {
      return res.status(400).json({ error: 'Konfigurasikan Email/SMTP dulu — laporan terjadwal dikirim lewat email.' });
    }
    store.updateSettings({ reportSchedule: next });
    store.audit('_global', req.user.name, 'system.report_schedule', next);
    res.json(next);
  });

  // ---- Case management: activity log, notes, assignment ----
  r.get('/tenants/:tid/incidents/:iid/case', authed, tenantGuard, rbac.requirePerm('incident:read'), (req, res) => {
    const inc = store.find('incidents', req.tenant.id, req.params.iid);
    if (!inc) return res.status(404).json({ error: 'incident not found' });
    const mins = (a, b) => (a && b) ? Math.max(0, Math.round((Date.parse(b) - Date.parse(a)) / 60000)) : null;
    res.json({
      activity: inc.activity || [],
      assignedTo: inc.assignedTo || null,
      firstResponseAt: inc.firstResponseAt || null,
      firstResponder: inc.firstResponder || null,
      escalatedTo: inc.escalatedTo || null, escalatedAt: inc.escalatedAt || null,
      investigatedAt: inc.investigatedAt || null,
      enrichment: inc.enrichment || null,
      metrics: {
        timeToFirstResponseMin: mins(inc.createdAt, inc.firstResponseAt),
        timeToResolveMin: mins(inc.createdAt, inc.resolvedAt),
        autoInvestigated: !!(inc.ai && inc.ai.auto),
      },
    });
  });
  r.post('/tenants/:tid/incidents/:iid/case', authed, tenantGuard, rbac.requirePerm('incident:write'), (req, res) => {
    const { action, note, to } = req.body || {};
    const allowed = ['note', 'assigned', 'escalated', 'evidence', 'contacted_client', 'status_change'];
    if (!allowed.includes(action)) return res.status(400).json({ error: 'unknown case action' });
    const entry = store.caseEvent(req.tenant.id, req.params.iid, req.user.name, action, { note: note || '', to: to || null });
    if (!entry) return res.status(404).json({ error: 'incident not found' });
    store.audit(req.tenant.id, req.user.name, 'incident.case.' + action, { incidentId: req.params.iid });
    res.json({ entry, incident: store.find('incidents', req.tenant.id, req.params.iid) });
  });

  // ---- Playbook dry-run: test a trigger before enabling it ----
  r.post('/tenants/:tid/policies/simulate', authed, tenantGuard, rbac.requirePerm('policy:read'), (req, res) => {
    const trigger = (req.body || {}).trigger || {};
    const scope = (req.body || {}).scope === 'incidents' ? 'incidents' : 'alerts';
    const items = store.list(scope, req.tenant.id).slice(0, 500);
    const bh = (req.tenant.businessHours) || (store.getSettings().businessHours) || null;
    res.json({ scope, ...automation.simulate(trigger, items, { businessHours: bh }) });
  });

  // ---- Auto-investigation settings ----
  r.get('/system/auto-investigate', authed, rbac.requirePerm('tenant:write'), (_req, res) => {
    const c = store.getSettings().autoInvestigate || {};
    res.json({ enabled: c.enabled !== false, minSeverity: c.minSeverity || 'medium',
      enrichment: c.enrichment !== false });
  });
  r.put('/system/auto-investigate', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const cur = store.getSettings().autoInvestigate || {};
    const b = req.body || {};
    const next = { ...cur };
    if (b.enabled !== undefined) next.enabled = !!b.enabled;
    if (b.enrichment !== undefined) next.enrichment = !!b.enrichment;
    if (['low', 'medium', 'high', 'critical'].includes(b.minSeverity)) next.minSeverity = b.minSeverity;
    store.updateSettings({ autoInvestigate: next });
    if (enrichment) enrichment.enabled = next.enrichment !== false;
    store.audit('_global', req.user.name, 'system.auto_investigate', next);
    res.json(next);
  });

  // ---- Customer portal (role: client) — read-only, own tenant only ----
  r.get('/portal/overview', authed, (req, res) => {
    if (req.user.role !== 'client') return res.status(403).json({ error: 'portal is for customer accounts' });
    const scope = req.user.tenantScope === '*' ? [] : [].concat(req.user.tenantScope || []);
    const t = scope.map((id) => store.getTenant(id)).find(Boolean);
    if (!t) return res.status(404).json({ error: 'Akun portal belum ditautkan ke customer manapun.' });
    const range = S_RANGE(req);
    const o = computeOverview(store, t.id, range);
    const incidents = store.list('incidents', t.id)
      .map((i) => ({ ...i, status: normStage(i.status) }))
      .slice(0, 50)
      .map((i) => ({                       // whitelist: never leak internal notes/raw SIEM docs
        id: i.id, title: i.title, severity: i.severity, status: i.status,
        createdAt: i.createdAt, updatedAt: i.updatedAt || null,
        technique: i.technique || null, tactic: i.tactic || null,
      }));
    const reports = store.list('reports', t.id).slice(0, 12)
      .map((x) => ({ id: x.id, title: x.title || 'Managed SOC report', createdAt: x.createdAt, range: x.range || null }));
    res.json({
      tenant: { id: t.id, name: t.name, code: t.code, tier: t.tier, logoDataUrl: t.logoDataUrl || '' },
      range,
      stats: {
        openAlerts: o.stats.openAlerts, criticalAlerts: o.stats.criticalAlerts,
        openIncidents: o.stats.openIncidents, riskIndex: o.stats.riskIndex,
        mttaMin: o.stats.mttaMin, mttrMin: o.stats.mttrMin,
        slaCompliancePct: o.stats.slaCompliancePct,
      },
      bySeverity: o.bySeverity, series: o.series, irStatus: o.irStatus, irStages: IR_STAGES,
      topTactics: o.topTactics, incidents, reports,
    });
  });
  r.get('/portal/report.pdf', authed, async (req, res) => {
    if (req.user.role !== 'client') return res.status(403).json({ error: 'portal is for customer accounts' });
    const scope = req.user.tenantScope === '*' ? [] : [].concat(req.user.tenantScope || []);
    const t = scope.map((id) => store.getTenant(id)).find(Boolean);
    if (!t) return res.status(404).json({ error: 'no tenant' });
    try {
      const range = S_RANGE(req);
      const o = computeOverview(store, t.id, range);
      const pdf = await buildTenantReportPdf(t, o, range);
      store.audit(t.id, req.user.email, 'portal.report.pdf', { range, bytes: pdf.length });
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="soc-report-${t.code}.pdf"`);
      res.send(pdf);
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // ---- Login hardening (MFA + lockout) ----
  r.get('/system/login-security', authed, rbac.requirePerm('tenant:write'), (_req, res) => {
    const cfg = guard.settingsFor(store);
    const smtp = store.getSettings().smtp || {};
    res.json({ config: cfg, defaults: guard.DEFAULTS,
      smtpReady: !!(smtp.transport && smtp.transport !== 'none'),
      roles: Object.keys(rbac.ROLES) });
  });
  r.put('/system/login-security', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const body = req.body || {};
    const cur = guard.settingsFor(store);
    const next = { ...cur };
    if (body.mfaEnabled !== undefined) {
      const smtp = store.getSettings().smtp || {};
      if (body.mfaEnabled && (!smtp.transport || smtp.transport === 'none')) {
        return res.status(400).json({ error: 'Konfigurasikan Email/SMTP dulu — tanpa itu kode MFA tidak bisa dikirim dan semua orang akan terkunci.' });
      }
      next.mfaEnabled = !!body.mfaEnabled;
    }
    if (Array.isArray(body.mfaRoles)) next.mfaRoles = body.mfaRoles.filter((x) => rbac.ROLES[x]);
    for (const [k, lo, hi] of [['codeTtlSec', 60, 3600], ['maxCodeAttempts', 3, 10],
      ['resendCooldownSec', 15, 600], ['lockoutThreshold', 3, 20], ['lockoutMinutes', 1, 1440]]) {
      if (body[k] !== undefined) next[k] = Math.max(lo, Math.min(hi, Number(body[k]) || cur[k]));
    }
    store.updateSettings({ login: next });
    store.audit('_global', req.user.name, 'system.login_security', { mfaEnabled: next.mfaEnabled, roles: next.mfaRoles });
    res.json({ config: next });
  });
  r.get('/system/lockouts', authed, rbac.requirePerm('tenant:write'), (_req, res) => {
    const map = store.db.loginAttempts || {};
    const items = Object.entries(map).map(([email, r2]) => ({
      email, fails: r2.fails || 0,
      lockedUntil: r2.lockedUntil && r2.lockedUntil > Date.now() ? new Date(r2.lockedUntil).toISOString() : null,
    })).filter((x) => x.fails || x.lockedUntil);
    res.json({ items });
  });
  r.post('/system/lockouts/clear', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const email = (req.body || {}).email;
    if (email) guard.clearFailures(store, email);
    else { store.db.loginAttempts = {}; store.save(); }
    store.audit('_global', req.user.name, 'system.lockout_cleared', { email: email || 'ALL' });
    res.json({ ok: true });
  });

  // ---- Storage & retention ----
  r.get('/system/storage', authed, rbac.requirePerm('tenant:write'), (_req, res) => {
    const st = store.storageStats();
    res.json({ ...st, retention: (store.getSettings().retention) || {}, defaults: storeMod.DEFAULT_RETENTION });
  });
  r.put('/system/retention', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const body = req.body || {};
    const cur = (store.getSettings().retention) || {};
    const next = { ...cur };
    for (const k of ['alerts', 'logs', 'correlations', 'executions', 'audit']) {
      if (body[k] !== undefined) {
        const v = Math.max(50, Math.min(200000, Number(body[k]) || 0));
        if (v) next[k] = v;
      }
    }
    if (['cap', 'keep', 'archive'].includes(body.auditPolicy)) next.auditPolicy = body.auditPolicy;
    store.updateSettings({ retention: next });
    store.audit(null, req.user.name, 'system.retention', next);
    res.json({ retention: next, storage: store.storageStats() });
  });

  // ---- Backup & restore ----
  r.get('/system/backup', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const snap = store.snapshot();
    const name = 'mssp-soc-backup-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.json';
    store.audit(null, req.user.name, 'system.backup', { tenants: snap._meta.tenants, users: snap._meta.users });
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="${name}"`);
    res.send(JSON.stringify(snap));
  });
  r.post('/system/restore', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    try {
      const out = store.restore(req.body);
      store.audit(null, req.user.name, 'system.restore', { tenants: out.tenants, users: out.users });
      res.json(out);
    } catch (e) { res.status(400).json({ error: e.message }); }
  });

  // ---- Password & account security ----
  /**
   * Self-service profile edit: display name, email, avatar.
   * Email is unique, so a change is rejected if it collides with another
   * account — otherwise two users could end up unable to log in distinctly.
   * The avatar is stored as a data URL and size-capped: this store is a JSON
   * file, and an unbounded image would bloat every read and every backup.
   */
  r.put('/auth/profile', authed, (req, res) => {
    const b = req.body || {};
    const me = store.db.users[req.user.id];
    if (!me) return res.status(404).json({ error: 'user tidak ditemukan' });
    const patch = {};

    if (typeof b.name === 'string') {
      const n = b.name.trim();
      if (n.length < 2) return res.status(400).json({ error: 'Nama minimal 2 karakter.' });
      patch.name = n.slice(0, 80);
    }
    if (typeof b.email === 'string' && b.email.trim() && b.email.trim().toLowerCase() !== String(me.email).toLowerCase()) {
      const e = b.email.trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)) return res.status(400).json({ error: 'Format email tidak valid.' });
      const taken = Object.values(store.db.users).some((u) => u.id !== me.id && String(u.email).toLowerCase() === e);
      if (taken) return res.status(409).json({ error: 'Email itu sudah dipakai akun lain.' });
      patch.email = e;
    }
    if (b.avatarDataUrl !== undefined) {
      const v = String(b.avatarDataUrl || '');
      if (v === '') patch.avatarDataUrl = '';
      else {
        if (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(v)) {
          return res.status(400).json({ error: 'Foto harus berupa gambar (PNG/JPG/WebP).' });
        }
        if (v.length > 400000) return res.status(413).json({ error: 'Foto terlalu besar. Maksimal ±300 KB.' });
        patch.avatarDataUrl = v;
      }
    }
    if (!Object.keys(patch).length) return res.json({ user: publicUser(me, store) });

    const updated = store.updateUser(me.id, patch);
    store.audit('_global', req.user.name, 'auth.profile_updated', { fields: Object.keys(patch) });
    res.json({ user: publicUser(store.db.users[me.id], store) });
  });

  r.post('/auth/password', authed, (req, res) => {
    const { current, next } = req.body || {};
    const out = store.changePassword(req.user.id, current, next);
    if (out.error) return res.status(400).json(out);
    store.audit(null, req.user.name, 'auth.password_changed', { userId: req.user.id });
    res.json({ ok: true });
  });
  r.get('/system/security', authed, rbac.requirePerm('tenant:write'), (_req, res) => {
    const sec = (store.getSettings().security) || {};
    res.json({
      minPasswordLength: Number(sec.minPasswordLength) || 10,
      defaultPasswordUsers: store.defaultPasswordUsers(),
    });
  });
  r.put('/system/security', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const cur = (store.getSettings().security) || {};
    const next = { ...cur };
    if (req.body && req.body.minPasswordLength !== undefined) {
      next.minPasswordLength = Math.max(8, Math.min(64, Number(req.body.minPasswordLength) || 10));
    }
    store.updateSettings({ security: next });
    store.audit(null, req.user.name, 'system.security', next);
    res.json({ minPasswordLength: next.minPasswordLength, defaultPasswordUsers: store.defaultPasswordUsers() });
  });

  // ---- Global threat feed (public intelligence, NOT customer telemetry) ----
  r.get('/system/threatfeed', authed, async (req, res) => {
    if (!threatFeed) return res.json({ enabled: false, byCountry: {}, attacks: [], recent: [], sources: [] });
    try { res.json(await threatFeed.get(req.query.force === '1')); }
    catch (e) { res.status(500).json({ error: e.message }); }
  });
  r.get('/system/threatfeed/settings', authed, (_req, res) =>
    res.json(threatFeed ? threatFeed.settings() : { enabled: false, sources: [], catalog: [] }));
  r.put('/system/threatfeed/settings', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    if (!threatFeed) return res.status(400).json({ error: 'threat feed unavailable' });
    const out = threatFeed.configure(req.body || {});
    store.updateSettings({ threatFeed: { enabled: out.enabled, sources: out.sources, ttlMs: out.ttlMs } });
    store.audit(null, req.user.name, 'threatfeed.config', { enabled: out.enabled, sources: out.sources });
    res.json(out);
  });

  // ---- automation action catalog (for the playbook form) ----
  r.get('/system/automation/actions', authed, (_req, res) => res.json({
    safe: automation.SAFE_ACTIONS, containment: automation.CONTAINMENT_ACTIONS, labels: automation.ACTION_LABELS,
  }));

  // ---- SLA targets per tenant ----
  r.get('/tenants/:tid/sla', authed, tenantGuard, (req, res) =>
    res.json({ sla: sla.targetsFor(req.tenant), defaults: sla.DEFAULT_SLA }));
  r.put('/tenants/:tid/sla', authed, tenantGuard, rbac.requirePerm('policy:write'), (req, res) => {
    const body = req.body && req.body.sla ? req.body.sla : {};
    const clean = {};
    sla.SEVERITIES.forEach((s) => { const c = body[s] || {};
      clean[s] = { ack: parseInt(c.ack, 10) || sla.DEFAULT_SLA[s].ack, resolve: parseInt(c.resolve, 10) || sla.DEFAULT_SLA[s].resolve }; });
    const t = store.updateTenant(req.tenant.id, { sla: clean });
    store.audit(req.tenant.id, req.user.email, 'sla.updated', clean);
    res.json({ sla: sla.targetsFor(t) });
  });

  // ---- Email / SMTP settings ----
  r.get('/system/smtp', authed, rbac.requirePerm('tenant:write'), (_req, res) => {
    const s = store.getSettings().smtp || {};
    res.json({ smtp: { ...s, pass: s.pass ? '••••••' : '' } });
  });
  r.put('/system/smtp', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const b = req.body || {}; const patch = {};
    ['transport', 'host', 'user', 'from'].forEach((k) => { if (b[k] !== undefined) patch[k] = String(b[k]).slice(0, 200); });
    if (b.port !== undefined) patch.port = parseInt(b.port, 10) || 587;
    if (b.secure !== undefined) patch.secure = !!b.secure;
    if (b.pass) patch.pass = String(b.pass);
    const s = store.updateSettings({ smtp: patch });
    store.audit('_global', req.user.email, 'system.smtp', { transport: s.smtp.transport, host: s.smtp.host });
    res.json({ smtp: { ...s.smtp, pass: s.smtp.pass ? '••••••' : '' } });
  });
  r.post('/system/smtp/test', authed, rbac.requirePerm('tenant:write'), async (req, res) => {
    const smtp = store.getSettings().smtp;
    const v = await mailer.verify(smtp);
    let sent = null;
    if (v.ok && req.body && req.body.to) {
      try { sent = await mailer.sendReport({ to: req.body.to, subject: 'MSSP SOC — SMTP test', html: '<p>SMTP configuration works. Test message from your MSSP SOC platform.</p>', smtpSettings: smtp }); }
      catch (e) { sent = { delivered: false, error: e.message }; }
    }
    res.json({ ...v, sent });
  });

  // ============================ CORRELATION ============================
  r.get('/tenants/:tid/correlation/recent', authed, tenantGuard, (req, res) => {
    const { source, events } = telemetryFor(store, req.tenant, 60);
    res.json({ events, source });
  });
  r.get('/tenants/:tid/correlation/heatmap', authed, tenantGuard, (req, res) => {
    const { source, events } = telemetryFor(store, req.tenant, 2000);
    const mapped = events.filter((e) => e.tactic || e.technique).length;
    res.json({
      heatmap: CorrelationEngine.heatmap(events), tactics: MITRE.TACTICS, techniques: MITRE.TECHNIQUES,
      source, coverage: { total: events.length, mapped },
    });
  });

  // ============================ CHAT AI ============================
  r.get('/tenants/:tid/chat', authed, tenantGuard, rbac.requirePerm('chat:use'), (req, res) =>
    res.json({ messages: store.list('chats', req.tenant.id).slice(0, 50).reverse() }));
  r.post('/tenants/:tid/chat', authed, tenantGuard, rbac.requirePerm('chat:use'), async (req, res) => {
    const message = (req.body && req.body.message || '').slice(0, 2000);
    const o = computeOverview(store, req.tenant.id);
    const ctx = { tenantName: req.tenant.name, stats: {
      openAlerts: o.stats.openAlerts, criticalAlerts: o.stats.criticalAlerts, openIncidents: o.stats.openIncidents,
      topTactic: o.topTactics[0]?.name, topTechniques: o.topTechniques.slice(0, 3).map((t) => `${t.id} ${t.name}`),
      mttrTrend: 'stable' } };
    const reply = await aiFor(req.tenant).chat(message, ctx);
    store.push('chats', req.tenant.id, { id: uid('ch_'), role: 'user', text: message, ts: now(), by: req.user.name });
    const msg = store.push('chats', req.tenant.id, { id: uid('ch_'), role: 'assistant', text: reply, ts: now() });
    res.json({ reply, message: msg });
  });

  // ============================ THREAT INTEL / HUNTING ============================
  r.get('/tenants/:tid/iocs', authed, tenantGuard, rbac.requirePerm('threat:read'), (req, res) =>
    res.json({ iocs: store.list('iocs', req.tenant.id) }));
  r.post('/tenants/:tid/iocs', authed, tenantGuard, rbac.requirePerm('threat:write'), (req, res) => {
    const ioc = store.push('iocs', req.tenant.id, { id: uid('ioc_'), addedAt: now(), status: 'active', ...req.body });
    store.audit(req.tenant.id, req.user.email, 'ioc.added', { type: ioc.type, value: ioc.value });
    res.status(201).json({ ioc });
  });
  r.post('/tenants/:tid/threat/hunt', authed, tenantGuard, rbac.requirePerm('threat:read'), (req, res) => {
    const q = String((req.body && req.body.query) || '').trim();
    const field = (req.body && req.body.field) || 'auto';
    if (!q) return res.json({ query: q, field, hits: [], count: 0, searchedFields: [] });
    const ql = q.toLowerCase();
    const ALL = ['source', 'destination', 'host', 'user', 'technique', 'tactic', 'name', 'category', 'logSource'];
    let searchedFields;
    if (field === 'auto') {
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) searchedFields = ['source', 'destination'];
      else if (/^T\d{4}(\.\d{3})?$/i.test(q)) searchedFields = ['technique'];
      else if (/^[a-f0-9]{32,64}$/i.test(q)) searchedFields = ['hash', 'fileHash', 'name'];
      else if (/\./.test(q) && !/\s/.test(q)) searchedFields = ['source', 'destination', 'name'];
      else searchedFields = ALL;
    } else searchedFields = [field];

    const items = store.list('alerts', req.tenant.id).concat(store.list('correlations', req.tenant.id));
    const hits = []; const byField = {};
    for (const it of items) {
      for (const f of searchedFields) {
        const v = it[f]; if (v == null) continue;
        const sv = String(v).toLowerCase();
        if (sv === ql || sv.includes(ql)) {
          byField[f] = (byField[f] || 0) + 1;
          hits.push({ id: it.id, name: it.name, timestamp: it.timestamp, severity: it.severity, status: it.status,
            host: it.host, source: it.source, destination: it.destination, user: it.user,
            technique: it.technique, category: it.category, tags: it.tags || [],
            matchedField: f, matchedValue: String(v) });
          break;
        }
      }
      if (hits.length >= 300) break;
    }
    store.audit(req.tenant.id, req.user.email, 'threat.hunt', { query: q, field, hits: hits.length });
    res.json({ query: q, field, searchedFields, hits: hits.slice(0, 100), count: hits.length, byField });
  });

  // ============================ POLICIES (SOAR) ============================
  r.get('/tenants/:tid/policies', authed, tenantGuard, rbac.requirePerm('policy:read'), (req, res) =>
    res.json({ policies: store.list('policies', req.tenant.id) }));
  r.post('/tenants/:tid/policies', authed, tenantGuard, rbac.requirePerm('policy:write'), (req, res) => {
    const p = store.push('policies', req.tenant.id, { id: uid('po_'), createdAt: now(), runs: 0, enabled: true, ...req.body });
    store.audit(req.tenant.id, req.user.email, 'policy.created', { name: p.name });
    res.status(201).json({ policy: p });
  });
  r.put('/tenants/:tid/policies/:pid', authed, tenantGuard, rbac.requirePerm('policy:write'), (req, res) => {
    const p = store.update('policies', req.tenant.id, req.params.pid, req.body || {});
    if (!p) return res.status(404).json({ error: 'policy not found' });
    store.audit(req.tenant.id, req.user.email, 'policy.updated', { id: p.id, enabled: p.enabled });
    res.json({ policy: p });
  });
  r.delete('/tenants/:tid/policies/:pid', authed, tenantGuard, rbac.requirePerm('policy:write'), (req, res) => {
    const list = store.list('policies', req.tenant.id);
    const p = list.find((x) => x.id === req.params.pid);
    if (!p) return res.status(404).json({ error: 'playbook tidak ditemukan' });
    store.remove('policies', req.tenant.id, req.params.pid);
    store.audit(req.tenant.id, req.user.name, 'policy.deleted', { id: p.id, name: p.name, action: p.action });
    res.json({ ok: true, removed: p.id });
  });

  // ============================ REPORTS ============================
  r.post('/tenants/:tid/incidents/:iid/report', authed, tenantGuard, rbac.requirePerm('report:read'), async (req, res) => {
    const i = store.find('incidents', req.tenant.id, req.params.iid);
    if (!i) return res.status(404).json({ error: 'incident not found' });
    const rep = await aiFor(req.tenant).generateReport(i, req.tenant, i.ai);
    const saved = store.push('reports', req.tenant.id, { id: uid('rp_'), incidentId: i.id, subject: rep.subject, createdAt: now(), by: req.user.name });
    store.audit(req.tenant.id, req.user.email, 'report.generated', { incidentId: i.id, reportId: saved.id });
    res.json({ report: { ...saved, html: rep.html }, analysis: rep.analysis });
  });
  r.get('/tenants/:tid/reports', authed, tenantGuard, rbac.requirePerm('report:read'), (req, res) =>
    res.json({ reports: store.list('reports', req.tenant.id) }));
  r.post('/tenants/:tid/reports/send', authed, tenantGuard, rbac.requirePerm('report:send'), async (req, res) => {
    const { to, subject, html, incidentId, attachPdf } = req.body || {};
    let attachments;
    if (attachPdf && incidentId) {
      const inc = store.find('incidents', req.tenant.id, incidentId);
      if (inc) {
        const analysis = inc.ai || (await aiFor(req.tenant).analyzeIncident(inc));
        const pdf = await buildIncidentPdf(inc, req.tenant, analysis);
        attachments = [{ filename: `incident-${inc.id}.pdf`, content: pdf, contentType: 'application/pdf' }];
      }
    }
    const result = await mailer.sendReport({ to: to || req.tenant.contactEmail, subject, html, from: config.mail.from, attachments, smtpSettings: store.getSettings().smtp });
    store.audit(req.tenant.id, req.user.email, 'report.sent', { to: result.to, delivered: result.delivered, previewOnly: !!result.previewOnly, pdf: !!attachments });
    res.json(result);
  });

  // ---- PDF download (token via query param so <a>/blob fetch works) ----
  r.get('/tenants/:tid/incidents/:iid/report.pdf', authed, tenantGuard, rbac.requirePerm('report:read'), async (req, res) => {
    const inc = store.find('incidents', req.tenant.id, req.params.iid);
    if (!inc) return res.status(404).json({ error: 'incident not found' });
    const analysis = inc.ai || (await aiFor(req.tenant).analyzeIncident(inc));
    store.update('incidents', req.tenant.id, inc.id, { ai: analysis });
    const pdf = await buildIncidentPdf(inc, req.tenant, analysis);
    store.audit(req.tenant.id, req.user.email, 'report.pdf', { incidentId: inc.id, bytes: pdf.length });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="incident-${inc.id}.pdf"`);
    res.send(pdf);
  });

  // ---- AI provider connection test (per tenant) ----
  r.post('/tenants/:tid/ai/test', authed, tenantGuard, rbac.requirePerm('tenant:read'), async (req, res) => {
    const override = req.body && req.body.ai ? req.body.ai : {};
    const merged = Object.assign({}, req.tenant.ai, override);
    // if UI passes an override key, honor it for the test without persisting
    const engine = new AIEngine(merged, config.ai);
    const result = await engine.testConnection();
    store.audit(req.tenant.id, req.user.email, 'ai.test', { provider: result.provider, ok: result.ok });
    res.json(result);
  });

  // ============================ REVIEWS ============================
  r.get('/tenants/:tid/reviews', authed, tenantGuard, (req, res) => res.json({ reviews: store.list('reviews', req.tenant.id) }));
  r.post('/tenants/:tid/reviews', authed, tenantGuard, (req, res) => {
    const rev = store.push('reviews', req.tenant.id, { id: uid('rv_'), createdAt: now(), by: req.user.name, ...req.body });
    res.status(201).json({ review: rev });
  });

  // ============================ AUDIT ============================
  r.get('/tenants/:tid/audit', authed, tenantGuard, rbac.requirePerm('audit:read'), (req, res) =>
    res.json({ audit: store.list('audit', req.tenant.id).slice(0, 300) }));

  // ============================ USERS (admin) ============================
  r.get('/users', authed, rbac.requirePerm('tenant:write'), (req, res) => res.json({ users: store.listUsers() }));
  r.post('/users', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const u = store.createUser(req.body || {});
    store.audit('_global', req.user.email, 'user.created', { email: u.email, role: u.role });
    res.status(201).json({ user: publicUser(u, store) });
  });
  r.put('/users/:uid', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const u = store.updateUser(req.params.uid, req.body || {});
    if (!u) return res.status(404).json({ error: 'user not found' });
    res.json({ user: u });
  });
  r.delete('/users/:uid', authed, rbac.requirePerm('tenant:write'), (req, res) => { store.deleteUser(req.params.uid); res.json({ ok: true }); });

  // ============================ MAIL health ============================
  r.get('/system/mail', authed, async (_req, res) => res.json(await mailer.verify()));

  // ---- system config (simulator state + branding) ----
  r.get('/system/config', authed, (req, res) => {
    const s = store.getSettings();
    res.json({
      simulator: { running: !!(sim && sim.running), eps: sim ? sim.eps : 0, persisted: s.simulatorEnabled },
      branding: s.branding || {},
      integrations: { aiProvider: config.ai.provider, aiLive: config.ai.provider !== 'none' && !!config.ai.apiKey, mailTransport: config.mail.transport },
    });
  });

  // ---- start/stop the realtime simulator at runtime (persisted) ----
  r.post('/system/simulator', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const enabled = !!(req.body && req.body.enabled);
    if (sim) {
      if (enabled) {
        store.listTenants().filter((t) => !utmConfigured(t.utmstack)).forEach((t) => {
          if (store.list('correlations', t.id).length === 0) sim.backfill(t.id, 120, (ev) => engine.ingest(ev));
        });
        sim.start();
      } else { sim.stop(); }
    }
    store.updateSettings({ simulatorEnabled: enabled });
    store.audit('_global', req.user.email, 'system.simulator', { enabled });
    res.json({ running: !!(sim && sim.running), enabled });
  });

  // ---- branding: PUBLIC read (login screen), admin write ----
  r.get('/system/branding', (req, res) => res.json(store.getSettings().branding || {}));

  /**
   * Serve the branded favicon for browsers that request /favicon.ico directly
   * (they do this regardless of the <link> tag). Falls back: custom favicon →
   * app logo → the built-in SVG shield, so the tab is never blank.
   */
  r.get('/favicon', (_req, res) => {
    const b = store.getSettings().branding || {};
    const src = b.faviconDataUrl || b.logoDataUrl || '';
    const m = /^data:([^;]+);base64,(.*)$/.exec(src);
    if (!m) {
      res.setHeader('Content-Type', 'image/svg+xml');
      res.setHeader('Cache-Control', 'no-cache');
      return res.send(DEFAULT_FAVICON_SVG);
    }
    res.setHeader('Content-Type', m[1]);
    res.setHeader('Cache-Control', 'no-cache');
    res.send(Buffer.from(m[2], 'base64'));
  });
  r.put('/system/branding', authed, rbac.requirePerm('tenant:write'), (req, res) => {
    const b = req.body || {};
    const patch = {};
    if (b.appName !== undefined) patch.appName = String(b.appName).slice(0, 60);
    if (b.tagline !== undefined) patch.tagline = String(b.tagline).slice(0, 120);
    if (b.faviconDataUrl !== undefined) {
      const v = String(b.faviconDataUrl);
      if (v && !/^data:image\/(png|jpeg|jpg|svg\+xml|webp|x-icon|vnd\.microsoft\.icon);base64,/.test(v)) {
        return res.status(400).json({ error: 'favicon harus berupa data:image/* base64' });
      }
      // A favicon is tiny by nature; a large one usually means the wrong file.
      if (v.length > 120000) return res.status(413).json({ error: 'Favicon terlalu besar. Maksimal ±90 KB.' });
      patch.faviconDataUrl = v;
    }
    if (b.logoDataUrl !== undefined) {
      const v = String(b.logoDataUrl);
      if (v && !/^data:image\/(png|jpeg|jpg|svg\+xml|webp|gif);base64,/.test(v) && v !== '') return res.status(400).json({ error: 'logo must be a data:image/* base64 URL' });
      patch.logoDataUrl = v.slice(0, 500000); // ~500KB cap
    }
    const s = store.updateSettings({ branding: patch });
    store.audit('_global', req.user.email, 'system.branding', { appName: patch.appName });
    res.json({ branding: s.branding });
  });

  return r;
};

// ---------------- helpers ----------------
function publicUser(u, store) {
  const scopeTenants = u.tenantScope === '*' ? '*' : [].concat(u.tenantScope || []);
  return { id: u.id, email: u.email, name: u.name, role: u.role, roleLabel: (require('./lib/rbac').ROLES[u.role] || {}).label,
    dashboard: (require('./lib/rbac').ROLES[u.role] || {}).dashboard, tenantScope: scopeTenants,
    avatarDataUrl: u.avatarDataUrl || '' };
}
function decorateTenant(t, store) {
  const alerts = store.list('alerts', t.id);
  const u = t.utmstack || {}, w = t.wazuh || {}, e = t.elk || {};
  const mask = (v) => (v ? '••••••' : '');
  return { ...t,
    connectorType: t.connectorType || 'utmstack',
    utmstack: { ...u, apiKey: u.apiKey ? '••••••' + u.apiKey.slice(-4) : '', internalKey: u.internalKey ? '••••••' + String(u.internalKey).slice(-4) : '', password: mask(u.password) },
    wazuh: { ...w, indexerPass: mask(w.indexerPass), apiPass: mask(w.apiPass), apiToken: mask(w.apiToken) },
    elk: { ...e, password: mask(e.password), apiKey: mask(e.apiKey) },
    ai: { ...t.ai, apiKey: t.ai.apiKey ? '••••••' : '' },
    liveMode: connectorConfigured(t), openAlerts: alerts.filter((a) => a.status === 'open').length };
}
const RANGES = {
  '24h': { ms: 24 * 3600e3, buckets: 24, step: 3600e3, fmt: (t) => new Date(t).getHours() + ':00' },
  '7d':  { ms: 7 * 24 * 3600e3, buckets: 7, step: 24 * 3600e3, fmt: (t) => ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][new Date(t).getDay()] },
  '30d': { ms: 30 * 24 * 3600e3, buckets: 30, step: 24 * 3600e3, fmt: (t) => (new Date(t).getMonth() + 1) + '/' + new Date(t).getDate() },
};

/**
 * Alerts stored before geo/MITRE normalisation existed still carry their raw
 * SIEM document, so we can fill the gaps on read instead of forcing a re-sync.
 */
function enrichAlert(a) {
  if (!a) return a;
  const needGeo = a.geoState === undefined;
  const needTac = a.tactic === undefined || (a.tactic === null && a.raw);
  if (!needGeo && !needTac) return a;
  const raw = a.raw || {};
  const out = { ...a };
  if (needGeo) Object.assign(out, resolveGeo(raw, a.source));
  if (needTac) {
    const m = (raw.rule && raw.rule.mitre) || {};
    out.tactic = a.tactic || MITRE.normTactic(m.tactic);
    out.technique = a.technique || MITRE.normTechnique(m.id);
  }
  return out;
}

/**
 * The event stream behind Event Correlation / heatmap / ATT&CK panels.
 * Only the simulator writes the `correlations` collection, so a live tenant
 * must read its real alerts instead — otherwise these views sit at zero while
 * thousands of real alerts are flowing in.
 */
function telemetryFor(store, tenant, limit = 400) {
  const sim = store.list('correlations', tenant.id);
  const live = connectorConfigured(tenant);
  if (live) {
    const alerts = store.list('alerts', tenant.id).map(enrichAlert);
    if (alerts.length) return { source: 'alerts', events: alerts.slice(0, limit) };
    if (sim.length) return { source: 'correlation', events: sim.slice(0, limit) };
    return { source: 'empty', events: [] };
  }
  if (sim.length) return { source: 'correlation', events: sim.slice(0, limit) };
  const alerts = store.list('alerts', tenant.id).map(enrichAlert);
  return { source: alerts.length ? 'alerts' : 'empty', events: alerts.slice(0, limit) };
}

/**
 * Date-range filter shared by alerts, incidents and log search.
 * `from` / `to` accept a date (YYYY-MM-DD) or a full ISO timestamp. A bare date
 * in `to` is treated as the END of that day, so "1 Jul → 1 Jul" returns that
 * whole day instead of an empty result.
 */
const DEFAULT_FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="12" fill="#16233f"/>
<path d="M32 10l16 6v13c0 11-7 18-16 23-9-5-16-12-16-23V16l16-6z" fill="#1f4e79" stroke="#5b9dd9" stroke-width="2.5"/>
<path d="M23 33l6 6 12-13" fill="none" stroke="#ffffff" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`;

function rangeBounds(query) {
  const parse = (v, endOfDay) => {
    if (!v) return null;
    const raw = String(v).trim();
    // A bare date is interpreted as a UTC day so results do not shift with the
    // server's timezone. The UI sends full ISO instants built from the user's
    // own local day boundaries, which is what an analyst actually means.
    const t = Date.parse(/^\d{4}-\d{2}-\d{2}$/.test(raw) ? raw + (endOfDay ? 'T23:59:59.999Z' : 'T00:00:00Z') : raw);
    return isNaN(t) ? null : t;
  };
  const from = parse(query.from, false);
  const to = parse(query.to, true);
  return { from, to, active: from != null || to != null };
}

function inRange(ts, b) {
  if (!b.active) return true;
  const t = Date.parse(ts);
  if (isNaN(t)) return false;
  if (b.from != null && t < b.from) return false;
  if (b.to != null && t > b.to) return false;
  return true;
}

function computeOverview(store, tenantId, range) {
  const tenantObj = store.getTenant(tenantId) || {};
  const slaTargets = sla.targetsFor(tenantObj);
  const sp = RANGES[range] || RANGES['24h'];
  const nowMs = Date.now(), from = nowMs - sp.ms;
  const inR = (ts) => { const t = Date.parse(ts); return !isNaN(t) && t >= from; };
  const alerts = store.list('alerts', tenantId).filter((a) => inR(a.timestamp)).map(enrichAlert);
  const incidents = store.list('incidents', tenantId).filter((i) => inR(i.createdAt)).map((i) => ({ ...i, status: normStage(i.status) }));
  const rawEvents = store.list('correlations', tenantId).filter((e) => inR(e.timestamp));
  const logLines = store.list('logs', tenantId).filter((e) => inR(e.timestamp));
  // live tenants: real SIEM logs win over leftover simulator events; demo tenants: the reverse
  const isLive = connectorConfigured(tenantObj);
  const pick = isLive
    ? (logLines.length ? ['logs', logLines] : (alerts.length ? ['alerts', alerts] : ['correlation', rawEvents]))
    : (rawEvents.length ? ['correlation', rawEvents] : (logLines.length ? ['logs', logLines] : ['alerts', alerts]));
  const seriesSource = pick[0], events = pick[1];
  const open = alerts.filter((a) => a.status === 'open');
  const critical = alerts.filter((a) => a.severity === 'critical');
  const bySeverity = tally(alerts.map((a) => a.severity), ['critical', 'high', 'medium', 'low']);
  const byCategory = tally(alerts.map((a) => a.category));
  // MITRE lives on alerts, never on raw log lines — always read it from alerts.
  const mitreBase = alerts.length ? alerts : events;
  const tacticCounts = tally(mitreBase.map((e) => e.tactic).filter(Boolean));
  const topTactics = Object.entries(tacticCounts).sort((a, b) => b[1] - a[1]).slice(0, 6)
    .map(([id, count]) => ({ id, name: MITRE.tacticById[id]?.name || id, count }));
  const techCounts = tally(mitreBase.map((e) => e.technique).filter(Boolean));
  const topTechniques = Object.entries(techCounts).sort((a, b) => b[1] - a[1]).slice(0, 8)
    .map(([id, count]) => ({ id, name: MITRE.byId[id]?.name || id, count }));
  // Be explicit about coverage so an empty chart can explain itself.
  const mitreDiag = {
    total: mitreBase.length,
    mapped: mitreBase.filter((e) => e.tactic || e.technique).length,
  };
  const series = buildSeries(events, sp, nowMs);
  const geoBase = alerts.length ? alerts : events;
  const byGeo = tally(geoBase.map((e) => e.geo).filter(Boolean));
  const geoDiag = {
    total: geoBase.length,
    resolved: geoBase.filter((e) => e.geo).length,
    internal: geoBase.filter((e) => e.geoState === 'internal').length,
    unknown: geoBase.filter((e) => e.geoState === 'unknown').length,
  };
  const irStatus = {}; IR_STAGES.forEach((s) => (irStatus[s.id] = 0));
  incidents.forEach((i) => { irStatus[i.status] = (irStatus[i.status] || 0) + 1; });
  const openIncidents = incidents.filter((i) => i.status !== 'closed').length;
  const riskIndex = Math.min(100, Math.round(critical.length * 6 + open.length * 1.2 + openIncidents * 4));
  const slaAlerts = sla.aggregate(alerts, slaTargets);
  const slaIncidents = sla.aggregate(incidents, slaTargets);
  const autoHandled = alerts.filter((a) => Array.isArray(a.autoActions) && a.autoActions.length).length;
  return {
    stats: {
      totalAlerts: alerts.length, openAlerts: open.length, criticalAlerts: critical.length,
      openIncidents, eventsIngested: events.length,
      mttrMin: slaAlerts.mttrMin, mttaMin: slaAlerts.mttaMin,
      resolvedCount: slaAlerts.resolvedCount, acknowledgedCount: slaAlerts.acknowledgedCount,
      slaCompliancePct: slaAlerts.compliancePct, slaBreached: slaAlerts.breached, slaAtRisk: slaAlerts.atRisk,
      automationRate: alerts.length ? Math.round((autoHandled / alerts.length) * 100) : 0,
      autoHandled, riskIndex,
      highAlerts: bySeverity.high, mediumAlerts: bySeverity.medium, lowAlerts: bySeverity.low,
      investigating: alerts.filter((a) => a.stage === 'investigation').length,
      inIncidentResponse: incidents.filter((i) => !['closed', 'remediated'].includes(i.status)).length,
    },
    range: range || '24h', seriesSource, sla: { targets: slaTargets, alerts: slaAlerts, incidents: slaIncidents },
    irStatus, byGeo, geoDiag, mitreDiag, bySeverity, byCategory, topTactics, topTechniques, series,
    recentAlerts: alerts.slice(0, 8), recentIncidents: incidents.slice(0, 5),
  };
}
function buildSeries(events, sp, nowMs) {
  const span = sp.step;
  const labels = [], data = [], crit = [], high = [], med = [], low = [];
  // Severity can arrive as a code (SIEM alerts) or a word (log lines) — accept both.
  const sevOf = (e) => {
    const s = String(e.severity || '').toLowerCase();
    if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
    const c = Number(e.severityCode);
    return c >= 4 ? 'critical' : c === 3 ? 'high' : c === 2 ? 'medium' : 'low';
  };
  for (let i = sp.buckets - 1; i >= 0; i--) {
    const start = nowMs - i * span, end = start + span;
    const inWin = events.filter((e) => { const t = Date.parse(e.timestamp); return t >= start && t < end; });
    const by = { critical: 0, high: 0, medium: 0, low: 0 };
    inWin.forEach((e) => { by[sevOf(e)]++; });
    labels.push(sp.fmt(start));
    data.push(inWin.length);
    crit.push(by.critical); high.push(by.high); med.push(by.medium); low.push(by.low);
  }
  return { labels, events: data, critical: crit, high, medium: med, low };
}
function logIndexFor(t) {
  const type = t.connectorType || 'utmstack';
  if (type === 'wazuh') return (t.wazuh && t.wazuh.logIndex) || 'wazuh-alerts-*';
  if (type === 'elk') return (t.elk && t.elk.logIndex) || 'filebeat-*';
  return (t.utmstack && t.utmstack.logIndex) || 'v11-log-*';
}
function S_RANGE(req) { return (req.query && req.query.range) || '7d'; }
function esc(v) { return String(v == null ? '' : v).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }
function tenantReportHtml(tenant, o, range, store) {
  const s = o.stats || {}, ir = o.irStatus || {};
  const nn = (v, suf) => (v === null || v === undefined ? '—' : v + (suf || ''));
  const row = (k, v) => `<tr><td style="padding:6px 10px;color:#5b6b8c">${k}</td><td style="padding:6px 10px;font-weight:700">${v}</td></tr>`;
  const H = (t) => `<h2 style="font-size:12px;color:#5b6b8c;text-transform:uppercase;letter-spacing:.06em;margin:24px 0 8px;border-bottom:1px solid #e3e7f0;padding-bottom:5px">${t}</h2>`;
  const stages = [['Detected / Open', ir.detected], ['In Investigation', ir.investigating], ['Awaiting Client', ir.awaiting_client],
    ['Escalated', ir.escalated], ['Mitigated', ir.mitigated], ['Remediated', ir.remediated], ['Closed', ir.closed]];
  const geo = Object.entries(o.byGeo || {}).sort((a, b) => b[1] - a[1]).slice(0, 8);

  // --- extra data pulled straight from the store so the report is evidence, not prose ---
  const tid = tenant.id;
  const alerts = store ? store.list('alerts', tid) : [];
  const incidents = store ? store.list('incidents', tid) : [];
  const execs = store ? store.list('executions', tid) : [];
  const iocs = store ? store.list('iocs', tid) : [];
  const sup = store ? store.list('suppressions', tid) : [];
  const tally = (xs) => xs.reduce((a, x) => { if (x) a[x] = (a[x] || 0) + 1; return a; }, {});
  const top = (obj, n) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, n);
  const topHosts = top(tally(alerts.map((a) => a.host)), 8);
  const topRules = top(tally(alerts.map((a) => a.name)), 8);
  const topSrc = top(tally(alerts.map((a) => a.source)), 8);
  const fp = alerts.filter((a) => a.falsePositive).length;
  const fpRate = alerts.length ? Math.round((fp / alerts.length) * 100) : 0;
  const autoHandled = alerts.filter((a) => Array.isArray(a.autoActions) && a.autoActions.length).length;
  const iocHits = iocs.filter((i) => (i.hits || 0) > 0);
  const investigated = incidents.filter((i) => i.ai).length;
  const withFirstResp = incidents.filter((i) => i.firstResponseAt);
  const avgFirstResp = withFirstResp.length
    ? Math.round(withFirstResp.reduce((a, i) => a + Math.max(0, (Date.parse(i.firstResponseAt) - Date.parse(i.createdAt)) / 60000), 0) / withFirstResp.length)
    : null;
  const execOk = execs.filter((e) => e.status === 'executed').length;
  const execBlocked = execs.filter((e) => e.status === 'blocked').length;
  const sla = (o.sla && o.sla.alerts) || {};

  const bar = (label, val, max, color) => `<div style="display:flex;align-items:center;gap:8px;margin:4px 0;font-size:12px">
    <div style="width:190px;color:#3d4663;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(label)}</div>
    <div style="flex:1;background:#eef1f7;height:8px;border-radius:2px"><div style="width:${max ? Math.round((val / max) * 100) : 0}%;background:${color};height:8px;border-radius:2px"></div></div>
    <b style="width:34px;text-align:right">${val}</b></div>`;
  const listBars = (rows, color) => {
    if (!rows.length) return '<div style="font-size:12px;color:#8a93ad">Tidak ada data pada periode ini.</div>';
    const mx = rows[0][1] || 1;
    return rows.map(([k, v]) => bar(k, v, mx, color)).join('');
  };

  // Findings are derived from the numbers above — never invented.
  const findings = [];
  if (s.criticalAlerts > 0) findings.push(`Terdapat <b>${s.criticalAlerts} alert kritis</b> pada periode ini yang memerlukan perhatian prioritas.`);
  if (iocHits.length) findings.push(`<b>${iocHits.length} indikator ancaman (IOC)</b> terkonfirmasi cocok dengan trafik Anda.`);
  if (ir.detected > 0) findings.push(`<b>${ir.detected} insiden</b> masih berstatus Detected/Open dan belum masuk investigasi.`);
  if (fpRate >= 20) findings.push(`Tingkat false positive <b>${fpRate}%</b> — tuning rule disarankan untuk mengurangi noise.`);
  if (s.slaCompliancePct != null && s.slaCompliancePct < 90) findings.push(`Kepatuhan SLA <b>${s.slaCompliancePct}%</b>, di bawah target 90%.`);
  if (execBlocked > 0) findings.push(`<b>${execBlocked} aksi containment ditahan</b> oleh safety guard (target internal/terproteksi).`);
  if (!findings.length) findings.push('Tidak ditemukan temuan kritis pada periode ini. Postur keamanan dalam kondisi terkendali.');

  const recs = [];
  if (ir.detected > 5) recs.push('Alokasikan analis untuk menurunkan antrean insiden berstatus Detected/Open.');
  if (fpRate >= 20) recs.push('Lakukan tuning pada rule paling berisik (lihat bagian Rule paling sering memicu).');
  if (s.criticalAlerts > 0) recs.push('Tinjau seluruh alert kritis dan pastikan sudah tereskalasi ke Incident Response.');
  if (!sup.length) recs.push('Pertimbangkan aturan suppression untuk kebisingan yang berulang dan sudah terverifikasi jinak.');
  if (!recs.length) recs.push('Pertahankan proses saat ini; lanjutkan pemantauan rutin.');

  return `<!doctype html><html><head><meta charset="utf-8"><title>Managed SOC Report — ${esc(tenant.name)}</title></head>
<body style="font-family:Segoe UI,Arial,sans-serif;color:#1a1f36;margin:0;background:#f4f6fb">
<div style="max-width:860px;margin:0 auto;background:#fff">
<div style="background:#16233f;color:#fff;padding:26px 30px">
  <h1 style="margin:0;font-size:21px">Managed SOC Report</h1>
  <div style="opacity:.85;font-size:13px;margin-top:4px">${esc(tenant.name)} · ${esc(tenant.industry || '')} · periode: ${esc(range)} · dibuat ${new Date().toLocaleString()}</div></div>
<div style="padding:20px 30px">

  ${H('Ringkasan eksekutif')}
  <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px">
    ${[['Alert masuk', s.totalAlerts], ['Kritis', s.criticalAlerts], ['Insiden', s.openIncidents],
       ['Kepatuhan SLA', s.slaCompliancePct != null ? s.slaCompliancePct + '%' : '—'], ['Risk index', (s.riskIndex || 0) + '/100']]
      .map(([k, v]) => `<div style="flex:1;min-width:120px;background:#f7f9fc;border:1px solid #e3e7f0;border-radius:6px;padding:10px">
        <div style="font-size:10px;color:#5b6b8c;text-transform:uppercase;letter-spacing:.05em">${k}</div>
        <div style="font-size:20px;font-weight:700;margin-top:2px">${v == null ? '—' : v}</div></div>`).join('')}
  </div>
  <ul style="font-size:13px;line-height:1.7;margin:8px 0 0;padding-left:18px">${findings.map((x) => `<li>${x}</li>`).join('')}</ul>

  ${H('Postur keamanan')}
  <table style="width:100%;border-collapse:collapse;font-size:13px">
  ${row('Total alerts', s.totalAlerts)}${row('Open alerts', s.openAlerts)}${row('Critical / High / Medium / Low', `${s.criticalAlerts} / ${s.highAlerts} / ${s.mediumAlerts} / ${s.lowAlerts}`)}
  ${row('Events ingested', s.eventsIngested)}${row('Correlated incidents', s.openIncidents)}${row('Risk index', (s.riskIndex || 0) + '/100')}
  ${row('False positive', `${fp} (${fpRate}%)`)}</table>

  ${H('Service level (terukur)')}
  <table style="width:100%;border-collapse:collapse;font-size:13px">
  ${row('MTTA (rata-rata akui)', nn(s.mttaMin, ' menit'))}${row('MTTR (rata-rata tuntas)', nn(s.mttrMin, ' menit'))}
  ${row('Respons pertama insiden', nn(avgFirstResp, ' menit'))}
  ${row('Kepatuhan SLA', s.slaCompliancePct != null ? s.slaCompliancePct + '%' : '—')}
  ${row('SLA breached / at risk', `${sla.breached || 0} / ${sla.atRisk || 0}`)}</table>
  <div style="font-size:11px;color:#8a93ad;margin-top:6px">Seluruh angka dihitung dari timestamp penanganan yang tercatat, bukan estimasi. Tanda “—” berarti belum ada data yang cukup.</div>

  ${H('Pipeline incident response')}
  <table style="width:100%;border-collapse:collapse;font-size:13px">${stages.map(([k, v]) => row(k, v || 0)).join('')}</table>

  ${H('Rule paling sering memicu')}
  ${listBars(topRules, '#b03a05')}

  ${H('Aset paling terdampak')}
  ${listBars(topHosts, '#be123c')}

  ${H('Sumber trafik teratas')}
  ${listBars(topSrc, '#0b6aa8')}

  ${H('Cakupan MITRE ATT&CK')}
  ${(o.topTactics || []).length
    ? `<table style="width:100%;border-collapse:collapse;font-size:13px">${(o.topTactics || []).slice(0, 8).map((t) => row(`${t.id} — ${esc(t.name)}`, t.count)).join('')}</table>`
    : '<div style="font-size:12px;color:#8a93ad">Tidak ada alert dengan pemetaan MITRE pada periode ini.</div>'}

  ${H('Otomasi & containment')}
  <table style="width:100%;border-collapse:collapse;font-size:13px">
  ${row('Alert ditangani otomatis', autoHandled)}
  ${row('Investigasi AI otomatis', `${investigated} insiden`)}
  ${row('Aksi containment dieksekusi', execOk)}
  ${row('Aksi ditahan safety guard', execBlocked)}
  ${row('Aturan suppression aktif', sup.filter((x) => x.enabled !== false).length)}</table>

  ${iocHits.length ? H('Indikator ancaman terkonfirmasi') + `<table style="width:100%;border-collapse:collapse;font-size:12px">
    <tr style="background:#f7f9fc"><th style="text-align:left;padding:6px 8px">Indikator</th><th style="text-align:left;padding:6px 8px">Ancaman</th><th style="text-align:left;padding:6px 8px">Feed</th><th style="text-align:right;padding:6px 8px">Hit</th></tr>
    ${iocHits.slice(0, 10).map((i) => `<tr><td style="padding:6px 8px;font-family:monospace">${esc(i.value)}</td><td style="padding:6px 8px">${esc(i.threat || '-')}</td><td style="padding:6px 8px">${esc(i.source || '-')}</td><td style="padding:6px 8px;text-align:right"><b>${i.hits}</b></td></tr>`).join('')}
  </table>` : ''}

  ${geo.length ? H('Asal ancaman teratas') + `<ul style="font-size:13px;line-height:1.7">${geo.map(([k, v]) => `<li>${esc(k)} — ${v} events</li>`).join('')}</ul>` : ''}

  ${H('Insiden terbaru')}
  ${incidents.length ? `<table style="width:100%;border-collapse:collapse;font-size:12px">
    <tr style="background:#f7f9fc"><th style="text-align:left;padding:6px 8px">Insiden</th><th style="text-align:left;padding:6px 8px">Severity</th><th style="text-align:left;padding:6px 8px">Status</th><th style="text-align:left;padding:6px 8px">Dibuat</th></tr>
    ${incidents.slice(0, 12).map((i) => `<tr><td style="padding:6px 8px">${esc(i.title || '-')}</td><td style="padding:6px 8px">${esc(i.severity || '-')}</td><td style="padding:6px 8px">${esc(normStage(i.status))}</td><td style="padding:6px 8px">${esc(String(i.createdAt || '').slice(0, 16).replace('T', ' '))}</td></tr>`).join('')}
  </table>` : '<div style="font-size:12px;color:#8a93ad">Tidak ada insiden pada periode ini.</div>'}

  ${H('Rekomendasi')}
  <ol style="font-size:13px;line-height:1.7;padding-left:18px">${recs.map((x) => `<li>${esc(x)}</li>`).join('')}</ol>

  <div style="margin-top:26px;padding-top:12px;border-top:1px solid #e3e7f0;font-size:11px;color:#8a93ad">
    Laporan ini dihasilkan otomatis oleh platform Managed SOC. Angka bersumber dari data telemetri dan penanganan yang tercatat pada periode ${esc(range)}.
  </div>
</div></div></body></html>`;
}
function tally(arr, order) {
  const c = {}; arr.forEach((v) => { if (v == null) return; c[v] = (c[v] || 0) + 1; });
  if (order) { const o = {}; order.forEach((k) => (o[k] = c[k] || 0)); return o; }
  return c;
}

// Exposed so the scheduled-report job in server.js reuses the exact same maths
// the dashboard and PDF use — one source of truth for every number.
module.exports.computeOverview = computeOverview;
