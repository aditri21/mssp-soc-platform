'use strict';
/**
 * MSSP SOC AI Platform - entrypoint.
 * Boots Express (REST + static SPA), a WebSocket hub for realtime push, the
 * correlation engine, the telemetry simulator (for tenants without a live
 * UTMStack key), and a poller that auto-syncs alerts from live UTMStack tenants.
 */
const path = require('path');
const http = require('http');
const https = require('https');
const tlsHelper = require('./lib/tls');
const express = require('express');
const { WebSocketServer } = require('ws');

const config = require('./config');
const { Store } = require('./lib/store');
const { Simulator } = require('./lib/simulator');
const { CorrelationEngine } = require('./lib/correlation');
const { UTMStackClient } = require('./lib/utmstack');
const { createConnector, connectorConfigured } = require('./lib/connectors');
const { ThreatFeed } = require('./lib/threatfeed');
const { Enrichment } = require('./lib/enrichment');
const notify = require('./lib/notify');
const mailer = require('./lib/mailer');
const { buildTenantReportPdf } = require('./lib/pdf');
const { AIEngine } = require('./lib/ai');
const { AutomationEngine } = require('./lib/automation');
const { matchSuppression } = require('./lib/noise');
const { applyIocMatches } = require('./lib/ioc');
const auth = require('./lib/auth');
const buildRouter = require('./routes');

const store = new Store();
const engine = new CorrelationEngine(store);
const sim = new Simulator(store, { eps: config.simulator.eps });
const auto = new AutomationEngine(store, { onIncident: (inc) => broadcast(inc.tenantId, { type: 'incident', incident: inc }) });
const app = express();
app.use(express.json({ limit: '2mb' }));

// request log (compact)
app.use((req, _res, next) => { if (req.path.startsWith('/api')) process.stdout.write(`${req.method} ${req.path}\n`); next(); });

app.get('/api/health', (_req, res) => res.json({ ok: true, ts: new Date().toISOString(), version: '1.0.0',
  simulator: config.simulator.enabled, ai: config.ai.provider, mail: config.mail.transport }));

const tfSaved = store.getSettings().threatFeed || {};
const threatFeed = new ThreatFeed({
  enabled: tfSaved.enabled !== false,
  sources: Array.isArray(tfSaved.sources) && tfSaved.sources.length ? tfSaved.sources : ['feodo', 'urlhaus'],
  ttlMs: tfSaved.ttlMs,
});
const enrichment = new Enrichment({ threatFeed });

/**
 * Automated investigation.
 *
 * Every correlated incident is enriched and analysed as soon as it appears, so
 * an analyst opens a case that already has observable reputation, root cause,
 * and recommended actions — instead of a blank incident nobody has looked at.
 *
 * Runs on a small serial queue: LLM calls are slow and rate-limited, and a
 * burst of incidents must not stampede the provider or block the event loop.
 */
const investigateQueue = [];
let investigating = false;

function queueInvestigation(tenant, incident) {
  if (!tenant || !incident) return;
  const cfg = store.getSettings().autoInvestigate || {};
  if (cfg.enabled === false) return;
  const minSev = cfg.minSeverity || 'medium';
  const order = { low: 1, medium: 2, high: 3, critical: 4 };
  if ((order[incident.severity] || 0) < (order[minSev] || 2)) return;
  if (investigateQueue.length > 200) return;                 // shed load, never grow unbounded
  investigateQueue.push({ tenantId: tenant.id, incidentId: incident.id });
  drainInvestigations();
}

async function drainInvestigations() {
  if (investigating) return;
  investigating = true;
  try {
    while (investigateQueue.length) {
      const job = investigateQueue.shift();
      const t = store.getTenant(job.tenantId);
      const inc = t && store.find('incidents', t.id, job.incidentId);
      if (!t || !inc || inc.ai) continue;
      try {
        const enriched = await enrichment.enrichIncident(store, t.id, inc);
        const ai = new AIEngine(t.ai || {});
        const analysis = await ai.analyzeIncident({ ...inc, enrichment: enriched });
        store.update('incidents', t.id, inc.id, {
          enrichment: enriched,
          ai: { ...analysis, auto: true },
          investigatedAt: new Date().toISOString(),
        });
        store.audit(t.id, 'ai-investigator', 'incident.auto_investigated', {
          incidentId: inc.id, malicious: enriched.maliciousCount, by: analysis.generatedBy || 'heuristic',
        });
        broadcast(t.id, { type: 'incident', incident: store.find('incidents', t.id, inc.id) });
      } catch (e) {
        process.stdout.write(`[investigate] ${job.incidentId}: ${e.message}\n`);
      }
    }
  } finally { investigating = false; }
}

app.use('/api', buildRouter({ store, engine, sim, auto, threatFeed, enrichment, queueInvestigation }));

// Warm the global map shortly after boot, then keep it fresh. Failures are
// logged and ignored — no internet access must never break the dashboard.
const warmFeed = (why) => threatFeed.get(false)
  .then((d) => {
    const ok = (d.sources || []).filter((x) => x.ok).length;
    process.stdout.write(`[threatfeed] ${why}: ${d.total || 0} indikator dari ${ok}/${(d.sources || []).length} sumber\n`);
  })
  .catch((e) => process.stdout.write(`[threatfeed] ${why} gagal: ${e.message}\n`));
if (threatFeed.enabled) {
  setTimeout(() => warmFeed('muat awal'), 4000).unref();
  setInterval(() => warmFeed('refresh'), Math.max(300000, threatFeed.ttl)).unref();
}

// Static SPA
// Browsers ask for /favicon.ico on their own; hand them the branded one.
app.get(['/favicon.ico', '/favicon.svg'], (req, res) => res.redirect(302, '/api/favicon'));
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => {
  if (req.path.startsWith('/api')) return res.status(404).json({ error: 'not found' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const server = http.createServer(app);

// ---- WebSocket hub ----
// Detached from a specific server so it can ride on whichever listener is
// active (HTTP, or HTTPS when TLS is on — the browser then uses wss://).
const wss = new WebSocketServer({ noServer: true });
function attachWs(srv) {
  srv.on('upgrade', (req, socket, head) => {
    let pathname = '/';
    try { pathname = new URL(req.url, 'http://x').pathname; } catch (_) {}
    if (pathname !== '/ws') { socket.destroy(); return; }
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
  });
}
const clients = new Set();
wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://x');
  const payload = auth.verify(url.searchParams.get('token'));
  if (!payload) { ws.close(4001, 'unauthenticated'); return; }
  ws.user = payload; ws.tenantId = url.searchParams.get('tenant') || null;
  clients.add(ws);
  ws.send(JSON.stringify({ type: 'hello', ts: Date.now() }));
  ws.on('message', (buf) => {
    try { const m = JSON.parse(buf.toString()); if (m.type === 'subscribe') ws.tenantId = m.tenant; } catch (_) {}
  });
  ws.on('close', () => clients.delete(ws));
});
function broadcast(tenantId, message) {
  const data = JSON.stringify(message);
  for (const ws of clients) {
    if (ws.readyState !== ws.OPEN) continue;
    if (ws.tenantId && tenantId && ws.tenantId !== tenantId) continue; // tenant isolation on the wire
    ws.send(data);
  }
}

// ---- Simulator -> correlation -> realtime push ----
sim.on('event', (ev) => {
  const incident = engine.ingest(ev);
  broadcast(ev.tenantId, { type: 'event', event: ev });
  if (incident) { broadcast(ev.tenantId, { type: 'incident', incident });
    const t = store.getTenant(ev.tenantId); if (t) { try { auto.evaluateIncident(t, incident); } catch (e) { console.error('[automation]', e.message); }
      queueInvestigation(t, incident); } }
});
sim.on('alert', (al) => {
  const t = store.getTenant(al.tenantId); if (!t) return;
  let hits = [];
  try { hits = applyIocMatches(store, t, al); } catch (e) { console.error('[ioc]', e.message); }
  const alert = store.find('alerts', t.id, al.id) || al;          // re-read: severity may have been raised
  // a confirmed IOC hit is NEVER silenced by a noise-suppression rule
  if (!hits.length && suppressIfMatched(t, alert)) return;
  broadcast(al.tenantId, { type: 'alert', alert });
  try { auto.evaluateAlert(t, alert); } catch (e) { console.error('[automation]', e.message); }
});

/** Auto-close + tag an alert that matches an active suppression rule. */
function suppressIfMatched(tenant, alert) {
  const rules = store.list('suppressions', tenant.id);
  if (!rules.length) return false;
  const hit = matchSuppression(alert, rules);
  if (!hit) return false;
  const ts = new Date().toISOString();
  store.update('alerts', tenant.id, alert.id, {
    status: 'completed', acknowledgedAt: alert.acknowledgedAt || ts, resolvedAt: ts,
    tags: [...new Set([...(alert.tags || []), 'suppressed'])], suppressedBy: hit.id,
  });
  store.update('suppressions', tenant.id, hit.id, { matched: (hit.matched || 0) + 1, lastMatch: ts });
  return true;
}

// Backfill demo tenants so charts are populated immediately.
const persistedSim = store.getSettings().simulatorEnabled;
const simEnabled = (persistedSim === null || persistedSim === undefined) ? config.simulator.enabled : persistedSim;
if (simEnabled) {
  store.listTenants().filter((t) => !connectorConfigured(t)).forEach((t) => sim.backfill(t.id, 140, (ev) => engine.ingest(ev)));
  store.save();
  sim.start();
} else { console.log('[simulator] disabled by saved setting (toggle in Settings to enable)'); }

// ---- Live UTMStack poller (auto-sync cases/alerts) ----
async function pollLiveTenants() {
  for (const t of store.listTenants()) {
    if (!connectorConfigured(t)) continue;
    const client = createConnector(t);
    try {
      const { items } = await client.searchAlerts([{ field: 'status', operator: 'IS_NOT', value: '5' }], { size: 25, sort: '@timestamp,desc' });
      let fresh = 0;
      for (const a of items) {
        if (!store.find('alerts', t.id, a.id)) {
          const alert = { ...a, tenantId: t.id, aiScore: null };
          store.push('alerts', t.id, alert);
          let iocHits = [];
          try { iocHits = applyIocMatches(store, t, alert); } catch (e) { console.error('[ioc]', e.message); }
          const cur = store.find('alerts', t.id, alert.id) || alert;
          if (!iocHits.length && suppressIfMatched(t, cur)) { fresh++; continue; }
          broadcast(t.id, { type: 'alert', alert: cur });
          notify.notify(store, 'alert', { tenantId: t.id, tenantName: t.name, severity: cur.severity,
            title: cur.name, host: cur.host, source: cur.source, technique: cur.technique }, config.publicBaseUrl);
          // feed correlation engine
          try { auto.evaluateAlert(t, alert); } catch (e) { console.error('[automation]', e.message); }
          const inc = engine.ingest({ ...alert, technique: alert.technique, tactic: alert.tactic || null });
          if (inc) { broadcast(t.id, { type: 'incident', incident: inc });
            try { auto.evaluateIncident(t, inc); } catch (e) { console.error('[automation]', e.message); }
            notify.notify(store, 'incident', { tenantId: t.id, tenantName: t.name, severity: inc.severity,
              title: inc.title, detail: `${inc.eventCount || 0} event terkorelasi` }, config.publicBaseUrl);
            queueInvestigation(t, inc); }
          fresh++;
        }
      }
      store.updateTenant(t.id, { connected: true, lastSync: new Date().toISOString() });
      if (fresh) process.stdout.write(`[poll] ${t.code}: +${fresh} alerts\n`);

      // ---- raw log lines for the Log Analysis stream ----
      if (typeof client.searchLogs === 'function') {
        try {
          const lr = await client.searchLogs([], { size: 50 });
          let newLogs = 0;
          for (const l of (lr.items || [])) {
            if (!l || !l.id || store.find('logs', t.id, l.id)) continue;
            const line = { ...l, tenantId: t.id };
            store.push('logs', t.id, line, 600);
            broadcast(t.id, { type: 'log', log: line });
            newLogs++;
          }
          if (newLogs) process.stdout.write(`[poll] ${t.code}: +${newLogs} log lines\n`);
        } catch (e) { process.stdout.write(`[poll] ${t.code}: log index unavailable (${e.message.slice(0, 60)})\n`); }
      }
    } catch (e) {
      store.updateTenant(t.id, { connected: false });
      process.stdout.write(`[poll] ${t.code}: UTMStack error ${e.message}\n`);
    }
  }
}
setInterval(pollLiveTenants, Math.max(5000, config.utmstack.pollMs)).unref();

// ---- Scheduled customer reports ----
// Checks once an hour and sends at most once per due window, so a restart
// inside the same hour does not send a customer two copies.
async function runReportSchedule() {
  const st = store.getSettings();
  const sc = st.reportSchedule || {};
  if (!sc.enabled) return;
  const smtp = st.smtp || {};
  if (!smtp.transport || smtp.transport === 'none') return;
  const now = new Date();
  if (now.getHours() !== (sc.hour ?? 7)) return;
  if (sc.frequency === 'weekly' && now.getDay() !== (sc.dayOfWeek ?? 1)) return;
  if (sc.frequency === 'monthly' && now.getDate() !== 1) return;
  const stamp = now.toISOString().slice(0, 13);
  if (sc.lastStamp === stamp) return;

  const results = [];
  for (const t of store.listTenants()) {
    if (!t.contactEmail) { results.push({ tenant: t.code, ok: false, error: 'tanpa contactEmail' }); continue; }
    try {
      const range = sc.range || '7d';
      const o = buildRouter.computeOverview(store, t.id, range);
      const pdf = await buildTenantReportPdf(t, o, range);
      await mailer.sendReport({
        to: t.contactEmail,
        subject: `Managed SOC Report — ${t.name} (${range})`,
        html: `<p>Terlampir laporan Managed SOC untuk periode ${range}.</p>`,
        attachments: [{ filename: `soc-report-${t.code}.pdf`, content: pdf }],
        smtpSettings: smtp,
      });
      store.push('reports', t.id, { id: 'rp_' + Date.now().toString(36), title: 'Managed SOC Report',
        range, createdAt: new Date().toISOString(), to: t.contactEmail, scheduled: true }, 200);
      store.audit(t.id, 'scheduler', 'report.scheduled_sent', { range, to: t.contactEmail });
      results.push({ tenant: t.code, ok: true });
    } catch (e) {
      results.push({ tenant: t.code, ok: false, error: (e.message || '').slice(0, 120) });
      store.audit(t.id, 'scheduler', 'report.scheduled_failed', { error: (e.message || '').slice(0, 120) });
    }
  }
  store.updateSettings({ reportSchedule: { ...sc, lastStamp: stamp, lastRunAt: new Date().toISOString(), lastResult: results } });
  process.stdout.write(`[report] terjadwal: ${results.filter((r) => r.ok).length}/${results.length} terkirim\n`);
}
setInterval(() => { runReportSchedule().catch((e) => process.stdout.write('[report] ' + e.message + '\n')); }, 15 * 60000).unref();

// ---- SLA watchdog: eskalasi otomatis saat target terlampaui ----
setInterval(() => {
  store.listTenants().forEach((t) => {
    try { const fired = auto.slaWatchdog(t); if (fired.length) process.stdout.write(`[sla] ${t.code}: ${fired.length} aksi otomatis\n`); }
    catch (e) { console.error('[sla]', e.message); }
  });
}, 60000).unref();

/**
 * Listeners.
 *
 * TLS off  : plain HTTP on config.port (unchanged behaviour).
 * TLS on   : HTTPS on config.tls.port. The HTTP port then either redirects to
 *            HTTPS (forceHttps, default) or keeps serving plain HTTP.
 *
 * The WebSocket hub is attached to whichever server actually terminates the
 * connection, so the realtime stream follows the same scheme (wss:// under TLS).
 */
let httpsServer = null;
let tlsInfo = null;

if (config.tls.enabled) {
  const res = tlsHelper.resolve({
    certFile: config.tls.certFile, keyFile: config.tls.keyFile,
    certDir: config.tls.certDir || path.join(config.dataDir || 'data', 'certs'),
    autoGenerate: config.tls.autoGenerate, hosts: config.tls.hosts,
  }, config.dataDir || 'data');

  if (res.error) {
    console.error('[tls] ' + res.error);
    console.error('[tls] TLS dimatikan; melanjutkan dengan HTTP saja.');
  } else {
    tlsInfo = res;
    try {
      httpsServer = https.createServer(tlsHelper.readPair(res), app);
    } catch (e) {
      console.error('[tls] gagal memuat sertifikat: ' + e.message);
      httpsServer = null;
    }
  }
}

if (httpsServer) {
  attachWs(httpsServer);

  // Ports below 1024 need root or CAP_NET_BIND_SERVICE. Rather than dying with
  // a raw EACCES, say exactly how to fix it and fall back to a high port so the
  // platform still comes up.
  httpsServer.on('error', (e) => {
    if (e && e.code === 'EACCES' && config.tls.port < 1024) {
      console.error(`[tls] tidak boleh bind port ${config.tls.port} (butuh root).`);
      console.error('[tls] pilih salah satu:');
      console.error('        sudo setcap cap_net_bind_service=+ep $(which node)   # izinkan port rendah');
      console.error('        atau jalankan lewat Docker (compose sudah memetakan 443)');
      console.error(`        atau set TLS_PORT=${config.tls.fallbackPort} di .env`);
      console.error(`[tls] sementara memakai port ${config.tls.fallbackPort}.`);
      httpsServer.listen(config.tls.fallbackPort, () => banner(config.tls.fallbackPort));
      return;
    }
    if (e && e.code === 'EADDRINUSE') {
      console.error(`[tls] port ${config.tls.port} sudah dipakai proses lain.`);
      return;
    }
    console.error('[tls] ' + (e && e.message ? e.message : e));
  });

  httpsServer.listen(config.tls.port, () => banner(config.tls.port));

  function banner(activePort) {
    const host = (config.tls.hosts && config.tls.hosts[0]) || 'localhost';
    const suffix = activePort === 443 ? '' : ':' + activePort;
    console.log('============================================================');
    console.log('  MSSP SOC AI Platform  |  Multi-SIEM: UTMStack / Wazuh / ELK');
    console.log(`  Web UI + API : https://${host}${suffix}`);
    console.log(`  WebSocket    : wss://${host}${suffix}/ws`);
    if (tlsInfo.selfSigned) {
      console.log('  TLS          : sertifikat self-signed' + (tlsInfo.reused ? ' (dipakai ulang)' : ' (baru dibuat)'));
      console.log('                 Browser memperingatkan sampai sertifikat dipercaya —');
      console.log('                 wajar untuk akses lewat IP tanpa domain.');
    } else {
      console.log('  TLS          : sertifikat yang Anda sediakan');
    }
    console.log(`  AI provider  : ${config.ai.provider}   Mail: ${config.mail.transport}   Simulator: ${config.simulator.enabled}`);
    console.log(`  Login        : ${config.bootstrap.email}  (see .env / docs for role logins)`);
    console.log('============================================================');
  }

  if (config.tls.forceHttps) {
    // Plain HTTP exists only to send browsers to HTTPS.
    const redirector = http.createServer((req, res) => {
      const host = String(req.headers.host || '').replace(/:\d+$/, '');
      const p = httpsServer.address() && httpsServer.address().port;
      const target = `https://${host}${p && p !== 443 ? ':' + p : ''}${req.url || '/'}`;
      res.writeHead(301, { Location: target, 'Content-Type': 'text/plain' });
      res.end('Redirecting to ' + target);
    });
    redirector.listen(config.port, () => {
      console.log(`  HTTP :${config.port} -> dialihkan ke HTTPS :${config.tls.port}`);
    });
  } else {
    // Default: HTTP tetap melayani aplikasi penuh, berdampingan dengan HTTPS.
    attachWs(server);
    server.listen(config.port, () => console.log(`  HTTP  :${config.port} juga melayani aplikasi (set FORCE_HTTPS=true untuk mengalihkan ke HTTPS)`));
  }
} else {
  attachWs(server);
  server.listen(config.port, () => {
    console.log('============================================================');
    console.log('  MSSP SOC AI Platform  |  Multi-SIEM: UTMStack / Wazuh / ELK');
    console.log(`  Web UI + API : http://localhost:${config.port}`);
    console.log(`  WebSocket    : ws://localhost:${config.port}/ws`);
    if (!config.tls.enabled) console.log('  TLS          : mati — set TLS_ENABLED=true di .env untuk HTTPS');
    console.log(`  AI provider  : ${config.ai.provider}   Mail: ${config.mail.transport}   Simulator: ${config.simulator.enabled}`);
    console.log(`  Login        : ${config.bootstrap.email}  (see .env / docs for role logins)`);
    console.log('============================================================');
  });
}

module.exports = { app, server, httpsServer, store, engine };
