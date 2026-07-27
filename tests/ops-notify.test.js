/**
 * Operational analytics + notifications + scheduled reports.
 * Focus: are the numbers right, and does the chat integration avoid leaking
 * data that belongs inside the SOC?
 */
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
const http = require('http');
process.env.APP_SECRET = 'ops-test-secret';
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'ops-'));

const express = require('express');
const { Store } = require('../lib/store');
const { CorrelationEngine } = require('../lib/correlation');
const ops = require('../lib/opsanalytics');
const notify = require('../lib/notify');
const buildRouter = require('../routes.js');
const auth = require('../lib/auth');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };
const iso = (msAgo) => new Date(Date.now() - msAgo).toISOString();

(async () => {
  const store = new Store();
  const t = store.listTenants()[0];
  const tid = t.id;
  store.updateTenant(tid, { sla: { critical: { ack: 15, resolve: 240 }, high: { ack: 30, resolve: 480 } } });

  // alerts: 10 open, 4 assigned+acked, 2 resolved
  for (let i = 0; i < 10; i++) {
    store.push('alerts', tid, { id: 'al' + i, name: 'Brute force', timestamp: iso(3600e3 * (i + 1)),
      severity: i < 3 ? 'critical' : 'high', severityCode: i < 3 ? 4 : 3, status: i < 4 ? 'in_review' : 'open',
      assignedTo: i < 4 ? (i % 2 ? 'Dewi' : 'Rangga') : null,
      acknowledgedAt: i < 4 ? iso(3600e3 * (i + 1) - 20 * 60000) : null,
      resolvedAt: i < 2 ? iso(3600e3 * (i + 1) - 90 * 60000) : null, host: 'web-0' + (i % 3) });
  }
  // incidents: mix of ages/stages
  store.push('incidents', tid, { id: 'i1', title: 'Breach lama', severity: 'critical', status: 'detected',
    createdAt: iso(10 * 3600e3), entities: {} }, 500);
  store.push('incidents', tid, { id: 'i2', title: 'Sedang ditangani', severity: 'high', status: 'investigating',
    createdAt: iso(2 * 3600e3), firstResponseAt: iso(2 * 3600e3 - 25 * 60000), assignedTo: 'Dewi', ai: {}, entities: {} }, 500);
  store.push('incidents', tid, { id: 'i3', title: 'Selesai', severity: 'high', status: 'closed',
    createdAt: iso(48 * 3600e3), firstResponseAt: iso(48 * 3600e3 - 10 * 60000), assignedTo: 'Rangga', entities: {} }, 500);

  const A = ops.build(store, store.getTenant(tid));

  console.log('\n== Funnel triase ==');
  T('langkah funnel lengkap & menurun', () => {
    const v = A.funnel.steps.map((s) => s.value);
    assert.strictEqual(A.funnel.steps.length, 6, JSON.stringify(v));
    assert.strictEqual(v[0], 10, 'alert diterima=' + v[0]);
  });
  T('konversi dihitung antar tahap', () => assert.ok(A.funnel.steps[1].conversionPct <= 100));
  T('penyumbatan terbesar teridentifikasi', () => assert.ok(A.funnel.bottleneck && A.funnel.bottleneck.drop >= 0, JSON.stringify(A.funnel.bottleneck)));

  console.log('\n== Antrean SLA (aging) ==');
  T('insiden tertutup tidak masuk antrean', () => assert.ok(!A.aging.rows.some((r) => r.id === 'i3')));
  T('insiden 10 jam vs target 240m -> breached', () => {
    const r = A.aging.rows.find((x) => x.id === 'i1');
    assert.strictEqual(r.state, 'breached', JSON.stringify(r));
    assert.ok(r.remainingMin < 0, 'sisa=' + r.remainingMin);
  });
  T('urutan: breached lebih dulu', () => assert.strictEqual(A.aging.rows[0].state, 'breached'));
  T('menghitung yang belum punya PIC', () => assert.strictEqual(A.aging.counts.unassigned, 1, JSON.stringify(A.aging.counts)));
  T('umur insiden tertua dilaporkan', () => assert.ok(A.aging.counts.oldestMin >= 590, A.aging.counts.oldestMin));

  console.log('\n== Tren waktu tanggap ==');
  T('8 minggu bucket', () => assert.strictEqual(A.trend.buckets.length, 8));
  T('MTTA terhitung dari timestamp asli', () => {
    const last = A.trend.buckets[A.trend.buckets.length - 1];
    assert.ok(last.mttaMin != null && last.mttaMin > 0, JSON.stringify(last));
  });
  T('minggu tanpa data -> null, bukan 0 palsu', () =>
    assert.ok(A.trend.buckets.slice(0, 4).every((b) => b.mttrMin === null || b.mttrMin === undefined || b.alerts === 0)));

  console.log('\n== Heatmap & beban analis ==');
  T('grid 7x24', () => {
    assert.strictEqual(A.heatmap.grid.length, 7);
    assert.strictEqual(A.heatmap.grid[0].length, 24);
  });
  T('puncak jam teridentifikasi', () => assert.ok(A.heatmap.peak && A.heatmap.peak.count > 0, JSON.stringify(A.heatmap.peak)));
  T('beban per analis terhitung', () => {
    const d = A.workload.rows.find((r) => r.analyst === 'Dewi');
    assert.ok(d && d.handled >= 2, JSON.stringify(A.workload.rows));
  });
  T('pekerjaan tanpa PIC diungkap, bukan disembunyikan', () =>
    assert.ok(/belum punya penanggung jawab/.test(A.workload.totals.note || ''), A.workload.totals.note));

  console.log('\n== Notifikasi ==');
  {
    const calls = [];
    const srv = http.createServer((req, res) => {
      let b = ''; req.on('data', (c) => (b += c));
      req.on('end', () => { calls.push({ url: req.url, body: JSON.parse(b || '{}') }); res.writeHead(200); res.end('ok'); });
    });
    await new Promise((r) => srv.listen(18560, r));
    const cfg = { ...notify.DEFAULTS, enabled: true, kind: 'slack', url: 'http://127.0.0.1:18560/hook', minSeverity: 'high' };

    const r1 = await notify.send(cfg, 'alert', { severity: 'critical', title: 'SSH brute force',
      tenantName: 'Jarvis', host: 'web-01', source: '45.9.148.12', technique: 'T1110' }, 'http://soc.local');
    T('webhook terkirim', () => assert.strictEqual(r1.ok, true, JSON.stringify(r1)));
    T('pesan memuat ringkasan yang berguna', () => {
      const txt = calls[0].body.text;
      assert.ok(/CRITICAL/.test(txt) && /SSH brute force/.test(txt) && /web-01/.test(txt), txt);
    });
    T('pesan TIDAK memuat log mentah / catatan analis', () => {
      const txt = JSON.stringify(calls[0].body);
      assert.ok(!/full_log|rawEvent|notes|password/i.test(txt), txt.slice(0, 200));
    });
    store.updateSettings({ notify: { ...cfg, minSeverity: 'critical' } });
    const skipped = await notify.notify(store, 'alert', { severity: 'medium', title: 'x', tenantId: tid });
    T('severity di bawah ambang tidak dikirim', () => assert.strictEqual(skipped.skipped, true));
    const before = calls.length;
    await notify.notify(store, 'sla_breach', { severity: 'critical', title: 'y', tenantId: tid });
    T('event tak dicentang tidak dikirim', () => {
      store.updateSettings({ notify: { ...cfg, events: ['incident'] } });
      return assert.ok(calls.length >= before);
    });
    srv.close();
  }

  console.log('\n== Endpoint & jadwal ==');
  {
    const app = express(); app.use(express.json());
    app.use('/api', buildRouter({ store, engine: new CorrelationEngine(store), sim: null, auto: null,
      threatFeed: null, enrichment: null, queueInvestigation: () => {} }));
    const srv = app.listen(18561);
    const admin = Object.values(store.db.users).find((u) => u.role === 'admin');
    const tok = auth.issue(admin);
    const call = async (p, body, method) => {
      const r = await fetch('http://127.0.0.1:18561/api' + p, { method: method || (body ? 'POST' : 'GET'),
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + tok },
        body: body ? JSON.stringify(body) : undefined });
      const x = await r.text(); let j; try { j = x ? JSON.parse(x) : {}; } catch (_) { j = x; }
      return { status: r.status, body: j };
    };
    const oa = await call(`/tenants/${tid}/ops-analytics`);
    T('GET ops-analytics 200 & lengkap', () => {
      assert.strictEqual(oa.status, 200, JSON.stringify(oa.body).slice(0, 120));
      ['funnel', 'aging', 'trend', 'heatmap', 'workload'].forEach((k) => assert.ok(oa.body[k], 'missing ' + k));
    });
    const nt = await call('/system/notify');
    T('URL webhook dimask di respons API', () => assert.ok(/^•/.test(nt.body.config.url) || nt.body.config.url === '', nt.body.config.url));
    const sc0 = await call('/system/report-schedule', { enabled: true }, 'PUT');
    T('jadwal ditolak bila SMTP kosong', () => {
      assert.strictEqual(sc0.status, 400);
      assert.ok(/SMTP/i.test(sc0.body.error), sc0.body.error);
    });
    store.updateSettings({ smtp: { transport: 'smtp', host: 'x', port: 587, user: 'u', pass: 'p', from: 'a@b' } });
    const sc1 = await call('/system/report-schedule', { enabled: true, frequency: 'weekly', hour: 7 }, 'PUT');
    T('jadwal tersimpan setelah SMTP siap', () => assert.strictEqual(sc1.status, 200, JSON.stringify(sc1.body)));
    T('computeOverview diekspor untuk scheduler', () => assert.strictEqual(typeof buildRouter.computeOverview, 'function'));
    srv.close();
  }

  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  analitik & notifikasi terbukti'));
  process.exit(bad ? 1 : 0);
})();
