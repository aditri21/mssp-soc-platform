/**
 * Auto-investigation + enrichment, advanced playbook conditions, and case
 * management. The privacy guard is the one that matters most: customer-internal
 * addresses must never leave the platform.
 */
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
process.env.APP_SECRET = 'inv-test-secret';
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'inv-'));

const express = require('express');
const { Store } = require('../lib/store');
const { CorrelationEngine } = require('../lib/correlation');
const { Enrichment } = require('../lib/enrichment');
const automation = require('../lib/automation');
const buildRouter = require('../routes.js');
const auth = require('../lib/auth');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };

(async () => {
  const store = new Store();
  const tid = store.listTenants()[0].id;

  console.log('\n== Enrichment: privasi customer ==');
  {
    // feed palsu berisi satu C2 publik yang dikenal
    const fakeFeed = { get: async () => ({ recent: [
      { target: '45.9.148.12', country: 'NL', malware: 'QakBot', status: 'online', kind: 'botnet_c2', port: 443 },
    ] }) };
    const en = new Enrichment({ threatFeed: fakeFeed });
    let sentOut = [];
    const origFeedGet = fakeFeed.get;
    fakeFeed.get = async () => { sentOut.push('feed'); return origFeedGet(); };

    const priv = await en.lookup(store, tid, '10.11.110.30');
    T('IP internal ditandai internal', () => assert.strictEqual(priv.verdict, 'internal'));
    T('IP internal TIDAK dikirim ke feed pihak ketiga', () => assert.strictEqual(sentOut.length, 0, 'ada panggilan keluar!'));
    T('alasan dijelaskan ke analis', () => assert.ok(/tidak dikirim/i.test(priv.note), priv.note));

    const pub = await en.lookup(store, tid, '45.9.148.12');
    T('IP publik berbahaya terdeteksi', () => {
      assert.strictEqual(pub.verdict, 'malicious');
      assert.strictEqual(pub.threat, 'QakBot');
      assert.strictEqual(pub.country, 'NL');
    });
    const unknown = await en.lookup(store, tid, '8.8.8.8');
    T('IP tak dikenal -> unknown, tidak diklaim aman', () => {
      assert.strictEqual(unknown.verdict, 'unknown');
      assert.ok(/belum tentu aman/i.test(unknown.note), unknown.note);
    });
    const before = sentOut.length;
    await en.lookup(store, tid, '45.9.148.12');
    T('hasil di-cache (tidak menghajar feed)', () => assert.strictEqual(sentOut.length, before));

    const inc = { entities: { sources: ['45.9.148.12', '10.11.110.30', '8.8.8.8'], hosts: ['web-01'] }, timeline: [] };
    const res = await en.enrichIncident(store, tid, inc);
    T('enrichIncident memisahkan internal vs publik', () => {
      assert.strictEqual(res.maliciousCount, 1, JSON.stringify(res));
      assert.strictEqual(res.internalCount, 1);
    });
    T('ringkasan menyebut ancaman konkret', () => assert.ok(/QakBot/.test(res.summary), res.summary));
    T('hostname tidak ikut dikirim keluar', () => assert.ok(!res.observables.some((o) => o.value === 'web-01')));
  }

  console.log('\n== Playbook: kondisi lanjutan ==');
  {
    const alert = { severity: 'critical', category: 'brute_force', riskScore: 82,
      source: '203.0.113.9', host: 'web-01', user: 'admin', timestamp: '2026-07-25T19:00:00Z' };
    T('none + in_cidr mengecualikan subnet kantor', () =>
      assert.strictEqual(automation.matches({ severity: ['critical'], none: [{ field: 'source', op: 'in_cidr', value: ['203.0.113.0/24'] }] }, alert, null), false));
    T('subnet lain tetap cocok', () =>
      assert.strictEqual(automation.matches({ severity: ['critical'], none: [{ field: 'source', op: 'in_cidr', value: ['10.0.0.0/8'] }] }, alert, null), true));
    T('any (OR) bekerja', () =>
      assert.strictEqual(automation.matches({ any: [{ field: 'user', op: 'eq', value: 'root' }, { field: 'user', op: 'eq', value: 'admin' }] }, alert, null), true));
    T('all (AND) menolak bila satu gagal', () =>
      assert.strictEqual(automation.matches({ all: [{ field: 'host', op: 'starts_with', value: 'web' }, { field: 'riskScore', op: 'gte', value: 95 }] }, alert, null), false));
    T('regex didukung', () =>
      assert.strictEqual(automation.matches({ all: [{ field: 'host', op: 'regex', value: '^web-\\d+$' }] }, alert, null), true));
    T('luar jam kerja (Sabtu 02:00 WIB)', () =>
      assert.strictEqual(automation.matches({ when: 'outside_business_hours' }, alert, null,
        { businessHours: { timezone: 'Asia/Jakarta', startHour: 9, endHour: 17 } }), true));
    T('playbook lama tanpa kondisi baru tetap jalan', () =>
      assert.strictEqual(automation.matches({ severity: ['critical'] }, alert, null), true));
    const sim = automation.simulate({ severity: ['critical'] }, [alert, { severity: 'low' }, { severity: 'critical' }]);
    T('simulate melaporkan cakupan', () => {
      assert.strictEqual(sim.matched, 2);
      assert.strictEqual(sim.total, 3);
      assert.ok(sim.samples.length >= 1);
    });
  }

  console.log('\n== Case management ==');
  {
    const app = express(); app.use(express.json());
    app.use('/api', buildRouter({ store, engine: new CorrelationEngine(store), sim: null, auto: null,
      threatFeed: null, enrichment: new Enrichment({ enabled: false }), queueInvestigation: () => {} }));
    const srv = app.listen(18540);
    const admin = Object.values(store.db.users).find((u) => u.role === 'admin');
    const tok = auth.issue(admin);
    const call = async (p, body, method) => {
      const r = await fetch('http://127.0.0.1:18540/api' + p, {
        method: method || (body ? 'POST' : 'GET'),
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + tok },
        body: body ? JSON.stringify(body) : undefined });
      const t = await r.text(); let j; try { j = t ? JSON.parse(t) : {}; } catch (_) { j = t; }
      return { status: r.status, body: j };
    };

    const inc = { id: 'inc_case1', tenantId: tid, title: 'Uji kasus', severity: 'high',
      status: 'detected', createdAt: new Date(Date.now() - 3600000).toISOString(), entities: {}, timeline: [] };
    store.push('incidents', tid, inc, 500);

    const note = await call(`/tenants/${tid}/incidents/inc_case1/case`, { action: 'note', note: 'Memeriksa log firewall' });
    T('catatan analis tersimpan', () => assert.strictEqual(note.status, 200, JSON.stringify(note.body)));
    T('firstResponseAt terisi otomatis', () => {
      const i = store.find('incidents', tid, 'inc_case1');
      assert.ok(i.firstResponseAt, 'kosong');
      assert.strictEqual(i.firstResponder, admin.name);
    });
    await call(`/tenants/${tid}/incidents/inc_case1/case`, { action: 'escalated', to: 'Tier 2', note: 'Perlu analisis mendalam' });
    T('eskalasi tercatat beserta tujuan', () => {
      const i = store.find('incidents', tid, 'inc_case1');
      assert.strictEqual(i.escalatedTo, 'Tier 2');
      assert.ok(i.escalatedAt);
    });
    const c = await call(`/tenants/${tid}/incidents/inc_case1/case`);
    T('timeline kasus berurutan & lengkap', () => {
      assert.strictEqual(c.body.activity.length, 2, JSON.stringify(c.body.activity));
      assert.strictEqual(c.body.activity[0].action, 'note');
      assert.strictEqual(c.body.activity[1].action, 'escalated');
    });
    T('metrik waktu tanggap dihitung', () =>
      assert.ok(c.body.metrics.timeToFirstResponseMin >= 59, JSON.stringify(c.body.metrics)));
    const badAct = await call(`/tenants/${tid}/incidents/inc_case1/case`, { action: 'hapus_semua' });
    T('aksi kasus di luar daftar ditolak', () => assert.strictEqual(badAct.status, 400));

    const s2 = await call(`/tenants/${tid}/policies/simulate`, { trigger: { severity: ['high'] }, scope: 'incidents' });
    T('endpoint simulate playbook bekerja', () => {
      assert.strictEqual(s2.status, 200, JSON.stringify(s2.body));
      assert.ok(s2.body.matched >= 1, JSON.stringify(s2.body));
    });
    const ai1 = await call('/system/auto-investigate');
    T('auto-investigasi aktif secara default', () => assert.strictEqual(ai1.body.enabled, true));
    const ai2 = await call('/system/auto-investigate', { enabled: false, minSeverity: 'high' }, 'PUT');
    T('pengaturan auto-investigasi bisa diubah', () => {
      assert.strictEqual(ai2.body.enabled, false);
      assert.strictEqual(ai2.body.minSeverity, 'high');
    });
    srv.close();
  }

  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  privasi & logika terbukti'));
  process.exit(bad ? 1 : 0);
})();
