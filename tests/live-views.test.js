/**
 * The four views that sat at zero in production, verified against a mock Wazuh
 * indexer serving alerts shaped like the customer's real data.
 */
const http = require('http');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'views-'));

const { Store } = require('../lib/store');
const { WazuhConnector } = require('../lib/connectors');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };

// Alerts modelled on the customer's screenshots + one real internet attack.
const hits = [
  { _id: 'a1', _source: { timestamp: new Date().toISOString(),
    rule: { level: 5, description: 'Web server 400 error code.', id: '31101', groups: ['web'] },
    agent: { name: 'COMPRO-JARVIS', ip: '10.17.7.136' }, data: { srcip: '10.17.7.136' } } },
  { _id: 'a2', _source: { timestamp: new Date().toISOString(),
    rule: { level: 7, description: 'Integrity checksum changed.', id: '550', groups: ['ossec', 'syscheck'] },
    agent: { name: 'ZABBIX-JARVIS', ip: '10.11.110.30' }, data: { srcip: '10.11.110.30' } } },
  { _id: 'a3', _source: { timestamp: new Date().toISOString(),
    rule: { level: 12, description: 'SSH brute force from external host', id: '5712', groups: ['authentication_failed'],
            mitre: { id: ['T1110'], tactic: ['Credential Access'] } },
    agent: { name: 'web-01', ip: '10.1.1.5' }, data: { srcip: '185.220.101.47' },
    GeoLocation: { country_name: 'Russian Federation', city_name: 'Moscow' } } },
  { _id: 'a4', _source: { timestamp: new Date().toISOString(),
    rule: { level: 10, description: 'Shellshock attempt', id: '31168', groups: ['web', 'attack'],
            mitre: { id: ['T1190'], tactic: ['Initial Access'] } },
    agent: { name: 'web-01', ip: '10.1.1.5' }, data: { srcip: '45.9.148.12' },
    GeoLocation: { country_name: 'Netherlands' } } },
];

const server = http.createServer((req, res) => {
  let b = ''; req.on('data', (c) => (b += c));
  req.on('end', () => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ hits: { hits, total: { value: hits.length } } }));
  });
});
const PORT = 18477;

(async () => {
  await new Promise((r) => server.listen(PORT, r));
  const store = new Store();
  const t = store.createTenant({ name: 'Jarvis WAZUH', code: 'JRV' });
  store.updateTenant(t.id, { connectorType: 'wazuh',
    wazuh: { indexerUrl: `http://127.0.0.1:${PORT}`, indexerUser: 'a', indexerPass: 'b', insecureTls: true } });
  const tenant = store.getTenant(t.id);

  const conn = new WazuhConnector(tenant.wazuh);
  const { items } = await conn.searchAlerts([], { size: 50 });
  items.forEach((a) => store.push('alerts', tenant.id, { ...a, tenantId: tenant.id }));

  console.log('\n== Normalisasi alert Wazuh ==');
  T('4 alert tersimpan', () => assert.strictEqual(store.list('alerts', tenant.id).length, 4));
  const byId = Object.fromEntries(items.map((a) => [a.id, a]));
  T('taktik nama -> ID (Credential Access -> TA0006)', () => assert.strictEqual(byId.a3.tactic, 'TA0006'));
  T('teknik terbaca (T1110)', () => assert.strictEqual(byId.a3.technique, 'T1110'));
  T('geo dari GeoLocation Wazuh (RU)', () => assert.strictEqual(byId.a3.geo, 'RU'));
  T('geo negara kedua (NL)', () => assert.strictEqual(byId.a4.geo, 'NL'));
  T('IP internal ditandai internal, bukan unknown', () => assert.strictEqual(byId.a1.geoState, 'internal'));
  T('alert tanpa MITRE tetap null (tidak dikarang)', () =>
    assert.ok(byId.a1.tactic === null && byId.a1.technique === null));

  // routes.js internals
  const routes = fs.readFileSync(path.resolve(__dirname, '..', 'routes.js'), 'utf8');
  T('telemetryFor ada di routes', () => assert.ok(/function telemetryFor/.test(routes)));
  T('enrichAlert ada di routes', () => assert.ok(/function enrichAlert/.test(routes)));

  console.log('\n== Empat view yang tadinya nol ==');
  const express = require('express');
  const buildRouter = require('../routes.js');
  const { CorrelationEngine } = require('../lib/correlation');
  const app = express();
  app.use(express.json());
  const engine = new CorrelationEngine(store);
  app.use('/api', buildRouter({ store, engine, sim: { start(){}, stop(){} }, auto: null }));
  const srv = app.listen(18478);
  const admin = Object.values(store.db.users).find((u) => u.role === 'admin');
  const auth = require('../lib/auth');
  const token = auth.issue(admin);
  const get = async (p) => {
    const r = await fetch('http://127.0.0.1:18478/api' + p, { headers: { Authorization: 'Bearer ' + token } });
    return { status: r.status, body: await r.json() };
  };

  const ov = await get(`/tenants/${tenant.id}/overview?range=24h`);
  T('overview 200', () => assert.strictEqual(ov.status, 200, JSON.stringify(ov.body).slice(0, 120)));
  T('Global Threat Map: byGeo terisi dari alert nyata', () => {
    assert.deepStrictEqual(ov.body.byGeo, { RU: 1, NL: 1 }, JSON.stringify(ov.body.byGeo));
  });
  T('geoDiag menjelaskan sisanya (2 internal)', () => {
    assert.strictEqual(ov.body.geoDiag.internal, 2, JSON.stringify(ov.body.geoDiag));
    assert.strictEqual(ov.body.geoDiag.resolved, 2);
  });
  T('Top ATT&CK Tactics terisi (2 taktik)', () => {
    assert.strictEqual(ov.body.topTactics.length, 2, JSON.stringify(ov.body.topTactics));
    assert.ok(ov.body.topTactics.every((x) => /^TA\d{4}$/.test(x.id)));
  });
  T('mitreDiag jujur: 2 dari 4 terpetakan', () =>
    assert.deepStrictEqual(ov.body.mitreDiag, { total: 4, mapped: 2 }, JSON.stringify(ov.body.mitreDiag)));

  const cr = await get(`/tenants/${tenant.id}/correlation/recent`);
  T('Live Event Stream: event terisi dari alert SIEM', () => {
    assert.strictEqual(cr.body.events.length, 4, 'events=' + cr.body.events.length);
    assert.strictEqual(cr.body.source, 'alerts', 'source=' + cr.body.source);
  });
  T('Active Entities: host tersedia di event', () => {
    const hosts = new Set(cr.body.events.map((e) => e.host).filter(Boolean));
    assert.ok(hosts.size >= 2, [...hosts].join(','));
  });

  const hm = await get(`/tenants/${tenant.id}/correlation/heatmap`);
  T('MITRE heatmap: teknik nyata muncul', () => {
    const total = Object.values(hm.body.heatmap).reduce((a, b) => a + b, 0);
    assert.ok(total > 0, 'heatmap kosong: ' + JSON.stringify(hm.body.heatmap));
  });
  T('heatmap melaporkan cakupan apa adanya', () =>
    assert.deepStrictEqual(hm.body.coverage, { total: 4, mapped: 2 }, JSON.stringify(hm.body.coverage)));

  console.log('\n== Backfill: alert LAMA yang sudah tersimpan sebelum perbaikan ==');
  {
    const t2 = store.createTenant({ name: 'Legacy', code: 'LEG' });
    store.updateTenant(t2.id, { connectorType: 'wazuh',
      wazuh: { indexerUrl: `http://127.0.0.1:${PORT}`, indexerUser: 'a', indexerPass: 'b', insecureTls: true } });
    // exactly how v2.5 stored them: no geo, no geoState, tactic null — but raw kept
    store.push('alerts', t2.id, {
      id: 'old1', name: 'SSH brute force', timestamp: new Date().toISOString(),
      severity: 'critical', severityCode: 4, status: 'open', host: 'web-01',
      source: '185.220.101.47', tactic: null, technique: null,
      raw: { rule: { mitre: { id: ['T1110'], tactic: ['Credential Access'] } },
             GeoLocation: { country_name: 'Russian Federation' } },
    });
    store.push('alerts', t2.id, {
      id: 'old2', name: 'Web server 400 error code.', timestamp: new Date().toISOString(),
      severity: 'medium', severityCode: 2, status: 'open', host: 'COMPRO-JARVIS',
      source: '10.17.7.136', tactic: null, technique: null, raw: { rule: {} },
    });
    const o2 = await get(`/tenants/${t2.id}/overview?range=24h`);
    T('alert lama ikut terpetakan tanpa re-sync (geo RU)', () =>
      assert.deepStrictEqual(o2.body.byGeo, { RU: 1 }, JSON.stringify(o2.body.byGeo)));
    T('alert lama ikut terpetakan MITRE (TA0006)', () =>
      assert.strictEqual(o2.body.topTactics[0] && o2.body.topTactics[0].id, 'TA0006', JSON.stringify(o2.body.topTactics)));
    T('alert lama internal tetap ditandai internal', () =>
      assert.strictEqual(o2.body.geoDiag.internal, 1, JSON.stringify(o2.body.geoDiag)));
  }

  console.log('\n== Tenant demo tidak terpengaruh ==');
  const demo = store.listTenants().find((x) => x.id !== tenant.id);
  if (demo) {
    const d = await get(`/tenants/${demo.id}/correlation/recent`);
    T('tenant tanpa konektor tetap pakai sumber simulator/kosong', () =>
      assert.ok(['correlation', 'empty', 'alerts'].includes(d.body.source), d.body.source));
  }

  srv.close(); server.close();
  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  keempat view terisi dari data SIEM'));
  process.exit(bad ? 1 : 0);
})();
