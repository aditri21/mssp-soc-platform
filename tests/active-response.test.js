/**
 * Active Response safety + execution tests.
 * A mock Wazuh API records EVERY request, so we can assert not just what was
 * sent but — more importantly — what was never sent.
 */
const http = require('http');
const assert = require('assert');
const path = require('path');
const os = require('os');
const fs = require('fs');

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'ar-test-'));
const { Store } = require('../lib/store');
const R = require('../lib/response');

const calls = [];
let agentDb = [{ id: '007', name: 'web-01', ip: '203.0.113.10', status: 'active' }];
let arStatus = 200;

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    calls.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : null });
    const send = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
    if (req.url.startsWith('/security/user/authenticate')) { res.writeHead(200); return res.end('mock-jwt-token'); }
    if (req.url.startsWith('/manager/info')) return send(200, { data: { affected_items: [{ version: 'v4.9.0' }] } });
    if (req.url.startsWith('/agents')) {
      const u = new URL('http://x' + req.url);
      const q = u.searchParams.get('name') || u.searchParams.get('ip') || u.searchParams.get('search');
      const items = q ? agentDb.filter((a) => a.name === q || a.ip === q) : agentDb;
      return send(200, { data: { affected_items: items, total_affected_items: items.length } });
    }
    if (req.url.startsWith('/active-response')) {
      if (arStatus >= 300) return send(arStatus, { message: 'command not found' });
      return send(200, { data: { affected_items: ['007'], failed_items: [], total_affected_items: 1 }, message: 'AR command sent' });
    }
    send(404, { message: 'no route' });
  });
});

const PORT = 18455;
let ok = 0, bad = 0;
const T = (name, fn) => {
  try { fn(); ok++; console.log('  OK  ' + name); }
  catch (e) { bad++; console.log('  XX  ' + name + '\n        ' + e.message); }
};

function mkTenant(store, over = {}) {
  const t = store.createTenant({ name: 'T', code: 'T', wazuh: {} });
  store.updateTenant(t.id, {
    connectorType: 'wazuh',
    wazuh: { apiUrl: `http://127.0.0.1:${PORT}`, apiUser: 'wazuh', apiPass: 'x', insecureTls: true },
    response: { mode: 'live', maxPerHour: 10, ...over },
  });
  return store.getTenant(t.id);
}
const approval = (over = {}) => ({ id: 'ap_1', action: 'block_ip', target: '45.9.148.12', host: 'web-01', status: 'approved', ...over });
const arCalls = () => calls.filter((c) => c.url.startsWith('/active-response') && c.method === 'PUT');

(async () => {
  await new Promise((r) => server.listen(PORT, r));
  const store = new Store();


  console.log('\n== Guard: apa yang TIDAK boleh terkirim ==');
  for (const [label, ap, over] of [
    ['IP privat 192.168.1.10 ditolak', approval({ target: '192.168.1.10' }), {}],
    ['IP privat 10.0.0.5 ditolak', approval({ target: '10.0.0.5' }), {}],
    ['loopback 127.0.0.1 ditolak', approval({ target: '127.0.0.1' }), {}],
    ['link-local 169.254.1.1 ditolak', approval({ target: '169.254.1.1' }), {}],
    ['CGNAT 100.64.0.1 ditolak', approval({ target: '100.64.0.1' }), {}],
    ['multicast 224.0.0.1 ditolak', approval({ target: '224.0.0.1' }), {}],
    ['bukan IP ("not-an-ip") ditolak', approval({ target: 'not-an-ip' }), {}],
    ['TEST-NET 203.0.113.77 (RFC5737) ditolak', approval({ target: '203.0.113.77' }), {}],
    ['target kosong ditolak', approval({ target: '' }), {}],
    ['IP dalam allowlist CIDR ditolak', approval({ target: '45.9.148.12' }), { ipAllowlist: ['45.9.148.0/24'] }],
    ['akun terproteksi "root" ditolak', approval({ action: 'disable_user', target: 'root' }), {}],
    ['host terproteksi pola "dc-*" ditolak', approval({ action: 'isolate_host', target: 'dc-01' }), { protectedHosts: ['dc-*'], commands: { isolate_host: '!isolate.sh' } }],
  ]) {
    const before = arCalls().length;
    const t = mkTenant(store, over);
    const rec = await R.executeApproval(store, t, ap, 'tester');
    T(label, () => {
      assert.strictEqual(rec.status, 'blocked', `status=${rec.status} (${rec.reason})`);
      assert.strictEqual(arCalls().length, before, 'ADA perintah terkirim padahal harus diblokir!');
    });
  }

  {
    const t = mkTenant(store);
    const before = arCalls().length;
    const rec = await R.executeApproval(store, t, approval({ target: '127.0.0.1', host: 'unknown-host' }));
    T('agent tak ditemukan -> blocked, BUKAN broadcast ke semua agent', () => {
      assert.strictEqual(arCalls().length, before, 'perintah terkirim tanpa agent yang jelas!');
    });
  }
  {
    const t = mkTenant(store);
    const rec = await R.executeApproval(store, t, approval({ target: '45.9.148.12', host: 'host-tidak-ada' }));
    T('host tidak dikenal -> reason=agent_unresolved', () =>
      assert.strictEqual(rec.reason, 'agent_unresolved', 'reason=' + rec.reason));
  }
  {
    const t = store.createTenant({ name: 'Infra', code: 'INF', wazuh: {} });
    store.updateTenant(t.id, {
      connectorType: 'wazuh',
      wazuh: { apiUrl: 'https://45.9.148.99:55000', apiUser: 'w', apiPass: 'x', insecureTls: true },
      response: { mode: 'live' },
    });
    const before = arCalls().length;
    const rec = await R.executeApproval(store, store.getTenant(t.id), approval({ target: '45.9.148.99' }));
    T('IP infrastruktur SIEM sendiri ditolak (reason=own_infrastructure)', () => {
      assert.strictEqual(rec.reason, 'own_infrastructure', 'reason=' + rec.reason);
      assert.strictEqual(arCalls().length, before);
    });
  }

  {
    const before = arCalls().length;
    const t = mkTenant(store, { mode: 'live' });
    const rec = await R.executeApproval(store, t, approval({ action: 'isolate_host', target: 'web-01' }));
    T('isolate_host tanpa skrip kustom -> blocked, tidak diam-diam jadi block IP', () => {
      assert.strictEqual(rec.reason, 'no_command', 'reason=' + rec.reason);
      assert.ok(/tidak punya skrip isolasi/.test(rec.detail), rec.detail);
      assert.strictEqual(arCalls().length, before);
    });
  }
  {
    const t = mkTenant(store, { mode: 'live', commands: { isolate_host: '!isolate.sh' } });
    const rec = await R.executeApproval(store, t, approval({ action: 'isolate_host', target: 'web-01' }));
    T('isolate_host dengan skrip kustom -> pakai IP agent, bukan hostname', () => {
      assert.strictEqual(rec.status, 'executed', rec.detail);
      assert.strictEqual(rec.payload.alert.data.srcip, '203.0.113.10', 'srcip=' + rec.payload.alert.data.srcip);
    });
  }

  console.log('\n== Mode eksekusi ==');
  {
    const before = arCalls().length;
    const t = mkTenant(store, { mode: 'off' });
    const rec = await R.executeApproval(store, t, approval());
    T('mode off -> skipped, nol request', () => {
      assert.strictEqual(rec.status, 'skipped');
      assert.strictEqual(arCalls().length, before);
    });
  }
  {
    const before = arCalls().length;
    const t = mkTenant(store, { mode: 'dry_run' });
    const rec = await R.executeApproval(store, t, approval());
    T('mode dry_run -> payload dibangun, TIDAK dikirim', () => {
      assert.strictEqual(rec.status, 'dry_run', 'status=' + rec.status + ' ' + rec.detail);
      assert.strictEqual(arCalls().length, before, 'dry_run mengirim perintah!');
      assert.ok(rec.payload && rec.payload.alert.data.srcip === '45.9.148.12', 'payload srcip salah');
      assert.strictEqual(rec.agentId, '007', 'agent belum di-resolve saat dry run');
    });
  }

  console.log('\n== Eksekusi live: bentuk payload ==');
  {
    const t = mkTenant(store, { mode: 'live' });
    const rec = await R.executeApproval(store, t, approval());
    const last = arCalls().slice(-1)[0];
    T('live -> status executed', () => assert.strictEqual(rec.status, 'executed', rec.detail));
    T('URL selalu memuat agents_list spesifik', () => {
      assert.ok(last, 'tidak ada request');
      assert.ok(/agents_list=007/.test(last.url), 'url=' + last.url);
    });
    T('body: command = firewall-drop0', () => assert.strictEqual(last.body.command, 'firewall-drop0'));
    T('body: alert.data.srcip = target', () => assert.strictEqual(last.body.alert.data.srcip, '45.9.148.12'));
    T('body: custom=false untuk perintah non-"!"', () => assert.strictEqual(last.body.custom, false));
    T('autoRevertAt terisi dari timeoutSec', () => assert.ok(rec.autoRevertAt, 'kosong'));
  }
  {
    const t = mkTenant(store, { mode: 'live', commands: { disable_user: 'disable-account0' } });
    const rec = await R.executeApproval(store, t, approval({ action: 'disable_user', target: 'attacker01', host: 'web-01' }));
    const last = arCalls().slice(-1)[0];
    T('disable_user memakai alert.data.dstuser', () => {
      assert.strictEqual(rec.status, 'executed', rec.detail);
      assert.strictEqual(last.body.alert.data.dstuser, 'attacker01');
    });
  }
  {
    const t = mkTenant(store, { mode: 'live', commands: { block_ip: '!custom-block.sh' } });
    const rec = await R.executeApproval(store, t, approval());
    const last = arCalls().slice(-1)[0];
    T('perintah diawali "!" -> custom=true', () => assert.strictEqual(last.body.custom, true));
  }

  console.log('\n== Rate limit & kegagalan ==');
  {
    const t = mkTenant(store, { mode: 'live', maxPerHour: 2 });
    const r1 = await R.executeApproval(store, t, approval());
    const r2 = await R.executeApproval(store, t, approval());
    const before = arCalls().length;
    const r3 = await R.executeApproval(store, t, approval());
    T('eksekusi ke-3 melewati batas 2/jam -> blocked', () => {
      assert.strictEqual(r3.status, 'blocked', 'status=' + r3.status);
      assert.strictEqual(r3.reason, 'rate_limited');
      assert.strictEqual(arCalls().length, before, 'tetap mengirim setelah rate limit');
    });
  }
  {
    arStatus = 500;
    const t = mkTenant(store, { mode: 'live' });
    const rec = await R.executeApproval(store, t, approval());
    T('Wazuh membalas error -> status failed (tidak diklaim sukses)', () =>
      assert.strictEqual(rec.status, 'failed', 'status=' + rec.status));
    arStatus = 200;
  }

  console.log('\n== Revert ==');
  {
    const t = mkTenant(store, { mode: 'live' });
    const rec = await R.executeApproval(store, t, approval());
    const rv = await R.revertExecution(store, t, rec.id, 'tester', 'sudah dicabut manual');
    T('revert manual tercatat + memberi perintah konkret', () => {
      assert.strictEqual(rv.revertStatus, 'reverted_manually');
      assert.ok(/iptables -D INPUT -s 45\.9\.148\.12/.test(rv.revertNote), rv.revertNote);
    });
  }
  {
    const t = mkTenant(store, { mode: 'live', revertCommands: { block_ip: '!firewall-drop-undo' } });
    const rec = await R.executeApproval(store, t, approval());
    const before = arCalls().length;
    const rv = await R.revertExecution(store, t, rec.id, 'tester');
    T('revert dengan perintah undo kustom -> benar-benar dikirim', () => {
      assert.strictEqual(arCalls().length, before + 1, 'undo tidak dikirim');
      assert.strictEqual(rv.revertStatus, 'reverted');
      assert.strictEqual(arCalls().slice(-1)[0].body.command, '!firewall-drop-undo');
    });
  }

  console.log('\n== Preflight ==');
  {
    const t = mkTenant(store, { mode: 'dry_run' });
    const pf = await R.preflight(store, t);
    T('preflight mendeteksi versi manager', () =>
      assert.ok(pf.checks.some((c) => c.ok && /v4\.9\.0/.test(c.detail || '')), JSON.stringify(pf.checks)));
    T('preflight menandai mode non-live secara jujur', () =>
      assert.ok(pf.checks.some((c) => c.label === 'Mode eksekusi' && !c.ok)));
  }

  console.log('\n== Audit ==');
  {
    const t = mkTenant(store, { mode: 'live' });
    await R.executeApproval(store, t, approval());
    const aud = store.list('audit', t.id).filter((a) => String(a.action).startsWith('response.'));
    T('setiap eksekusi meninggalkan jejak audit', () => assert.ok(aud.length > 0, 'audit kosong'));
  }

  server.close();
  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  semua guard terbukti'));
  console.log(`Total PUT /active-response sepanjang tes: ${arCalls().length}`);
  process.exit(bad ? 1 : 0);
})();
