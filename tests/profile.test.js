/**
 * Self-service profile editing. Email is a login identity, and the avatar goes
 * into a JSON store, so both need real validation rather than trust.
 */
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
process.env.APP_SECRET = 'profile-test-secret';
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'pf-'));

const express = require('express');
const { Store } = require('../lib/store');
const { CorrelationEngine } = require('../lib/correlation');
const buildRouter = require('../routes.js');
const auth = require('../lib/auth');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };
const PNG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==';

(async () => {
  const store = new Store();
  const app = express(); app.use(express.json({ limit: '2mb' }));
  app.use('/api', buildRouter({ store, engine: new CorrelationEngine(store), sim: null, auto: null, threatFeed: null }));
  const srv = app.listen(18580);
  const analyst = Object.values(store.db.users).find((u) => u.role === 'analyst');
  const admin = Object.values(store.db.users).find((u) => u.role === 'admin');
  const tok = auth.issue(analyst);
  const put = async (body, t2) => {
    const r = await fetch('http://127.0.0.1:18580/api/auth/profile', { method: 'PUT',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + (t2 || tok) },
      body: JSON.stringify(body) });
    const x = await r.text(); let j; try { j = JSON.parse(x); } catch (_) { j = x; }
    return { status: r.status, body: j };
  };

  console.log('\n== Ubah nama & email ==');
  const r1 = await put({ name: 'Dewi Lestari' });
  T('nama tersimpan', () => {
    assert.strictEqual(r1.status, 200, JSON.stringify(r1.body));
    assert.strictEqual(store.db.users[analyst.id].name, 'Dewi Lestari');
  });
  T('respons mengembalikan user terbaru', () => assert.strictEqual(r1.body.user.name, 'Dewi Lestari'));
  const r2 = await put({ name: 'D' });
  T('nama terlalu pendek ditolak', () => assert.strictEqual(r2.status, 400));
  const r3 = await put({ email: 'dewi@tridinet.com' });
  T('email baru tersimpan (lowercase)', () => {
    assert.strictEqual(r3.status, 200, JSON.stringify(r3.body));
    assert.strictEqual(store.db.users[analyst.id].email, 'dewi@tridinet.com');
  });
  T('login memakai email baru berhasil', () => assert.ok(store.authenticate('dewi@tridinet.com', 'Analyst!2026')));
  const r4 = await put({ email: admin.email });
  T('email milik akun lain ditolak (409)', () => {
    assert.strictEqual(r4.status, 409, JSON.stringify(r4.body));
    assert.ok(/sudah dipakai/i.test(r4.body.error), r4.body.error);
  });
  T('email lama tidak berubah setelah ditolak', () => assert.strictEqual(store.db.users[analyst.id].email, 'dewi@tridinet.com'));
  const r5 = await put({ email: 'bukan-email' });
  T('format email salah ditolak', () => assert.strictEqual(r5.status, 400));

  console.log('\n== Foto profil ==');
  const r6 = await put({ avatarDataUrl: PNG });
  T('foto PNG diterima', () => {
    assert.strictEqual(r6.status, 200, JSON.stringify(r6.body));
    assert.strictEqual(store.db.users[analyst.id].avatarDataUrl, PNG);
  });
  T('avatar ikut di publicUser', () => assert.strictEqual(r6.body.user.avatarDataUrl, PNG));
  const r7 = await put({ avatarDataUrl: 'data:text/html;base64,PHNjcmlwdD4=' });
  T('berkas non-gambar ditolak', () => {
    assert.strictEqual(r7.status, 400);
    assert.ok(/gambar/i.test(r7.body.error), r7.body.error);
  });
  const r8 = await put({ avatarDataUrl: 'data:image/png;base64,' + 'A'.repeat(400001) });
  T('foto terlalu besar ditolak (413)', () => assert.strictEqual(r8.status, 413));
  const r9 = await put({ avatarDataUrl: '' });
  T('foto bisa dihapus', () => assert.strictEqual(store.db.users[analyst.id].avatarDataUrl, ''));

  console.log('\n== Batas kewenangan ==');
  const r10 = await put({ role: 'admin', tenantScope: '*' });
  T('tidak bisa menaikkan peran sendiri', () => {
    assert.strictEqual(store.db.users[analyst.id].role, 'analyst', 'peran berubah!');
  });
  T('tidak bisa memperluas akses tenant sendiri', () =>
    assert.notStrictEqual(store.db.users[analyst.id].tenantScope, '*'));
  const r11 = await put({ password: 'BypassPassword!2026' });
  T('tidak bisa ganti password lewat endpoint profil', () =>
    assert.ok(!store.authenticate('dewi@tridinet.com', 'BypassPassword!2026'), 'password tertimpa!'));
  T('password lama masih berlaku', () => assert.ok(store.authenticate('dewi@tridinet.com', 'Analyst!2026')));

  srv.close();
  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  validasi profil terbukti'));
  process.exit(bad ? 1 : 0);
})();
