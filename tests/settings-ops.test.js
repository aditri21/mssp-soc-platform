/**
 * Retention, backup/restore and self-service password change.
 * These all touch data the customer cannot get back if we get them wrong,
 * so the tests focus on the destructive paths.
 */
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'ops-'));
process.env.DATA_DIR = DATA;

const express = require('express');
const { Store, verifyPassword } = require('../lib/store');
const { CorrelationEngine } = require('../lib/correlation');
const buildRouter = require('../routes.js');
const auth = require('../lib/auth');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };

(async () => {
  const store = new Store();
  const app = express(); app.use(express.json({ limit: '8mb' }));
  app.use('/api', buildRouter({ store, engine: new CorrelationEngine(store), sim: null, auto: null, threatFeed: null }));
  const srv = app.listen(18510);
  const admin = Object.values(store.db.users).find((u) => u.role === 'admin');
  const analyst = Object.values(store.db.users).find((u) => u.role === 'analyst');
  const tokA = auth.issue(admin), tokAn = auth.issue(analyst);
  const call = async (p, opt = {}, tok = tokA) => {
    const r = await fetch('http://127.0.0.1:18510/api' + p, {
      ...opt, headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json', ...(opt.headers || {}) },
      body: opt.body ? JSON.stringify(opt.body) : undefined });
    const t = await r.text(); let j; try { j = t ? JSON.parse(t) : {}; } catch (_) { j = t; }
    return { status: r.status, body: j, raw: t };
  };
  const tid = store.listTenants()[0].id;

  console.log('\n== Retensi: batas benar-benar berlaku ==');
  {
    await call('/system/retention', { method: 'PUT', body: { alerts: 50 } });
    for (let i = 0; i < 80; i++) store.push('alerts', tid, { id: 'a' + i, timestamp: new Date().toISOString(), status: 'open' });
    T('batas baru dipatuhi (80 didorong -> 50 tersimpan)', () =>
      assert.strictEqual(store.list('alerts', tid).length, 50, 'n=' + store.list('alerts', tid).length));
    T('yang tersimpan adalah yang TERBARU', () =>
      assert.strictEqual(store.list('alerts', tid)[0].id, 'a79'));
    const st = await call('/system/storage');
    const col = st.body.collections.find((c) => c.name === 'alerts');
    T('storage melaporkan tenant yang PENUH', () => assert.ok(col.full >= 1, JSON.stringify(col)));
  }
  {
    // cap lama di call-site (mis. 1200) tidak boleh menang atas setelan
    await call('/system/retention', { method: 'PUT', body: { correlations: 60 } });
    for (let i = 0; i < 100; i++) store.push('correlations', tid, { id: 'c' + i, timestamp: new Date().toISOString() }, 800);
    T('setelan mengalahkan cap hardcoded di pemanggil', () =>
      assert.strictEqual(store.list('correlations', tid).length, 60, 'n=' + store.list('correlations', tid).length));
  }

  console.log('\n== Audit: kebijakan anti-hilang ==');
  {
    await call('/system/retention', { method: 'PUT', body: { audit: 50, auditPolicy: 'keep' } });
    store.db.audit[tid] = [];
    for (let i = 0; i < 120; i++) store.audit(tid, 'tester', 'test.keep', { i });
    T('policy keep -> tidak dipangkas walau jauh melewati batas', () =>
      assert.strictEqual(store.list('audit', tid).length, 120, 'n=' + store.list('audit', tid).length));
    T('batas di bawah 50 ditolak (lantai aman)', async () => {
      const r = await call('/system/retention', { method: 'PUT', body: { audit: 10 } });
      assert.strictEqual(r.body.retention.audit, 50, JSON.stringify(r.body.retention));
    });
  }
  {
    store.db.audit[tid] = [];
    await call('/system/retention', { method: 'PUT', body: { audit: 50, auditPolicy: 'archive' } });
    for (let i = 0; i < 130; i++) store.audit(tid, 'tester', 'test.archive', { i });
    T('policy archive -> memori dipangkas ke batas', () =>
      assert.strictEqual(store.list('audit', tid).length, 50, 'n=' + store.list('audit', tid).length));
    const f = path.join(DATA, 'audit-archive', tid + '.jsonl');
    T('policy archive -> entri lama tersimpan ke berkas', () => {
      assert.ok(fs.existsSync(f), 'berkas arsip tidak dibuat');
      const lines = fs.readFileSync(f, 'utf8').trim().split('\n').filter(Boolean);
      assert.ok(lines.length >= 70, 'baris arsip=' + lines.length);
      JSON.parse(lines[0]);   // harus JSON valid
    });
    const st = await call('/system/storage');
    T('storage melaporkan ukuran arsip', () => assert.ok(st.body.archive.bytes > 0, JSON.stringify(st.body.archive)));
  }

  console.log('\n== Backup & Restore ==');
  let backup;
  {
    const r = await fetch('http://127.0.0.1:18510/api/system/backup', { headers: { Authorization: 'Bearer ' + tokA } });
    const text = await r.text();
    backup = JSON.parse(text);
    T('backup terunduh sebagai lampiran', () =>
      assert.ok(/attachment; filename=/.test(r.headers.get('content-disposition') || ''), r.headers.get('content-disposition')));
    T('backup memuat tenant & user', () =>
      assert.ok(backup._meta.tenants >= 1 && backup._meta.users >= 1, JSON.stringify(backup._meta)));
  }
  {
    const before = store.listTenants().length;
    store.createTenant({ name: 'Sesudah Backup', code: 'AFT' });
    assert.strictEqual(store.listTenants().length, before + 1);
    const r = await call('/system/restore', { method: 'POST', body: backup });
    T('restore mengembalikan kondisi sebelumnya', () => {
      assert.strictEqual(r.status, 200, JSON.stringify(r.body));
      assert.strictEqual(store.listTenants().length, before, 'n=' + store.listTenants().length);
    });
    T('restore membuat salinan pengaman lebih dulu', () => {
      assert.ok(r.body.safetyCopy, 'tidak ada safetyCopy');
      assert.ok(fs.existsSync(r.body.safetyCopy), 'berkas pengaman tidak ada');
      const safe = JSON.parse(fs.readFileSync(r.body.safetyCopy, 'utf8'));
      assert.ok(Object.values(safe.db.tenants).some((t) => t.code === 'AFT'), 'salinan tidak memuat kondisi terakhir');
    });
  }
  {
    const bad1 = await call('/system/restore', { method: 'POST', body: { db: { tenants: {}, users: {} } } });
    T('backup tanpa user ditolak (anti terkunci)', () => {
      assert.strictEqual(bad1.status, 400);
      assert.ok(/tidak memiliki user/i.test(bad1.body.error), bad1.body.error);
    });
    const bad2 = await call('/system/restore', { method: 'POST', body: { nonsense: true } });
    T('berkas asal-asalan ditolak', () => assert.strictEqual(bad2.status, 400));
    T('data tetap utuh setelah restore ditolak', () => assert.ok(store.listTenants().length >= 1));
  }

  console.log('\n== Ganti password mandiri ==');
  {
    const wrong = await call('/auth/password', { method: 'POST', body: { current: 'salah', next: 'PasswordBaru!2026' } }, tokAn);
    T('password lama salah -> ditolak', () => {
      assert.strictEqual(wrong.status, 400);
      assert.ok(/saat ini salah/i.test(wrong.body.error), wrong.body.error);
    });
    const short = await call('/auth/password', { method: 'POST', body: { current: 'Analyst!2026', next: 'pendek' } }, tokAn);
    T('password terlalu pendek -> ditolak', () => assert.ok(/minimal/i.test(short.body.error), short.body.error));
    const same = await call('/auth/password', { method: 'POST', body: { current: 'Analyst!2026', next: 'Analyst!2026' } }, tokAn);
    T('password sama dengan lama -> ditolak', () => assert.ok(/berbeda/i.test(same.body.error), same.body.error));
    const good = await call('/auth/password', { method: 'POST', body: { current: 'Analyst!2026', next: 'RahasiaBaru!2026' } }, tokAn);
    T('password benar -> berhasil diganti', () => assert.strictEqual(good.status, 200, JSON.stringify(good.body)));
    T('login lama gagal, login baru berhasil', () => {
      assert.strictEqual(store.authenticate('analyst@mssp.local', 'Analyst!2026'), null);
      assert.ok(store.authenticate('analyst@mssp.local', 'RahasiaBaru!2026'));
    });
    T('analis (non-admin) boleh ganti passwordnya sendiri', () => assert.strictEqual(good.status, 200));
  }
  {
    const sec = await call('/system/security');
    T('akun berpassword bawaan terdeteksi', () => {
      const emails = sec.body.defaultPasswordUsers.map((u) => u.email);
      assert.ok(emails.includes('admin@mssp.local'), emails.join(','));
      assert.ok(!emails.includes('analyst@mssp.local'), 'analis sudah ganti, tidak boleh disebut');
    });
    await call('/system/security', { method: 'PUT', body: { minPasswordLength: 16 } });
    const tooShort = await call('/auth/password', { method: 'POST', body: { current: 'RahasiaBaru!2026', next: 'Duabelas!123' } }, tokAn);
    T('kebijakan panjang minimum ditegakkan', () => assert.ok(/minimal 16/i.test(tooShort.body.error), tooShort.body.error));
  }

  console.log('\n== Akses tenant: penyebab non-admin mentok di Loading ==');
  {
    // tiru kondisi produksi: user lama menunjuk tenant demo yang sudah dihapus
    const rbac = require('../lib/rbac');
    const stale = store.createUser({ name: 'Stale', email: 'stale@x.local', password: 'Password!2026',
      role: 'analyst', tenantScope: ['tn_sudah_dihapus'] });
    T('user dengan scope usang tidak melihat customer apa pun', () =>
      assert.strictEqual(rbac.tenantsFor(stale, store.listTenants()).length, 0));
    const r = await call('/users/' + stale.id, { method: 'PUT', body: { tenantScope: '*' } });
    T('admin bisa memberi akses "semua customer"', () => assert.strictEqual(r.status, 200, JSON.stringify(r.body)));
    T('setelah diperbaiki, user melihat seluruh customer', () =>
      assert.strictEqual(rbac.tenantsFor(store.db.users[stale.id], store.listTenants()).length, store.listTenants().length));
    const pick = store.listTenants()[0].id;
    await call('/users/' + stale.id, { method: 'PUT', body: { tenantScope: [pick] } });
    T('akses bisa dipersempit ke satu customer', () =>
      assert.strictEqual(rbac.tenantsFor(store.db.users[stale.id], store.listTenants()).length, 1));
    T('CISO selalu melihat semua customer', () => {
      const ciso = Object.values(store.db.users).find((u) => u.role === 'ciso');
      assert.strictEqual(rbac.tenantsFor(ciso, store.listTenants()).length, store.listTenants().length);
    });
  }
  {
    // PUT /users tidak boleh merusak hash password
    const u = Object.values(store.db.users).find((x) => x.email === 'stale@x.local');
    const before = u.password;
    await call('/users/' + u.id, { method: 'PUT', body: { password: 'GantiLewatAdmin!2026' } });
    T('PUT password tetap di-hash, bukan plaintext', () => {
      const now = store.db.users[u.id].password;
      assert.notStrictEqual(now, 'GantiLewatAdmin!2026');
      assert.notStrictEqual(now, before);
      assert.ok(store.authenticate('stale@x.local', 'GantiLewatAdmin!2026'), 'login dengan password baru gagal');
    });
    await call('/users/' + u.id, { method: 'PUT', body: { id: 'diretas', createdAt: 'x' } });
    T('field di luar whitelist diabaikan', () => assert.strictEqual(store.db.users[u.id].id, u.id));
  }

  srv.close();
  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  jalur destruktif aman'));
  process.exit(bad ? 1 : 0);
})();
