/**
 * Login hardening (email MFA + lockout) and the read-only customer portal.
 * These are security boundaries, so the tests are written as attacks:
 * can we enumerate users, brute-force a code, bypass MFA, or read another
 * customer's data from a portal account?
 */
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
process.env.APP_SECRET = 'login-portal-test-secret';
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'lp-'));

const express = require('express');
const { Store } = require('../lib/store');
const { CorrelationEngine } = require('../lib/correlation');
const buildRouter = require('../routes.js');
const guard = require('../lib/loginguard');
const rbac = require('../lib/rbac');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };

// capture outgoing mail instead of sending it
const mailer = require('../lib/mailer');
let lastMail = null;
mailer.sendReport = async (m) => { lastMail = m; return { messageId: 'test' }; };
const codeFromMail = () => (String(lastMail && lastMail.html || '').match(/letter-spacing:7px[^>]*>(\d{6})</) || [])[1];

(async () => {
  const store = new Store();
  const app = express(); app.use(express.json());
  app.use('/api', buildRouter({ store, engine: new CorrelationEngine(store), sim: null, auto: null, threatFeed: null }));
  const srv = app.listen(18530);
  const call = async (p, body, tok) => {
    const r = await fetch('http://127.0.0.1:18530/api' + p, {
      method: body ? 'POST' : 'GET',
      headers: { 'Content-Type': 'application/json', ...(tok ? { Authorization: 'Bearer ' + tok } : {}) },
      body: body ? JSON.stringify(body) : undefined });
    const t = await r.text(); let j; try { j = t ? JSON.parse(t) : {}; } catch (_) { j = t; }
    return { status: r.status, body: j };
  };
  const put = async (p, body, tok) => {
    const r = await fetch('http://127.0.0.1:18530/api' + p, { method: 'PUT',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + tok }, body: JSON.stringify(body) });
    return { status: r.status, body: await r.json() };
  };

  const adminTok = (await call('/auth/login', { email: 'admin@mssp.local', password: 'ChangeMe!2026' })).body.token;

  console.log('\n== Lockout brute-force ==');
  {
    for (let i = 0; i < 5; i++) await call('/auth/login', { email: 'analyst@mssp.local', password: 'salah' + i });
    const after = await call('/auth/login', { email: 'analyst@mssp.local', password: 'Analyst!2026' });
    T('password BENAR pun ditolak saat terkunci', () => assert.strictEqual(after.status, 429, JSON.stringify(after.body)));
    T('pesan menyebut durasi kunci', () => assert.ok(/terkunci/i.test(after.body.error), after.body.error));
    const lk = await call('/system/lockouts', null, adminTok);
    T('admin melihat daftar akun terkunci', () => assert.ok(lk.body.items.some((x) => x.email === 'analyst@mssp.local')));
    await call('/system/lockouts/clear', { email: 'analyst@mssp.local' }, adminTok);
    const un = await call('/auth/login', { email: 'analyst@mssp.local', password: 'Analyst!2026' });
    T('admin bisa membuka kunci', () => assert.strictEqual(un.status, 200, JSON.stringify(un.body)));
  }
  {
    const a = await call('/auth/login', { email: 'tidakada@x.local', password: 'apa' });
    const b = await call('/auth/login', { email: 'manager@mssp.local', password: 'salah' });
    T('email tidak dikenal & password salah -> pesan SAMA (anti enumerasi)', () =>
      assert.strictEqual(a.body.error, b.body.error, `${a.body.error} vs ${b.body.error}`));
    await call('/system/lockouts/clear', {}, adminTok);
  }

  console.log('\n== MFA: tidak bisa diaktifkan tanpa SMTP ==');
  {
    const r = await put('/system/login-security', { mfaEnabled: true }, adminTok);
    T('menolak aktif saat SMTP kosong (anti terkunci massal)', () => {
      assert.strictEqual(r.status, 400);
      assert.ok(/SMTP/i.test(r.body.error), r.body.error);
    });
    store.updateSettings({ smtp: { transport: 'smtp', host: 'smtp.test', port: 587, user: 'u', pass: 'p', from: 'soc@x' } });
    const r2 = await put('/system/login-security', { mfaEnabled: true }, adminTok);
    T('boleh aktif setelah SMTP terisi', () => assert.strictEqual(r2.status, 200, JSON.stringify(r2.body)));
  }

  console.log('\n== MFA: alur dua langkah ==');
  let challengeId;
  {
    lastMail = null;
    const r = await call('/auth/login', { email: 'manager@mssp.local', password: 'Manager!2026' });
    T('login benar TIDAK langsung memberi token', () => {
      assert.strictEqual(r.body.mfaRequired, true, JSON.stringify(r.body));
      assert.strictEqual(r.body.token, undefined, 'token bocor sebelum MFA!');
    });
    T('kode dikirim ke email', () => assert.ok(lastMail && /\d{6}/.test(lastMail.html), 'email tidak terkirim'));
    T('email penerima disamarkan di respons', () => assert.ok(/•/.test(r.body.sentTo), r.body.sentTo));
    challengeId = r.body.challengeId;
    T('challengeId acak & panjang', () => assert.ok(challengeId.length >= 32));
  }
  {
    const code = codeFromMail();
    const wrong = await call('/auth/mfa/verify', { challengeId, code: '000000' });
    T('kode salah ditolak', () => assert.strictEqual(wrong.status, 401));
    T('sisa percobaan diberitahukan', () => assert.ok(wrong.body.attemptsLeft >= 0, JSON.stringify(wrong.body)));
    const good = await call('/auth/mfa/verify', { challengeId, code });
    T('kode benar menghasilkan token', () => {
      assert.strictEqual(good.status, 200, JSON.stringify(good.body));
      assert.ok(good.body.token, 'tanpa token');
    });
    const reuse = await call('/auth/mfa/verify', { challengeId, code });
    T('kode tidak bisa dipakai ulang (sekali pakai)', () => assert.strictEqual(reuse.status, 401));
  }
  {
    const r = await call('/auth/login', { email: 'ciso@mssp.local', password: 'Ciso!2026' });
    const id = r.body.challengeId;
    for (let i = 0; i < 5; i++) await call('/auth/mfa/verify', { challengeId: id, code: '111111' });
    const after = await call('/auth/mfa/verify', { challengeId: id, code: codeFromMail() });
    T('brute-force kode dihentikan setelah batas percobaan', () => assert.strictEqual(after.status, 401, JSON.stringify(after.body)));
  }
  {
    const st = store.db.mfaChallenges || {};
    T('kode disimpan sebagai hash, bukan plaintext', () => {
      const vals = Object.values(st);
      assert.ok(vals.every((c) => c.codeHash && c.codeHash.length === 64 && !c.code), JSON.stringify(vals[0] || {}));
    });
    const disk = fs.readFileSync(store.file, 'utf8');
    T('kode tidak muncul di store.json', () => {
      const c = codeFromMail();
      assert.ok(!c || !disk.includes('"' + c + '"'), 'kode plaintext di disk');
    });
  }
  {
    // MFA per peran
    await put('/system/login-security', { mfaRoles: ['admin'] }, adminTok);
    const an = await call('/auth/login', { email: 'analyst@mssp.local', password: 'Analyst!2026' });
    T('peran di luar daftar MFA login langsung', () => assert.ok(an.body.token, JSON.stringify(an.body)));
    const ad = await call('/auth/login', { email: 'admin@mssp.local', password: 'ChangeMe!2026' });
    T('peran dalam daftar MFA tetap diminta kode', () => assert.strictEqual(ad.body.mfaRequired, true));
    await put('/system/login-security', { mfaEnabled: false }, adminTok);
  }

  console.log('\n== Portal customer: isolasi data ==');
  {
    const tenants = store.listTenants();
    const mine = tenants[0], other = tenants[1];
    const client = store.createUser({ name: 'PT Acme', email: 'portal@acme.local', password: 'Portal!2026',
      role: 'client', tenantScope: [mine.id] });
    const tok = (await call('/auth/login', { email: 'portal@acme.local', password: 'Portal!2026' })).body.token;
    T('akun portal bisa login', () => assert.ok(tok));

    const ov = await call('/portal/overview', null, tok);
    T('portal/overview 200 & hanya tenant sendiri', () => {
      assert.strictEqual(ov.status, 200, JSON.stringify(ov.body));
      assert.strictEqual(ov.body.tenant.id, mine.id);
    });
    T('tidak membocorkan catatan internal insiden', () => {
      const i = ov.body.incidents[0];
      if (i) { assert.strictEqual(i.notes, undefined); assert.strictEqual(i.raw, undefined); }
    });

    const cross = await call(`/tenants/${other.id}/overview`, null, tok);
    T('TIDAK bisa membaca customer lain', () => assert.ok(cross.status === 403 || cross.status === 404, 'status ' + cross.status));
    const own = await call(`/tenants/${mine.id}/alerts`, null, tok);
    T('tidak bisa membaca alert mentah (tanpa alert:read)', () => assert.strictEqual(own.status, 403, 'status ' + own.status));
    const users = await call('/users', null, tok);
    T('tidak bisa melihat daftar pengguna', () => assert.strictEqual(users.status, 403));
    const stor = await call('/system/storage', null, tok);
    T('tidak bisa membuka pengaturan sistem', () => assert.strictEqual(stor.status, 403));
    const wr = await call(`/tenants/${mine.id}/alerts/x/to-incident`, {}, tok);
    T('tidak bisa melakukan aksi tulis', () => assert.ok(wr.status === 403 || wr.status === 404, 'status ' + wr.status));
    const tl = await call('/tenants', null, tok);
    T('daftar tenant hanya berisi miliknya', () => {
      assert.strictEqual(tl.body.tenants.length, 1, JSON.stringify(tl.body.tenants.map((x) => x.code)));
    });

    // staf SOC tidak boleh memakai endpoint portal
    const anTok = (await call('/auth/login', { email: 'analyst@mssp.local', password: 'Analyst!2026' })).body.token;
    const p = await call('/portal/overview', null, anTok);
    T('akun SOC ditolak di endpoint portal', () => assert.strictEqual(p.status, 403));
  }
  {
    const client2 = store.createUser({ name: 'Tanpa Tenant', email: 'kosong@x.local', password: 'Portal!2026', role: 'client', tenantScope: [] });
    const tok = (await call('/auth/login', { email: 'kosong@x.local', password: 'Portal!2026' })).body.token;
    const r = await call('/portal/overview', null, tok);
    T('portal tanpa tenant -> pesan jelas, bukan crash', () => {
      assert.strictEqual(r.status, 404);
      assert.ok(/belum ditautkan/i.test(r.body.error), r.body.error);
    });
  }

  srv.close();
  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  batas keamanan terbukti'));
  process.exit(bad ? 1 : 0);
})();
