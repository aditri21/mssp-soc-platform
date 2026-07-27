/**
 * Favicon: never blank, brandable, and served for the /favicon.ico request
 * browsers make on their own.
 */
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
process.env.APP_SECRET = 'fav-test';
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'fav-'));

const express = require('express');
const { Store } = require('../lib/store');
const { CorrelationEngine } = require('../lib/correlation');
const buildRouter = require('../routes.js');
const auth = require('../lib/auth');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };
const PNG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';

(async () => {
  const store = new Store();
  const app = express(); app.use(express.json({ limit: '2mb' }));
  app.get(['/favicon.ico', '/favicon.svg'], (req, res) => res.redirect(302, '/api/favicon'));
  app.use('/api', buildRouter({ store, engine: new CorrelationEngine(store), sim: null, auto: null, threatFeed: null }));
  const srv = app.listen(18590);
  const admin = Object.values(store.db.users).find((u) => u.role === 'admin');
  const tok = auth.issue(admin);
  const get = (p, opt = {}) => fetch('http://127.0.0.1:18590' + p, opt);
  const putBrand = async (body) => {
    const r = await get('/api/system/branding', { method: 'PUT',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + tok }, body: JSON.stringify(body) });
    const x = await r.text(); let j; try { j = JSON.parse(x); } catch (_) { j = x; }
    return { status: r.status, body: j };
  };

  console.log('\n== Default: tab tidak pernah kosong ==');
  {
    const r = await get('/api/favicon');
    const body = await r.text();
    T('favicon default 200', () => assert.strictEqual(r.status, 200));
    T('bertipe SVG', () => assert.ok(/image\/svg\+xml/.test(r.headers.get('content-type')), r.headers.get('content-type')));
    T('berisi gambar sungguhan, bukan kosong', () => assert.ok(body.length > 100 && /<svg/.test(body), body.slice(0, 60)));
    T('tanpa autentikasi (tab dimuat sebelum login)', () => assert.strictEqual(r.status, 200));
  }
  {
    const r = await get('/favicon.ico', { redirect: 'manual' });
    T('/favicon.ico tidak 404 (dialihkan)', () => assert.ok([301, 302].includes(r.status), 'status ' + r.status));
    T('mengarah ke /api/favicon', () => assert.strictEqual(r.headers.get('location'), '/api/favicon'));
  }

  console.log('\n== Branding ==');
  {
    const up = await putBrand({ faviconDataUrl: PNG });
    T('favicon kustom tersimpan', () => assert.strictEqual(up.status, 200, JSON.stringify(up.body)));
    const r = await get('/api/favicon');
    const buf = Buffer.from(await r.arrayBuffer());
    T('disajikan sebagai PNG biner', () => {
      assert.ok(/image\/png/.test(r.headers.get('content-type')), r.headers.get('content-type'));
      assert.strictEqual(buf[0], 0x89, 'bukan header PNG');
      assert.strictEqual(buf.toString('ascii', 1, 4), 'PNG');
    });
    T('tidak di-cache agar perubahan langsung terlihat', () =>
      assert.ok(/no-cache/.test(r.headers.get('cache-control') || ''), r.headers.get('cache-control')));
  }
  {
    await putBrand({ faviconDataUrl: '', logoDataUrl: PNG });
    const r = await get('/api/favicon');
    T('kosong -> jatuh ke logo aplikasi', () => assert.ok(/image\/png/.test(r.headers.get('content-type'))));
    await putBrand({ logoDataUrl: '' });
    const r2 = await get('/api/favicon');
    T('keduanya kosong -> kembali ke ikon bawaan', () => assert.ok(/svg/.test(r2.headers.get('content-type'))));
  }

  console.log('\n== Validasi ==');
  {
    const b1 = await putBrand({ faviconDataUrl: 'data:text/html;base64,PHNjcmlwdD4=' });
    T('non-gambar ditolak', () => assert.strictEqual(b1.status, 400, JSON.stringify(b1.body)));
    const b2 = await putBrand({ faviconDataUrl: 'data:image/png;base64,' + 'A'.repeat(120001) });
    T('ikon kelewat besar ditolak (413)', () => assert.strictEqual(b2.status, 413));
    const r = await get('/api/favicon');
    T('tetap melayani ikon setelah input ditolak', () => assert.strictEqual(r.status, 200));
    const b3 = await get('/api/system/branding', { method: 'PUT',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ faviconDataUrl: PNG }) });
    T('ubah branding butuh autentikasi', () => assert.ok([401, 403].includes(b3.status), 'status ' + b3.status));
  }

  srv.close();
  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  favicon terbukti'));
  process.exit(bad ? 1 : 0);
})();
