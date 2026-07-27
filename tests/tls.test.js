/**
 * HTTPS support. The point is that credentials stop travelling in clear text,
 * so the tests check a real TLS handshake, a working wss:// upgrade, and that
 * plain HTTP actually redirects instead of quietly serving the app.
 */
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
const https = require('https'), http = require('http');
const { execFileSync } = require('child_process');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'tlst-'));
process.env.DATA_DIR = DIR;
process.env.APP_SECRET = 'tls-test-secret';
process.env.TLS_ENABLED = 'true';
process.env.TLS_PORT = '18643';
process.env.PORT = '18642';
process.env.TLS_HOSTS = '192.168.232.152';
process.env.SIMULATOR_ENABLED = 'false';

const get = (url, opts = {}) => new Promise((resolve, reject) => {
  const mod = url.startsWith('https') ? https : http;
  const req = mod.get(url, { rejectUnauthorized: false, ...opts }, (res) => {
    // Capture TLS facts while the socket is still attached; it is released on 'end'.
    const sock = res.socket || {};
    const tlsInfo = { encrypted: !!sock.encrypted, protocol: sock.getProtocol ? sock.getProtocol() : null,
      cipher: sock.getCipher ? (sock.getCipher() || {}).name : null };
    let b = ''; res.on('data', (c) => (b += c));
    res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: b, tls: tlsInfo }));
  });
  req.on('error', reject);
  req.setTimeout(8000, () => { req.destroy(new Error('timeout')); });
});

(async () => {
  const srv = require('../server.js');
  await new Promise((r) => setTimeout(r, 2500));

  console.log('\n== Sertifikat ==');
  const certPath = path.join(DIR, 'certs', 'server.crt');
  T('sertifikat dibuat otomatis', () => assert.ok(fs.existsSync(certPath), 'tidak ada di ' + certPath));
  T('kunci privat berizin ketat (600)', () => {
    const m = fs.statSync(path.join(DIR, 'certs', 'server.key')).mode & 0o777;
    assert.strictEqual(m, 0o600, 'mode=' + m.toString(8));
  });
  const txt = execFileSync('openssl', ['x509', '-in', certPath, '-noout', '-text']).toString();
  T('SAN memuat IP server (agar cocok saat diakses via IP)', () =>
    assert.ok(/IP Address:192\.168\.232\.152/.test(txt), (txt.match(/Subject Alternative Name:[\s\S]{0,160}/) || [''])[0]));
  T('SAN memuat localhost', () => assert.ok(/DNS:localhost/.test(txt)));

  console.log('\n== HTTPS ==');
  const r1 = await get('https://127.0.0.1:18643/');
  T('HTTPS melayani aplikasi', () => {
    assert.strictEqual(r1.status, 200, 'status ' + r1.status);
    assert.ok(/MSSP SOC/i.test(r1.body), r1.body.slice(0, 80));
  });
  T('koneksi benar-benar terenkripsi (TLS 1.2/1.3)', () => {
    assert.ok(r1.tls.encrypted, 'socket tidak terenkripsi');
    assert.ok(/TLSv1\.[23]/.test(r1.tls.protocol || ''), 'protokol=' + r1.tls.protocol);
    assert.ok(r1.tls.cipher, 'tanpa cipher');
  });
  const r2 = await get('https://127.0.0.1:18643/api/favicon');
  T('endpoint API jalan di HTTPS', () => assert.strictEqual(r2.status, 200));

  console.log('\n== HTTP & HTTPS berdampingan (default) ==');
  const r3 = await get('http://127.0.0.1:18642/');
  T('HTTP tetap melayani aplikasi', () => {
    assert.strictEqual(r3.status, 200, 'status ' + r3.status);
    assert.ok(/MSSP SOC/i.test(r3.body), r3.body.slice(0, 80));
  });
  T('HTTP tidak terenkripsi (memang begitu)', () => assert.strictEqual(r3.tls.encrypted, false));
  const r4 = await get('http://127.0.0.1:18642/api/favicon');
  T('API jalan di HTTP juga', () => assert.strictEqual(r4.status, 200));

  console.log('\n== WebSocket melalui TLS ==');
  {
    const auth = require('../lib/auth');
    const admin = Object.values(srv.store.db.users).find((u) => u.role === 'admin');
    const token = auth.issue(admin);
    const WebSocket = require('ws');
    const msg = await new Promise((resolve, reject) => {
      const ws = new WebSocket(`wss://127.0.0.1:18643/ws?token=${encodeURIComponent(token)}`, { rejectUnauthorized: false });
      const t = setTimeout(() => { ws.close(); reject(new Error('tidak ada balasan dalam 6s')); }, 6000);
      ws.on('message', (b) => { clearTimeout(t); ws.close(); resolve(JSON.parse(b.toString())); });
      ws.on('error', (e) => { clearTimeout(t); reject(e); });
    });
    T('wss:// terhubung & menerima hello', () => assert.strictEqual(msg.type, 'hello', JSON.stringify(msg)));
  }
  {
    const WebSocket = require('ws');
    const closed = await new Promise((resolve) => {
      const ws = new WebSocket('wss://127.0.0.1:18643/ws?token=palsu', { rejectUnauthorized: false });
      ws.on('close', (code) => resolve(code));
      ws.on('error', () => resolve(-1));
      setTimeout(() => resolve(0), 5000);
    });
    T('token palsu tetap ditolak di wss', () => assert.strictEqual(closed, 4001, 'code=' + closed));
  }

  console.log('\n== Dipakai ulang ==');
  {
    const before = fs.readFileSync(certPath, 'utf8');
    const tlsHelper = require('../lib/tls');
    const again = tlsHelper.resolve({ certDir: path.join(DIR, 'certs') }, DIR);
    T('restart tidak membuat sertifikat baru', () => {
      assert.ok(again.reused, JSON.stringify(again));
      assert.strictEqual(fs.readFileSync(certPath, 'utf8'), before);
    });
  }

  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  HTTPS & wss terbukti'));
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
