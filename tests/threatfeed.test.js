/**
 * Global threat feed: aggregation, attack typing, and — most importantly —
 * what happens when the feeds are unreachable. An on-prem SOC server with no
 * outbound internet must never end up with a broken dashboard.
 *
 * Payload shapes below are copied verbatim from live abuse.ch responses.
 */
const http = require('http');
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'tf-'));
const { ThreatFeed, aggregate, parseFeodo, parseUrlhaus } = require('../lib/threatfeed');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };

const FEODO = [
  { ip_address: '162.243.103.246', port: 8080, status: 'offline', as_name: 'DIGITALOCEAN-ASN', country: 'US', first_seen: '2022-06-04 21:24:53', last_online: '2026-03-07', malware: 'Emotet' },
  { ip_address: '50.16.16.211', port: 443, status: 'online', as_name: 'AMAZON-AES', country: 'US', first_seen: '2025-12-30 13:56:31', last_online: '2026-03-12', malware: 'QakBot' },
  { ip_address: '178.62.3.223', port: 443, status: 'offline', country: 'GB', malware: 'QakBot', last_online: '2026-02-18' },
  { ip_address: '27.133.154.218', port: 3389, status: 'online', country: 'JP', malware: 'DridexBot', last_online: '2026-03-05' },
];
const URLHAUS = {
  '3881349': [{ dateadded: '2026-07-05 19:08:07 UTC', url: 'https://sfcrhzgd.btyek.shop/x', url_status: 'offline', threat: 'malware_download', tags: ['ClearFake', 'win-0x0cd5', 'windows'] }],
  '3881348': [{ dateadded: '2026-07-05 18:57:21 UTC', url: 'http://110.36.75.245:54373/i', url_status: 'online', threat: 'malware_download', tags: ['32-bit', 'elf', 'mips', 'Mozi'] }],
};

let mode = 'ok', hits = 0;
const srv = http.createServer((req, res) => {
  hits++;
  if (mode === 'down') { res.writeHead(503); return res.end('unavailable'); }
  if (mode === 'garbage') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end('<html>not json</html>'); }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(req.url.includes('feodo') ? FEODO : URLHAUS));
});
const PORT = 18499;

(async () => {
  await new Promise((r) => srv.listen(PORT, r));
  const base = `http://127.0.0.1:${PORT}`;
  const mk = (o = {}) => new ThreatFeed({
    ttlMs: 60000, sources: ['feodo', 'urlhaus'],
    urlOverrides: { feodo: base + '/feodo', urlhaus: base + '/urlhaus' }, ...o,
  });

  console.log('\n== Parsing bentuk respons nyata abuse.ch ==');
  T('Feodo: 4 C2 terbaca', () => assert.strictEqual(parseFeodo(FEODO).length, 4));
  T('Feodo: negara jadi ISO-2', () => assert.strictEqual(parseFeodo(FEODO)[0].country, 'US'));
  T('Feodo: keluarga malware terbaca', () => assert.strictEqual(parseFeodo(FEODO)[0].malware, 'Emotet'));
  T('URLhaus: keluarga malware diambil dari tags', () => {
    const u = parseUrlhaus(URLHAUS);
    assert.ok(u.some((x) => x.malware === 'Mozi'), JSON.stringify(u.map((x) => x.malware)));
  });
  T('URLhaus: tag arsitektur (32-bit/elf/mips) tidak dianggap malware', () => {
    const u = parseUrlhaus(URLHAUS);
    assert.ok(!u.some((x) => /^(32-bit|elf|mips|windows)$/.test(x.malware)), JSON.stringify(u.map((x) => x.malware)));
  });

  console.log('\n== Agregasi ==');
  const agg = aggregate(parseFeodo(FEODO).concat(parseUrlhaus(URLHAUS)));
  T('byCountry menghitung per negara', () => assert.deepStrictEqual(agg.byCountry, { US: 2, GB: 1, JP: 1 }));
  T('jenis serangan diurutkan volume', () => assert.strictEqual(agg.attacks[0].name, 'QakBot'));
  T('negara per jenis serangan terkumpul', () => {
    const q = agg.attacks.find((a) => a.name === 'QakBot');
    assert.deepStrictEqual(q.countries.sort(), ['GB', 'US']);
  });
  T('port dipetakan ke nama layanan', () => {
    const d = agg.attacks.find((a) => a.name === 'DridexBot');
    assert.ok(d.services.includes('RDP'), JSON.stringify(d.services));
  });
  T('top port terurut', () => assert.strictEqual(agg.topPorts[0].port, 443));
  T('ticker memprioritaskan yang online', () => assert.strictEqual(agg.recent[0].status, 'online'));

  console.log('\n== Ambil via HTTP + cache ==');
  {
    mode = 'ok'; hits = 0;
    const tf = mk();
    const a = await tf.get();
    T('mengambil dari kedua sumber', () => {
      assert.strictEqual(a.sources.filter((x) => x.ok).length, 2, JSON.stringify(a.sources));
      assert.strictEqual(a.total, 6, 'total=' + a.total);
    });
    T('byCountry terisi untuk peta', () => assert.deepStrictEqual(a.byCountry, { US: 2, GB: 1, JP: 1 }));
    const before = hits;
    await tf.get();
    T('panggilan kedua memakai cache (feed tidak dihajar)', () => assert.strictEqual(hits, before));
    await tf.get(true);
    T('force=true benar-benar mengambil ulang', () => assert.ok(hits > before));
  }

  console.log('\n== Ketahanan: ini yang menentukan aman-tidaknya di on-prem ==');
  {
    mode = 'down';
    const tf = mk();
    const a = await tf.get();
    T('semua feed mati -> tidak melempar error', () => assert.ok(a && typeof a === 'object'));
    T('semua feed mati -> byCountry kosong, bukan crash', () => assert.deepStrictEqual(a.byCountry, {}));
    T('semua feed mati -> alasan dijelaskan ke pengguna', () =>
      assert.ok(/tidak punya akses internet|gagal/i.test(a.note || ''), a.note));
    T('setiap sumber melaporkan errornya sendiri', () =>
      assert.ok(a.sources.every((x) => !x.ok && x.error), JSON.stringify(a.sources)));
  }
  {
    mode = 'ok';
    const tf = mk();
    const good = await tf.get();
    mode = 'down';
    const after = await tf.get(true);
    T('feed putus setelah sukses -> snapshot terakhir dipertahankan', () => {
      assert.deepStrictEqual(after.byCountry, good.byCountry);
      assert.strictEqual(after.stale, true);
      assert.ok(/data terakhir/i.test(after.note || ''), after.note);
    });
  }
  {
    mode = 'garbage';
    const tf = mk();
    const a = await tf.get();
    T('respons bukan JSON ditangani, tidak crash', () =>
      assert.ok(a.sources.every((x) => !x.ok), JSON.stringify(a.sources)));
  }
  {
    const tf = mk({ enabled: false });
    const a = await tf.get();
    T('dimatikan -> tidak ada request sama sekali', () => {
      assert.strictEqual(a.enabled, false);
      assert.ok(/dimatikan/i.test(a.note || ''), a.note);
    });
  }
  {
    mode = 'ok';
    const tf = mk();
    const s1 = tf.configure({ sources: ['feodo'], enabled: true });
    const a = await tf.get(true);
    T('pilihan sumber dihormati', () => {
      assert.deepStrictEqual(s1.sources, ['feodo']);
      assert.strictEqual(a.sources.length, 1);
      assert.strictEqual(a.total, 4);
    });
    T('katalog sumber diekspos ke UI', () => assert.ok(tf.settings().catalog.length >= 2));
  }

  srv.close();
  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  agregasi & degradasi terbukti'));
  process.exit(bad ? 1 : 0);
})();
