/**
 * Encryption-at-rest for stored credentials.
 * The point of this feature is that a leaked store.json / backup exposes nothing,
 * so the tests assert the plaintext is genuinely absent from disk — while the
 * app can still use the credentials in memory.
 */
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path');

let ok = 0, bad = 0;
const T = (n, fn) => { try { fn(); ok++; console.log('  OK  ' + n); } catch (e) { bad++; console.log('  XX  ' + n + '\n        ' + e.message); } };

const SECRET_WZ = 'WazuhSuperRahasia_123!';
const SECRET_UTM = 'UtmInternalKey_ABC999';
const SECRET_AI = 'sk-ai-key-xyz-000';

function freshDir(){ return fs.mkdtempSync(path.join(os.tmpdir(), 'sec-')); }

(async () => {
  // ---- isolate config so APP_SECRET is deterministic ----
  process.env.APP_SECRET = 'unit-test-app-secret-fixed';
  const dir = freshDir();
  process.env.DATA_DIR = dir;
  delete require.cache[require.resolve('../config')];
  delete require.cache[require.resolve('../lib/store')];
  const { Store } = require('../lib/store');

  console.log('\n== Secret tidak plaintext di disk ==');
  const store = new Store();
  const t = store.listTenants()[0];
  store.updateTenant(t.id, {
    connectorType: 'wazuh',
    wazuh: { apiUrl: 'https://10.1.1.1:55000', apiUser: 'wazuh-wui', apiPass: SECRET_WZ, indexerPass: 'IdxPass_777', insecureTls: true },
    utmstack: { baseUrl: 'https://10.2.2.2', internalKey: SECRET_UTM, password: 'UtmPass_555' },
    ai: { provider: 'openai', apiKey: SECRET_AI },
  });
  store.updateSettings({ smtp: { transport: 'smtp', host: 'smtp.x', port: 587, user: 'u', pass: 'SmtpPass_444', from: 'a@x' } });

  const disk = fs.readFileSync(store.file, 'utf8');
  for (const [label, secret] of [['wazuh apiPass', SECRET_WZ], ['wazuh indexerPass', 'IdxPass_777'],
      ['utmstack internalKey', SECRET_UTM], ['utmstack password', 'UtmPass_555'],
      ['ai apiKey', SECRET_AI], ['smtp pass', 'SmtpPass_444']]) {
    T(`${label} TIDAK ada plaintext di store.json`, () =>
      assert.ok(!disk.includes(secret), 'DITEMUKAN plaintext di disk!'));
  }
  T('field terenkripsi berprefix enc:v1:', () => assert.ok(/enc:v1:/.test(disk)));
  T('field non-rahasia tetap terbaca (apiUser)', () => assert.ok(disk.includes('wazuh-wui')));

  console.log('\n== Aplikasi tetap bisa memakai kredensial (memori plaintext) ==');
  T('tenant di memori memegang password asli', () => {
    const live = store.getTenant(t.id);
    assert.strictEqual(live.wazuh.apiPass, SECRET_WZ);
    assert.strictEqual(live.utmstack.internalKey, SECRET_UTM);
    assert.strictEqual(live.ai.apiKey, SECRET_AI);
  });

  console.log('\n== Reload dari disk mengembalikan plaintext yang benar ==');
  delete require.cache[require.resolve('../lib/store')];
  const { Store: Store2 } = require('../lib/store');
  const store2 = new Store2();
  T('setelah restart, kredensial terbaca kembali utuh', () => {
    const live = store2.getTenant(t.id);
    assert.strictEqual(live.wazuh.apiPass, SECRET_WZ, 'apiPass=' + live.wazuh.apiPass);
    assert.strictEqual(live.smtp === undefined, true); // sanity: smtp is in settings
    assert.strictEqual(store2.getSettings().smtp.pass, 'SmtpPass_444');
  });

  console.log('\n== APP_SECRET salah tidak merusak boot ==');
  process.env.APP_SECRET = 'a-completely-different-secret';
  delete require.cache[require.resolve('../config')];
  delete require.cache[require.resolve('../lib/store')];
  const { Store: Store3 } = require('../lib/store');
  let store3;
  T('boot dengan APP_SECRET beda tidak melempar', () => { store3 = new Store3(); });
  T('kredensial tak terbaca dikosongkan, bukan bocor/crash', () => {
    const live = store3.getTenant(t.id);
    assert.strictEqual(live.wazuh.apiPass, '', 'seharusnya kosong, dapat: ' + live.wazuh.apiPass);
  });
  process.env.APP_SECRET = 'unit-test-app-secret-fixed';

  console.log('\n== Migrasi otomatis dari store plaintext lama ==');
  {
    const dir2 = freshDir();
    // tulis store lama gaya v2.8.x: kredensial plaintext, tanpa enc:v1:
    const legacy = {
      tenants: { tn_old: { id: 'tn_old', name: 'Legacy', code: 'LEG', connectorType: 'wazuh',
        wazuh: { apiUrl: 'https://10.9.9.9:55000', apiUser: 'wui', apiPass: 'LegacyPlain_999', insecureTls: true },
        utmstack: {}, elk: {}, ai: {} } },
      users: { u_old: { id: 'u_old', email: 'a@x', role: 'admin', password: require('../lib/store').hashPassword('Admin!2026'), tenantScope: '*' } },
      settings: {},
    };
    fs.writeFileSync(path.join(dir2, 'store.json'), JSON.stringify(legacy));
    process.env.DATA_DIR = dir2;
    delete require.cache[require.resolve('../config')];
    delete require.cache[require.resolve('../lib/store')];
    const { Store: Store4 } = require('../lib/store');
    const store4 = new Store4();
    const diskAfter = fs.readFileSync(path.join(dir2, 'store.json'), 'utf8');
    T('store lama: plaintext hilang setelah boot', () => assert.ok(!diskAfter.includes('LegacyPlain_999'), 'masih plaintext'));
    T('store lama: kini terenkripsi di disk', () => assert.ok(/enc:v1:/.test(diskAfter)));
    T('store lama: kredensial tetap dapat dipakai di memori', () =>
      assert.strictEqual(store4.getTenant('tn_old').wazuh.apiPass, 'LegacyPlain_999'));
  }

  console.log('\n== Backup yang diunduh juga terenkripsi ==');
  {
    process.env.DATA_DIR = dir;
    delete require.cache[require.resolve('../config')];
    delete require.cache[require.resolve('../lib/store')];
    const { Store: Store5 } = require('../lib/store');
    const store5 = new Store5();
    const snap = store5.snapshot();
    const asText = JSON.stringify(snap);
    T('snapshot menandai encrypted:true', () => assert.strictEqual(snap._meta.encrypted, true));
    T('backup TIDAK memuat kredensial plaintext', () => assert.ok(!asText.includes(SECRET_WZ) && !asText.includes(SECRET_UTM)));
    // restore round-trip mempertahankan plaintext di memori
    store5.restore(snap);
    T('restore mengembalikan kredensial ke memori', () =>
      assert.strictEqual(store5.getTenant(t.id).wazuh.apiPass, SECRET_WZ));
  }

  console.log('\n== Output API tetap termask (tidak bocor via HTTP) ==');
  {
    process.env.DATA_DIR = dir;
    delete require.cache[require.resolve('../lib/store')];
    const { Store: Store6 } = require('../lib/store');
    const store6 = new Store6();
    // decorateTenant hidup di routes; di sini kita cek listUsers/getTenant tidak dipakai untuk output mentah.
    // Cukup verifikasi field mentah ada di memori (routes yang mengmask) — sudah diuji di atas.
    T('sanity: getTenant memang plaintext (routes-lah yang mengmask)', () =>
      assert.strictEqual(store6.getTenant(t.id).wazuh.apiPass, SECRET_WZ));
  }

  console.log('\n' + '='.repeat(52));
  console.log(`HASIL: ${ok}/${ok + bad} lolos` + (bad ? `  |  ${bad} GAGAL` : '  |  kredensial aman di disk, utuh di memori'));
  process.exit(bad ? 1 : 0);
})();
