'use strict';
/**
 * Encryption-at-rest for stored secrets.
 *
 * Threat this closes: `data/store.json` (and downloaded backups) previously held
 * every customer's SIEM password, API key and internal key in plaintext. A
 * single leaked file exposed every connected environment at once.
 *
 * Design — encrypt only at the disk boundary:
 *   • in memory the values stay plaintext, so the ~60 places that read
 *     `tenant.wazuh.apiPass` etc. are untouched (no regression risk);
 *   • `save()` / `snapshot()` write ciphertext, `_load()` / `restore()` read it.
 *
 * Cipher: AES-256-GCM (authenticated). Key derived from APP_SECRET via scrypt.
 * Format: enc:v1:<iv_hex>:<tag_hex>:<ciphertext_hex>
 *
 * A value without the `enc:v1:` prefix is treated as plaintext, which makes
 * migration automatic: old stores load as-is, then the next save() encrypts.
 *
 * NOTE: secrets are bound to APP_SECRET. Change it and existing ciphertext can
 * no longer be read — re-enter credentials, or keep APP_SECRET stable.
 */
const crypto = require('crypto');

const PREFIX = 'enc:v1:';
const SALT = 'mssp-soc/secretbox/v1';   // static salt is fine: APP_SECRET is the high-entropy input

// Field paths (relative to a tenant object) that must never touch disk in the clear.
const TENANT_SECRET_PATHS = [
  ['utmstack', 'password'], ['utmstack', 'internalKey'], ['utmstack', 'apiKey'],
  ['wazuh', 'indexerPass'], ['wazuh', 'apiPass'], ['wazuh', 'apiToken'],
  ['elk', 'password'], ['elk', 'apiKey'],
  ['ai', 'apiKey'],
];

let _key = null;
let _keySecret = null;

function keyFor(secret) {
  const s = String(secret || 'dev-insecure-secret-change-me');
  if (_key && _keySecret === s) return _key;
  _key = crypto.scryptSync(s, SALT, 32);
  _keySecret = s;
  return _key;
}

function isEncrypted(v) {
  return typeof v === 'string' && v.startsWith(PREFIX);
}

/** Encrypt a non-empty string. Empty/undefined and already-encrypted pass through. */
function encrypt(plain, secret) {
  if (plain === undefined || plain === null || plain === '') return plain;
  if (isEncrypted(plain)) return plain;                 // never double-encrypt
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyFor(secret), iv);
  const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return PREFIX + iv.toString('hex') + ':' + tag.toString('hex') + ':' + ct.toString('hex');
}

/**
 * Decrypt. A plaintext (unprefixed) value is returned unchanged so old data and
 * hand-edited files still work. A prefixed value that fails to open (wrong
 * APP_SECRET, tampering) returns '' and logs once — never throws, so boot and
 * restore cannot be bricked by a bad secret.
 */
let _warned = false;
function decrypt(stored, secret) {
  if (!isEncrypted(stored)) return stored;
  try {
    const [, , ivh, tagh, cth] = stored.split(':');
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyFor(secret), Buffer.from(ivh, 'hex'));
    decipher.setAuthTag(Buffer.from(tagh, 'hex'));
    return Buffer.concat([decipher.update(Buffer.from(cth, 'hex')), decipher.final()]).toString('utf8');
  } catch (e) {
    if (!_warned) {
      console.error('[secretbox] cannot decrypt a stored secret — APP_SECRET may have changed since it was saved. Re-enter affected credentials.');
      _warned = true;
    }
    return '';
  }
}

function walk(db, fn) {
  if (!db || typeof db !== 'object') return db;
  const tenants = db.tenants || {};
  for (const t of Object.values(tenants)) {
    for (const [group, field] of TENANT_SECRET_PATHS) {
      if (t && t[group] && t[group][field] !== undefined && t[group][field] !== '') {
        t[group][field] = fn(t[group][field]);
      }
    }
  }
  const smtp = db.settings && db.settings.smtp;
  if (smtp && smtp.pass) smtp.pass = fn(smtp.pass);
  return db;
}

/** Deep clone with every secret encrypted — for save()/snapshot(). Memory untouched. */
function sealClone(db, secret) {
  const copy = structuredClone(db);
  return walk(copy, (v) => encrypt(v, secret));
}

/** Decrypt secrets in place — for _load()/restore(). */
function openInPlace(db, secret) {
  return walk(db, (v) => decrypt(v, secret));
}

/** True if any secret is still stored in the clear (drives one-time migration). */
function hasPlaintextSecret(db) {
  let found = false;
  walk(db, (v) => {
    if (v && !isEncrypted(v)) found = true;
    return v;                                           // walk must not mutate here
  });
  return found;
}

module.exports = {
  PREFIX, TENANT_SECRET_PATHS, encrypt, decrypt, isEncrypted,
  sealClone, openInPlace, hasPlaintextSecret,
};
