'use strict';
/**
 * Login hardening: email MFA codes, brute-force lockout, and send throttling.
 *
 * Design decisions worth stating, because they are security-relevant:
 *  • Codes are stored as a SHA-256 hash, never in the clear. A leaked store.json
 *    therefore does not hand an attacker a valid second factor.
 *  • Verification is constant-time (timingSafeEqual) to avoid leaking the code
 *    one character at a time.
 *  • The challenge id is random and unguessable; knowing an email is not enough.
 *  • A wrong password and an unknown email produce the SAME response, so the
 *    login form cannot be used to enumerate which accounts exist.
 *  • Lockout is keyed on the account, not the IP. Keying on IP alone lets an
 *    attacker behind changing IPs continue, and lets one NATed office lock out
 *    everyone else.
 *  • If SMTP is not configured the code cannot be delivered — we fail CLOSED
 *    (login refused with a clear message) rather than silently skipping MFA.
 */
const crypto = require('crypto');

const DEFAULTS = {
  mfaEnabled: false,          // opt-in; enable in Settings
  mfaRoles: [],               // empty = every role when enabled
  codeLength: 6,
  codeTtlSec: 600,            // 10 minutes
  maxCodeAttempts: 5,
  resendCooldownSec: 60,
  lockoutThreshold: 5,        // failed passwords before lock
  lockoutMinutes: 15,
};

const now = () => Date.now();
const sha = (v) => crypto.createHash('sha256').update(String(v)).digest('hex');

function settingsFor(store) {
  const s = (store.getSettings().login) || {};
  return { ...DEFAULTS, ...s, mfaRoles: Array.isArray(s.mfaRoles) ? s.mfaRoles : DEFAULTS.mfaRoles };
}

/** Cryptographically random numeric code — never Math.random for a credential. */
function generateCode(len) {
  let out = '';
  while (out.length < len) out += crypto.randomInt(0, 10).toString();
  return out.slice(0, len);
}

function mfaAppliesTo(cfg, user) {
  if (!cfg.mfaEnabled) return false;
  if (!user) return false;
  if (user.mfaExempt) return false;                    // break-glass account
  if (!cfg.mfaRoles.length) return true;
  return cfg.mfaRoles.includes(user.role);
}

/* ------------------------------------------------------------- lockout */
function lockState(store, email) {
  const map = store.db.loginAttempts = store.db.loginAttempts || {};
  const key = String(email || '').toLowerCase();
  return { map, key, rec: map[key] || { fails: 0, lockedUntil: 0, lastFail: 0 } };
}

function isLocked(store, email) {
  const { rec } = lockState(store, email);
  if (rec.lockedUntil && rec.lockedUntil > now()) {
    return { locked: true, retryInSec: Math.ceil((rec.lockedUntil - now()) / 1000) };
  }
  return { locked: false, retryInSec: 0 };
}

function recordFailure(store, email, cfg) {
  const { map, key, rec } = lockState(store, email);
  rec.fails = (rec.fails || 0) + 1;
  rec.lastFail = now();
  let locked = false;
  if (rec.fails >= cfg.lockoutThreshold) {
    rec.lockedUntil = now() + cfg.lockoutMinutes * 60000;
    rec.fails = 0;                                     // reset window after locking
    locked = true;
  }
  map[key] = rec;
  store.save();
  return { locked, remaining: Math.max(0, cfg.lockoutThreshold - (rec.fails || 0)) };
}

function clearFailures(store, email) {
  const { map, key } = lockState(store, email);
  if (map[key]) { delete map[key]; store.save(); }
}

/* ------------------------------------------------------------ challenge */
function challenges(store) {
  return (store.db.mfaChallenges = store.db.mfaChallenges || {});
}

function purge(store) {
  const c = challenges(store);
  let changed = false;
  for (const [id, ch] of Object.entries(c)) {
    if (!ch || ch.expiresAt < now()) { delete c[id]; changed = true; }
  }
  if (changed) store.save();
}

/** Create a challenge and return { id, code, expiresAt }. Code is returned ONCE for delivery. */
function createChallenge(store, user, cfg) {
  purge(store);
  const code = generateCode(cfg.codeLength);
  const id = crypto.randomBytes(24).toString('hex');
  challenges(store)[id] = {
    id, userId: user.id, email: user.email,
    codeHash: sha(code),
    createdAt: now(), expiresAt: now() + cfg.codeTtlSec * 1000,
    attempts: 0, lastSentAt: now(),
  };
  store.save();
  return { id, code, expiresAt: challenges(store)[id].expiresAt };
}

/** Issue a fresh code for an existing challenge, honouring the cooldown. */
function resendChallenge(store, id, cfg) {
  const ch = challenges(store)[id];
  if (!ch) return { error: 'Sesi verifikasi tidak ditemukan atau sudah kedaluwarsa.' };
  const waited = (now() - (ch.lastSentAt || 0)) / 1000;
  if (waited < cfg.resendCooldownSec) {
    return { error: `Tunggu ${Math.ceil(cfg.resendCooldownSec - waited)} detik sebelum mengirim ulang.` };
  }
  const code = generateCode(cfg.codeLength);
  ch.codeHash = sha(code);
  ch.expiresAt = now() + cfg.codeTtlSec * 1000;
  ch.attempts = 0;
  ch.lastSentAt = now();
  store.save();
  return { code, expiresAt: ch.expiresAt };
}

/** Verify a submitted code. Consumes the challenge on success. */
function verifyChallenge(store, id, code, cfg) {
  const c = challenges(store);
  const ch = c[id];
  if (!ch) return { error: 'Sesi verifikasi tidak ditemukan. Silakan login ulang.' };
  if (ch.expiresAt < now()) { delete c[id]; store.save(); return { error: 'Kode sudah kedaluwarsa. Silakan login ulang.' }; }
  if (ch.attempts >= cfg.maxCodeAttempts) {
    delete c[id]; store.save();
    return { error: 'Terlalu banyak percobaan kode. Silakan login ulang.' };
  }
  const given = sha(String(code || '').trim());
  const a = Buffer.from(given), b = Buffer.from(ch.codeHash);
  const okLen = a.length === b.length;
  const match = okLen && crypto.timingSafeEqual(a, b);
  if (!match) {
    ch.attempts++;
    store.save();
    return { error: 'Kode salah.', attemptsLeft: Math.max(0, cfg.maxCodeAttempts - ch.attempts) };
  }
  const userId = ch.userId;
  delete c[id];
  store.save();
  return { ok: true, userId };
}

/* ------------------------------------------------------------- email */
function codeEmailHtml(code, user, cfg, brand) {
  const app = (brand && brand.appName) || 'MSSP SOC AI';
  const mins = Math.round(cfg.codeTtlSec / 60);
  return `<div style="font-family:system-ui,Segoe UI,Arial,sans-serif;max-width:520px">
  <h2 style="margin:0 0 6px;font-size:18px;color:#17181d">Kode verifikasi login</h2>
  <p style="color:#5a5c66;font-size:14px;margin:0 0 18px">Halo ${escapeHtml(user.name || user.email)}, gunakan kode berikut untuk menyelesaikan login ke ${escapeHtml(app)}.</p>
  <div style="font-size:30px;font-weight:700;letter-spacing:7px;padding:14px 18px;background:#f4f4f5;border:1px solid #e1e1e4;border-radius:6px;display:inline-block;color:#17181d">${escapeHtml(code)}</div>
  <p style="color:#5a5c66;font-size:13px;margin:18px 0 0">Berlaku ${mins} menit. Jangan bagikan kode ini kepada siapa pun.</p>
  <p style="color:#83848c;font-size:12px;margin:14px 0 0">Jika Anda tidak mencoba login, seseorang mungkin mengetahui password Anda — segera ganti password Anda.</p>
</div>`;
}

function escapeHtml(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

module.exports = {
  DEFAULTS, settingsFor, generateCode, mfaAppliesTo,
  isLocked, recordFailure, clearFailures,
  createChallenge, resendChallenge, verifyChallenge, purge,
  codeEmailHtml,
};
