'use strict';
/** Stateless HMAC-signed session tokens (compact JWT-like). */
const crypto = require('crypto');
const config = require('../config');

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const unb64 = (s) => JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
const sign = (data) => crypto.createHmac('sha256', config.appSecret).update(data).digest('base64url');

function issue(user, ttlHours = 12) {
  const payload = { uid: user.id, role: user.role, exp: Date.now() + ttlHours * 3600_000 };
  const body = b64(payload);
  return `${body}.${sign(body)}`;
}
function verify(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  if (sign(body) !== sig) return null;
  try { const p = unb64(body); return p.exp > Date.now() ? p : null; } catch { return null; }
}
module.exports = { issue, verify };
