'use strict';
/**
 * Email delivery for customer incident reports.
 * Transports: smtp | oauth2 (Gmail/M365) | none (preview-only, logs to console).
 * Uses nodemailer when available; degrades gracefully to a no-op "preview" mode
 * so report generation + preview always works even with no mail configured.
 */
const config = require('../config');
let nodemailer = null;
try { nodemailer = require('nodemailer'); } catch (_) { /* optional */ }

function fromSettings(s) {
  if (!s || !s.transport || s.transport === 'none') return null;
  return { transport: s.transport, from: s.from || config.mail.from,
    smtp: { host: s.host, port: Number(s.port) || 587, secure: !!s.secure, user: s.user, pass: s.pass },
    oauth: config.mail.oauth };
}
function buildTransport(mailCfg = config.mail) {
  if (!nodemailer || mailCfg.transport === 'none') return null;
  if (mailCfg.transport === 'oauth2') {
    return nodemailer.createTransport({
      service: 'gmail',
      auth: {
        type: 'OAuth2', user: mailCfg.oauth.user,
        clientId: mailCfg.oauth.clientId, clientSecret: mailCfg.oauth.clientSecret,
        refreshToken: mailCfg.oauth.refreshToken,
      },
    });
  }
  // default: SMTP
  return nodemailer.createTransport({
    host: mailCfg.smtp.host, port: mailCfg.smtp.port, secure: mailCfg.smtp.secure,
    auth: mailCfg.smtp.user ? { user: mailCfg.smtp.user, pass: mailCfg.smtp.pass } : undefined,
  });
}

async function sendReport({ to, subject, html, from, attachments, smtpSettings } = {}) {
  const eff = fromSettings(smtpSettings) || config.mail;
  const transporter = buildTransport(eff);
  if (transporter) from = from || eff.from;
  if (!transporter) {
    return { delivered: false, previewOnly: true, reason: `MAIL_TRANSPORT=${config.mail.transport}`, to, subject, attached: (attachments || []).length };
  }
  const info = await transporter.sendMail({ from: from || config.mail.from, to, subject, html, attachments });
  return { delivered: true, messageId: info.messageId, to, subject, attached: (attachments || []).length };
}

async function verify(smtpSettings) {
  const eff = fromSettings(smtpSettings) || config.mail;
  const transporter = buildTransport(eff);
  if (!transporter) return { ok: false, transport: eff.transport, reason: 'no transport configured' };
  try { await transporter.verify(); return { ok: true, transport: eff.transport }; }
  catch (e) { return { ok: false, transport: eff.transport, error: e.message }; }
}

module.exports = { sendReport, verify, buildTransport, fromSettings };
