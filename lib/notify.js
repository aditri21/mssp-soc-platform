'use strict';
/**
 * Outbound notifications: Slack / Telegram / Microsoft Teams / generic webhook.
 *
 * What is deliberately NOT sent: raw log lines, SIEM credentials, customer
 * internal IP schemes beyond the single source involved, and analyst notes.
 * A chat channel is usually less protected than the SOC platform itself, so the
 * payload is a summary plus a link — enough to act on, not a data leak.
 */
const { httpRequest } = require('./utmstack');

const KINDS = ['slack', 'telegram', 'teams', 'webhook'];
const SEV_ORDER = { low: 1, medium: 2, high: 3, critical: 4 };

const DEFAULTS = {
  enabled: false,
  kind: 'slack',
  url: '',              // Slack/Teams/webhook URL, or Telegram bot token holder
  chatId: '',           // Telegram only
  minSeverity: 'critical',
  events: ['alert', 'incident', 'sla_breach', 'containment'],
};

function settingsFor(store) {
  const s = (store.getSettings().notify) || {};
  return { ...DEFAULTS, ...s, events: Array.isArray(s.events) ? s.events : DEFAULTS.events };
}

function shouldSend(cfg, kind, severity) {
  if (!cfg.enabled || !cfg.url) return false;
  if (!cfg.events.includes(kind)) return false;
  const need = SEV_ORDER[cfg.minSeverity] || 4;
  const got = SEV_ORDER[String(severity || '').toLowerCase()] || 0;
  return got >= need;
}

/** Build the message text. Kept short and free of sensitive detail. */
function compose(kind, payload, baseUrl) {
  const p = payload || {};
  const sev = String(p.severity || '').toUpperCase();
  const head = {
    alert: `[${sev}] Alert baru`,
    incident: `[${sev}] Insiden terkorelasi`,
    sla_breach: `[${sev}] SLA terlampaui`,
    containment: `[${sev}] Aksi containment`,
  }[kind] || `[${sev}] Notifikasi SOC`;
  const lines = [
    `*${head}*`,
    p.title ? `${p.title}` : null,
    p.tenantName ? `Customer: ${p.tenantName}` : null,
    p.host ? `Host: ${p.host}` : null,
    p.source ? `Sumber: ${p.source}` : null,
    p.technique ? `MITRE: ${p.technique}` : null,
    p.detail ? p.detail : null,
    baseUrl ? `${String(baseUrl).replace(/\/+$/, '')}/` : null,
  ].filter(Boolean);
  return lines.join('\n');
}

function bodyFor(cfg, text) {
  if (cfg.kind === 'slack') return { json: { text } };
  if (cfg.kind === 'teams') return { json: { text } };            // simple MessageCard-compatible text
  if (cfg.kind === 'telegram') {
    return { json: { chat_id: cfg.chatId, text, parse_mode: 'Markdown', disable_web_page_preview: true } };
  }
  return { json: { text } };                                       // generic webhook
}

function urlFor(cfg) {
  if (cfg.kind === 'telegram') {
    const base = String(cfg.url || '').trim();
    // Accept either a full API URL or just the bot token.
    if (/^https?:\/\//i.test(base)) return base;
    return `https://api.telegram.org/bot${base}/sendMessage`;
  }
  return cfg.url;
}

async function send(cfg, kind, payload, baseUrl) {
  const text = compose(kind, payload, baseUrl);
  const url = urlFor(cfg);
  if (!url) return { ok: false, error: 'URL notifikasi kosong' };
  if (cfg.kind === 'telegram' && !cfg.chatId) return { ok: false, error: 'Telegram chat ID belum diisi' };
  const { json } = bodyFor(cfg, text);
  try {
    const r = await httpRequest('POST', url,
      { 'Content-Type': 'application/json', Accept: 'application/json' },
      JSON.stringify(json), { timeout: 10000 });
    const ok = r.status < 300;
    return { ok, status: r.status, error: ok ? null : (r.text || '').slice(0, 160) };
  } catch (e) {
    return { ok: false, error: (e.message || String(e)).slice(0, 160) };
  }
}

/** Fire-and-forget: a broken chat integration must never slow down detection. */
function notify(store, kind, payload, baseUrl) {
  const cfg = settingsFor(store);
  if (!shouldSend(cfg, kind, payload && payload.severity)) return Promise.resolve({ skipped: true });
  return send(cfg, kind, payload, baseUrl)
    .then((r) => {
      store.audit(payload && payload.tenantId, 'notifier', 'notify.' + kind,
        { ok: r.ok, channel: cfg.kind, error: r.error || null });
      return r;
    })
    .catch(() => ({ ok: false }));
}

module.exports = { KINDS, DEFAULTS, settingsFor, shouldSend, compose, send, notify, urlFor };
