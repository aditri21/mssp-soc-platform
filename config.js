'use strict';
/**
 * Central configuration loader. Reads .env (via dotenv) with safe defaults so
 * the platform boots and runs in full "demo" mode even with no external creds.
 */
try { require('dotenv').config(); } catch (_) { /* dotenv optional at runtime */ }

const bool = (v, d = false) =>
  v === undefined ? d : ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase());
const int = (v, d) => (Number.isFinite(parseInt(v, 10)) ? parseInt(v, 10) : d);

const config = {
  port: int(process.env.PORT, 8899),
  env: process.env.NODE_ENV || 'production',
  tls: {
    enabled: String(process.env.TLS_ENABLED || '').toLowerCase() === 'true',
    port: int(process.env.TLS_PORT, 443),      // 443 = URL tanpa nomor port
    certFile: process.env.TLS_CERT_FILE || '',
    keyFile: process.env.TLS_KEY_FILE || '',
    certDir: process.env.TLS_CERT_DIR || '',
    autoGenerate: String(process.env.TLS_AUTO_GENERATE || 'true').toLowerCase() !== 'false',
    // Default: HTTP dan HTTPS sama-sama melayani aplikasi. Set FORCE_HTTPS=true
    // bila ingin HTTP hanya mengalihkan ke HTTPS.
    forceHttps: String(process.env.FORCE_HTTPS || 'false').toLowerCase() === 'true',
    // Bila port TLS < 1024 tidak boleh di-bind, turun ke port ini daripada mati.
    fallbackPort: int(process.env.TLS_FALLBACK_PORT, 8443),
    hosts: String(process.env.TLS_HOSTS || '').split(',').map((x) => x.trim()).filter(Boolean),
  },
  publicBaseUrl: process.env.PUBLIC_BASE_URL || `http://localhost:${int(process.env.PORT, 8899)}`,
  appSecret: process.env.APP_SECRET || 'dev-insecure-secret-change-me',
  dataDir: process.env.DATA_DIR || './data',

  bootstrap: {
    email: process.env.BOOTSTRAP_ADMIN_EMAIL || 'admin@mssp.local',
    password: process.env.BOOTSTRAP_ADMIN_PASSWORD || 'ChangeMe!2026',
  },

  // Global default UTMStack connection (each tenant may override).
  utmstack: {
    baseUrl: process.env.UTMSTACK_BASE_URL || '',
    authMode: process.env.UTMSTACK_AUTH_MODE || 'login',
    username: process.env.UTMSTACK_USERNAME || '',
    password: process.env.UTMSTACK_PASSWORD || '',
    internalKey: process.env.UTMSTACK_INTERNAL_KEY || '',
    apiKey: process.env.UTMSTACK_API_KEY || '',
    alertIndex: process.env.UTMSTACK_ALERT_INDEX || 'v11-alert-*',
    logIndex: process.env.UTMSTACK_LOG_INDEX || 'v11-log-*',
    insecureTls: bool(process.env.UTMSTACK_INSECURE_TLS, true),
    pollMs: int(process.env.UTMSTACK_POLL_MS, 15000),
  },

  ai: {
    provider: (process.env.AI_PROVIDER || 'none').toLowerCase(),
    apiKey: process.env.AI_API_KEY || '',
    model: process.env.AI_MODEL || 'gpt-4o-mini',
    baseUrl: process.env.AI_BASE_URL || '',
    temperature: Number(process.env.AI_TEMPERATURE || 0.2),
  },

  mail: {
    transport: (process.env.MAIL_TRANSPORT || 'none').toLowerCase(),
    from: process.env.MAIL_FROM || 'MSSP SOC <soc@localhost>',
    smtp: {
      host: process.env.SMTP_HOST || '',
      port: int(process.env.SMTP_PORT, 587),
      secure: bool(process.env.SMTP_SECURE, false),
      user: process.env.SMTP_USER || '',
      pass: process.env.SMTP_PASS || '',
    },
    oauth: {
      clientId: process.env.OAUTH_CLIENT_ID || '',
      clientSecret: process.env.OAUTH_CLIENT_SECRET || '',
      refreshToken: process.env.OAUTH_REFRESH_TOKEN || '',
      user: process.env.OAUTH_USER || '',
    },
  },

  simulator: {
    enabled: bool(process.env.SIMULATOR_ENABLED, true),
    eps: int(process.env.SIMULATOR_EPS, 6),
  },
};

module.exports = config;
