'use strict';
/**
 * TLS support.
 *
 * Why this exists: the platform is normally reached at a bare LAN IP, where a
 * public CA certificate is impossible to obtain. Without TLS the login password
 * and every SIEM credential typed into the UI travel in clear text.
 *
 * So: if no certificate is supplied, generate a self-signed one (valid for the
 * machine's own IPs and hostnames via subjectAltName) and serve HTTPS with it.
 *
 * HONEST LIMITATION: a self-signed certificate stops eavesdropping, but the
 * browser cannot verify *who* it is talking to, so it shows a warning until the
 * certificate is trusted on the client, or a real domain + CA cert is used.
 * That warning is not a bug and must not be described as one.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

/** Every address a browser might use to reach this host. */
function localAddresses() {
  const out = new Set(['127.0.0.1', '::1']);
  const ifs = os.networkInterfaces();
  for (const list of Object.values(ifs || {})) {
    for (const i of list || []) {
      if (i && i.address && !i.internal) out.add(i.address);
    }
  }
  return [...out];
}

function hostNames(extra = []) {
  const out = new Set(['localhost']);
  try { if (os.hostname()) out.add(os.hostname()); } catch (_) {}
  for (const h of extra) if (h) out.add(String(h).trim());
  return [...out];
}

function isIp(v) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (String(v).includes(':') && !String(v).includes('.'));
}

function sanConfig(names, ips) {
  const lines = [];
  names.forEach((n, i) => lines.push(`DNS.${i + 1} = ${n}`));
  ips.forEach((n, i) => lines.push(`IP.${i + 1} = ${n}`));
  return `[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = ${names[0] || 'mssp-soc'}
O = MSSP SOC AI Platform
[v3]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt
[alt]
${lines.join('\n')}
`;
}

/**
 * Create a self-signed cert covering this host's names and IPs.
 * Returns { key, cert } paths, or null when openssl is unavailable.
 */
function generateSelfSigned(dir, extraHosts = [], days = 825) {
  const names = hostNames(extraHosts.filter((h) => !isIp(h)));
  const ips = [...new Set([...localAddresses(), ...extraHosts.filter(isIp)])];
  fs.mkdirSync(dir, { recursive: true });
  const cnf = path.join(dir, 'selfsigned.cnf');
  const key = path.join(dir, 'server.key');
  const cert = path.join(dir, 'server.crt');
  fs.writeFileSync(cnf, sanConfig(names, ips));
  try {
    execFileSync('openssl', ['req', '-x509', '-nodes', '-newkey', 'rsa:2048',
      '-keyout', key, '-out', cert, '-days', String(days), '-config', cnf, '-extensions', 'v3'],
      { stdio: 'pipe' });
    try { fs.chmodSync(key, 0o600); } catch (_) {}
    return { key, cert, names, ips, selfSigned: true };
  } catch (e) {
    return null;
  }
}

/**
 * Resolve TLS material.
 *  - explicit cert/key paths win
 *  - otherwise reuse a previously generated self-signed pair
 *  - otherwise generate one (when allowed)
 */
function resolve(cfg = {}, dataDir = 'data') {
  const dir = cfg.certDir || path.join(dataDir, 'certs');
  const explicitCert = cfg.certFile, explicitKey = cfg.keyFile;
  if (explicitCert && explicitKey) {
    if (!fs.existsSync(explicitCert) || !fs.existsSync(explicitKey)) {
      return { error: `Sertifikat TLS tidak ditemukan: ${explicitCert} / ${explicitKey}` };
    }
    return { key: explicitKey, cert: explicitCert, selfSigned: false };
  }
  const key = path.join(dir, 'server.key');
  const cert = path.join(dir, 'server.crt');
  if (fs.existsSync(key) && fs.existsSync(cert)) return { key, cert, selfSigned: true, reused: true };
  if (cfg.autoGenerate === false) return { error: 'TLS aktif tetapi tidak ada sertifikat dan auto-generate dimatikan.' };
  const made = generateSelfSigned(dir, cfg.hosts || []);
  if (!made) return { error: 'Gagal membuat sertifikat: perintah `openssl` tidak tersedia. Pasang openssl atau sediakan TLS_CERT_FILE/TLS_KEY_FILE.' };
  return made;
}

function readPair(res) {
  return { key: fs.readFileSync(res.key), cert: fs.readFileSync(res.cert) };
}

module.exports = { resolve, generateSelfSigned, localAddresses, hostNames, readPair };
