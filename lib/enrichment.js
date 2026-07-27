'use strict';
/**
 * Observable enrichment for automated investigation.
 *
 * Adds outside context to an incident's IPs, domains and hashes so the AI
 * analyst reasons about "45.9.148.12 = known Emotet C2, hosted in NL" instead
 * of a bare number.
 *
 * PRIVACY RULE, enforced in code, not by convention:
 *   Customer-internal observables (RFC1918 / loopback / CGNAT and any host or
 *   user name) are NEVER sent to a third party. Only public IPs, domains and
 *   file hashes — data that is already public by nature — are looked up.
 *   `lookupIp()` refuses a private address before any network call is made.
 *
 * Sources (free, no key, defensive use):
 *   · local IOC store        — the tenant's own indicators, checked first
 *   · abuse.ch Feodo Tracker — botnet C2 IPs with malware family + country
 *   · abuse.ch URLhaus       — malware distribution hosts
 * A missing/unreachable source degrades to "unknown", never an exception.
 */
const { httpRequest } = require('./utmstack');
const { isPrivateIp, iso2 } = require('./geo');

const UA = 'MSSP-SOC-AI-Platform/3.1 (SOC enrichment; defensive use)';
const CACHE_TTL_MS = 30 * 60 * 1000;
const NEG_TTL_MS = 10 * 60 * 1000;      // remember "not found" for a shorter time

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const HASH = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
const DOMAIN = /^(?=.{4,253}$)([a-z0-9](-?[a-z0-9])*\.)+[a-z]{2,}$/i;

function classify(v) {
  const s = String(v || '').trim();
  if (!s) return null;
  if (IPV4.test(s)) return 'ip';
  if (HASH.test(s)) return 'hash';
  if (DOMAIN.test(s)) return 'domain';
  return null;
}

class Enrichment {
  constructor(opts = {}) {
    this.enabled = opts.enabled !== false;
    this.cache = new Map();
    this.feed = opts.threatFeed || null;      // reuse the already-cached global feed
    this.timeout = opts.timeoutMs || 8000;
  }

  _cacheGet(k) {
    const hit = this.cache.get(k);
    if (!hit) return null;
    if (Date.now() > hit.until) { this.cache.delete(k); return null; }
    return hit.value;
  }

  _cacheSet(k, value, found) {
    if (this.cache.size > 5000) this.cache.clear();
    this.cache.set(k, { value, until: Date.now() + (found ? CACHE_TTL_MS : NEG_TTL_MS) });
    return value;
  }

  /** Tenant's own IOC list — authoritative and free. */
  _fromIocs(store, tenantId, value) {
    try {
      const hit = store.list('iocs', tenantId).find((i) =>
        String(i.value || '').toLowerCase() === String(value).toLowerCase());
      if (!hit) return null;
      return { source: 'IOC lokal', verdict: 'malicious', threat: hit.threat || 'known indicator',
        confidence: hit.confidence ?? 75, feed: hit.source || 'internal' };
    } catch (_) { return null; }
  }

  /** Global feed snapshot (already cached by ThreatFeed — no extra HTTP). */
  async _fromFeed(value, kind) {
    if (!this.feed) return null;
    let data;
    try { data = await this.feed.get(false); } catch (_) { return null; }
    if (!data || !Array.isArray(data.recent)) return null;
    const v = String(value).toLowerCase();
    const hit = data.recent.find((r) => String(r.target || '').toLowerCase() === v);
    if (!hit) return null;
    return {
      source: hit.kind === 'botnet_c2' ? 'abuse.ch Feodo Tracker' : 'abuse.ch URLhaus',
      verdict: 'malicious',
      threat: hit.malware || 'known bad infrastructure',
      confidence: hit.status === 'online' ? 90 : 70,
      country: hit.country || null, port: hit.port || null, kind: hit.kind,
    };
  }

  /**
   * Enrich one observable.
   * @returns {{value,type,verdict,sources[],country,threat,confidence,note}}
   */
  async lookup(store, tenantId, value) {
    const type = classify(value);
    if (!type) return null;

    if (type === 'ip' && isPrivateIp(value)) {
      // Hard stop: never send a customer's internal addressing to a third party.
      return { value, type, verdict: 'internal', sources: [], confidence: 0,
        note: 'Alamat internal customer (RFC1918) — tidak dikirim ke layanan pihak ketiga.' };
    }
    if (!this.enabled) {
      return { value, type, verdict: 'unknown', sources: [], confidence: 0, note: 'Enrichment dimatikan.' };
    }

    const key = type + ':' + String(value).toLowerCase();
    const cached = this._cacheGet(key);
    if (cached) return { ...cached, cached: true };

    const sources = [];
    const local = this._fromIocs(store, tenantId, value);
    if (local) sources.push(local);
    const feed = await this._fromFeed(value, type);
    if (feed) sources.push(feed);

    const worst = sources.find((s) => s.verdict === 'malicious') || null;
    const out = {
      value, type,
      verdict: worst ? 'malicious' : 'unknown',
      threat: worst ? worst.threat : null,
      confidence: worst ? worst.confidence : 0,
      country: (sources.find((s) => s.country) || {}).country || null,
      sources: sources.map((s) => ({ name: s.source, verdict: s.verdict, threat: s.threat || null, confidence: s.confidence ?? null })),
      note: worst ? null : 'Tidak ditemukan pada feed yang aktif — belum tentu aman, hanya belum dikenal.',
    };
    return this._cacheSet(key, out, !!worst);
  }

  /** Enrich every observable on an incident. Public IPs/domains/hashes only. */
  async enrichIncident(store, tenantId, incident, max = 12) {
    const ent = incident.entities || {};
    const candidates = [...new Set([].concat(ent.sources || [], ent.destinations || [],
      (incident.timeline || []).map((e) => e.source)).filter(Boolean))].slice(0, max);
    const results = [];
    for (const c of candidates) {
      try { const r = await this.lookup(store, tenantId, c); if (r) results.push(r); }
      catch (_) { /* one bad lookup must not fail the investigation */ }
    }
    const malicious = results.filter((r) => r.verdict === 'malicious');
    return {
      observables: results,
      maliciousCount: malicious.length,
      internalCount: results.filter((r) => r.verdict === 'internal').length,
      unknownCount: results.filter((r) => r.verdict === 'unknown').length,
      countries: [...new Set(results.map((r) => r.country).filter(Boolean))],
      summary: malicious.length
        ? `${malicious.length} indikator dikenal berbahaya: ${malicious.map((m) => m.value + ' (' + (m.threat || 'known bad') + ')').join(', ')}`
        : (results.length ? 'Tidak ada indikator yang cocok dengan feed ancaman aktif.' : 'Tidak ada observable publik pada insiden ini.'),
      at: new Date().toISOString(),
    };
  }
}

module.exports = { Enrichment, classify };
