'use strict';
/**
 * Geo enrichment for the Global Threat Map.
 *
 * We only ever report a country the SIEM actually told us about. There is no
 * embedded GeoIP database here, so we never guess a location from an IP —
 * an unknown origin is reported as unknown, and a private/RFC1918 source is
 * reported as internal. Both are surfaced in the UI so an empty map can be
 * explained instead of just looking broken.
 */

/** ISO-3166 alpha-2 for the country names SIEMs commonly emit. */
const NAME_TO_ISO = {
  'united states': 'US', 'united states of america': 'US', 'usa': 'US',
  'russia': 'RU', 'russian federation': 'RU',
  'china': 'CN', "china, people's republic of": 'CN',
  'indonesia': 'ID', 'netherlands': 'NL', 'brazil': 'BR',
  'iran': 'IR', 'iran, islamic republic of': 'IR',
  'north korea': 'KP', "korea, democratic people's republic of": 'KP',
  'south korea': 'KR', 'korea, republic of': 'KR', 'korea': 'KR',
  'singapore': 'SG', 'germany': 'DE', 'india': 'IN',
  'united kingdom': 'GB', 'great britain': 'GB', 'england': 'GB',
  'france': 'FR', 'japan': 'JP', 'vietnam': 'VN', 'viet nam': 'VN',
  'ukraine': 'UA', 'turkey': 'TR', 'türkiye': 'TR', 'nigeria': 'NG',
  'south africa': 'ZA', 'australia': 'AU', 'canada': 'CA', 'mexico': 'MX',
  'pakistan': 'PK', 'thailand': 'TH', 'malaysia': 'MY', 'philippines': 'PH',
  'poland': 'PL', 'italy': 'IT', 'spain': 'ES', 'romania': 'RO',
  'bangladesh': 'BD', 'egypt': 'EG', 'argentina': 'AR', 'colombia': 'CO',
  'chile': 'CL', 'peru': 'PE', 'sweden': 'SE', 'norway': 'NO',
  'finland': 'FI', 'denmark': 'DK', 'switzerland': 'CH', 'austria': 'AT',
  'belgium': 'BE', 'ireland': 'IE', 'portugal': 'PT', 'greece': 'GR',
  'czechia': 'CZ', 'czech republic': 'CZ', 'hungary': 'HU', 'bulgaria': 'BG',
  'israel': 'IL', 'saudi arabia': 'SA', 'united arab emirates': 'AE',
  'qatar': 'QA', 'kuwait': 'KW', 'iraq': 'IQ', 'syria': 'SY',
  'kazakhstan': 'KZ', 'uzbekistan': 'UZ', 'belarus': 'BY', 'moldova': 'MD',
  'serbia': 'RS', 'croatia': 'HR', 'slovakia': 'SK', 'slovenia': 'SI',
  'lithuania': 'LT', 'latvia': 'LV', 'estonia': 'EE',
  'hong kong': 'HK', 'taiwan': 'TW', 'macau': 'MO', 'new zealand': 'NZ',
  'kenya': 'KE', 'ghana': 'GH', 'morocco': 'MA', 'algeria': 'DZ',
  'tunisia': 'TN', 'ethiopia': 'ET', 'tanzania': 'TZ', 'uganda': 'UG',
  'venezuela': 'VE', 'ecuador': 'EC', 'bolivia': 'BO', 'uruguay': 'UY',
  'paraguay': 'PY', 'panama': 'PA', 'costa rica': 'CR', 'cuba': 'CU',
  'dominican republic': 'DO', 'guatemala': 'GT', 'honduras': 'HN',
  'nepal': 'NP', 'sri lanka': 'LK', 'myanmar': 'MM', 'cambodia': 'KH',
  'laos': 'LA', 'mongolia': 'MN', 'afghanistan': 'AF', 'azerbaijan': 'AZ',
  'georgia': 'GE', 'armenia': 'AM', 'cyprus': 'CY', 'luxembourg': 'LU',
  'iceland': 'IS', 'malta': 'MT', 'albania': 'AL', 'north macedonia': 'MK',
  'bosnia and herzegovina': 'BA', 'montenegro': 'ME', 'kosovo': 'XK',
  'seychelles': 'SC', 'mauritius': 'MU', 'zimbabwe': 'ZW', 'zambia': 'ZM',
  'angola': 'AO', 'cameroon': 'CM', 'senegal': 'SN', "cote d'ivoire": 'CI',
  'ivory coast': 'CI', 'sudan': 'SD', 'libya': 'LY', 'jordan': 'JO',
  'lebanon': 'LB', 'oman': 'OM', 'bahrain': 'BH', 'yemen': 'YE',
};

/** Normalise whatever the SIEM gave us into an ISO-2 code, or null. */
function iso2(v) {
  if (!v) return null;
  const s = String(v).trim();
  if (/^[A-Za-z]{2}$/.test(s)) return s.toUpperCase();
  const hit = NAME_TO_ISO[s.toLowerCase()];
  return hit || null;
}

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
/** RFC1918 / loopback / link-local / CGNAT — never has a public geolocation. */
function isPrivateIp(ip) {
  const s = String(ip || '').trim();
  if (!s) return false;
  if (s === '::1' || /^f[cd]/i.test(s) || /^fe[89ab]/i.test(s)) return true;
  const m = V4.exec(s);
  if (!m) return false;
  const o = m.slice(1).map(Number);
  if (o.some((n) => n > 255)) return false;
  if (o[0] === 10 || o[0] === 127 || o[0] === 0) return true;
  if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
  if (o[0] === 192 && o[1] === 168) return true;
  if (o[0] === 169 && o[1] === 254) return true;
  if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true;
  return false;
}

function firstOf(obj, paths) {
  for (const p of paths) {
    let cur = obj;
    for (const seg of p.split('.')) { if (cur == null) break; cur = cur[seg]; }
    if (cur != null && cur !== '') return cur;
  }
  return null;
}

/**
 * @returns {{geo: string|null, geoState: 'resolved'|'internal'|'unknown'}}
 * geoState explains WHY geo is null, so the UI can say something useful.
 */
function resolveGeo(rawSource, srcIp) {
  const s = rawSource || {};
  const direct = firstOf(s, [
    // Wazuh (GeoIP enabled on the manager)
    'GeoLocation.country_code2', 'GeoLocation.country_code', 'GeoLocation.country_name',
    'geoip.country_code2', 'geoip.country_name',
    // Elastic Common Schema
    'source.geo.country_iso_code', 'source.geo.country_name',
    'client.geo.country_iso_code', 'client.geo.country_name',
    // UTMStack / generic
    'geo', 'geoLocation', 'countryCode', 'country_code', 'country', 'srcCountry',
    'data.srcgeo.country', 'data.geo.country',
  ]);
  const code = iso2(direct);
  if (code) return { geo: code, geoState: 'resolved' };
  if (isPrivateIp(srcIp)) return { geo: null, geoState: 'internal' };
  return { geo: null, geoState: 'unknown' };
}

module.exports = { resolveGeo, iso2, isPrivateIp, NAME_TO_ISO };
