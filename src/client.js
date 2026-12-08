'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { isIP } = require('node:net');

const DEFAULT_API = 'https://api.ipapi.is/';
const BULK_LIMIT = 1000;

const PRIVATE = [
  /^10\./, /^127\./, /^0\./, /^169\.254\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, /^::1?$/, /^f[cd][0-9a-f]{0,2}:/i, /^fe[89ab][0-9a-f]?:/i,
];

function normalize(ip) {
  const s = String(ip || '').trim();
  return /^::ffff:\d+\.\d+\.\d+\.\d+$/i.test(s) ? s.slice(7) : s;
}

const isPrivate = (ip) => PRIVATE.some((re) => re.test(ip));

const TOKEN_RE = /\[([0-9a-fA-F:.]+)\]|([0-9a-fA-F:.]{3,45})/g;

function extractIps(text) {
  const seen = new Set();
  const publicIps = [];
  const privateIps = [];
  const add = (raw) => {
    const ip = normalize(raw);
    if (!ip || seen.has(ip)) return;
    seen.add(ip);
    if (isPrivate(ip)) privateIps.push(ip);
    else publicIps.push(ip);
  };
  for (const m of String(text || '').matchAll(TOKEN_RE)) {
    let tok = (m[1] || m[2] || '').replace(/^\.+|\.+$/g, '');
    if (!tok) continue;
    const v4Port = tok.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
    if (v4Port) tok = v4Port[1];
    if (isIP(tok)) add(tok);
  }
  return { publicIps, privateIps };
}

/**
 * Optional offline MMDB reader for air-gapped deployments (IPAPI_MMDB_DIR).
 * Loads whichever ipapi.is .mmdb files exist in the directory so it works with
 * either a full Business bundle or a single standalone database subscription.
 */
function createMmdbClient(mmdbDir) {
  let mmdb;
  try {
    mmdb = require('mmdb-lib');
  } catch {
    throw new Error('Offline MMDB mode (IPAPI_MMDB_DIR) requires `mmdb-lib`. Install it with: npm install mmdb-lib');
  }
  const files = {
    location: 'location.mmdb',
    location6: 'location6.mmdb',
    company: 'company.mmdb',
    asn: 'asn.mmdb',
    abuser: 'abuser.mmdb',
    mobile: 'mobile.mmdb',
    crawler: 'crawler.mmdb',
    satellite: 'satellite.mmdb',
    anycast: 'anycast.mmdb',
    egress: 'egress_services.mmdb',
    hosting4: 'HostingRangesIPv4.mmdb',
    hosting6: 'HostingRangesIPv6.mmdb',
    tor: 'tor.mmdb',
    proxy: 'proxy.mmdb',
    vpnEnum: 'enumerated-vpn.mmdb',
    vpnInterp: 'interpolated-vpn.mmdb',
    vpnAssumed: 'assumed-vpn.mmdb',
  };
  const readers = {};
  for (const [k, name] of Object.entries(files)) {
    const p = path.join(mmdbDir, name);
    if (fs.existsSync(p)) readers[k] = new mmdb.Reader(fs.readFileSync(p));
  }
  if (Object.keys(readers).length === 0) {
    throw new Error(`No ipapi.is .mmdb files found in ${mmdbDir}`);
  }
  const get = (k, ip) => (readers[k] ? readers[k].get(ip) : null);

  async function lookup(ip) {
    const addr = normalize(ip);
    const v = isIP(addr);
    if (!v) throw new Error(`Offline MMDB mode supports IPv4/IPv6 addresses only (cannot query "${addr}")`);
    const loc = get(v === 6 ? 'location6' : 'location', addr);
    const hosting = get(v === 6 ? 'hosting6' : 'hosting4', addr);
    const vpn = get('vpnEnum', addr) || get('vpnInterp', addr) || get('vpnAssumed', addr);
    const tor = get('tor', addr);
    const proxy = get('proxy', addr);
    const abuser = get('abuser', addr);
    const crawler = get('crawler', addr);
    const mobile = get('mobile', addr);
    const satellite = get('satellite', addr);
    const anycast = get('anycast', addr);
    const egress = get('egress', addr);
    const company = get('company', addr);
    const asn = get('asn', addr);
    return {
      ip: addr,
      source: 'local_mmdb',
      is_bogon: false,
      is_mobile: Boolean(mobile),
      is_satellite: Boolean(satellite),
      is_anycast: Boolean(anycast),
      is_crawler: crawler?.crawler || crawler?.name || Boolean(crawler),
      is_datacenter: Boolean(hosting),
      is_tor: Boolean(tor),
      is_proxy: Boolean(proxy),
      is_vpn: Boolean(vpn),
      is_abuser: Boolean(abuser),
      ...(hosting ? { datacenter: hosting } : {}),
      ...(vpn ? { vpn } : {}),
      ...(egress ? { egress_service: egress } : {}),
      ...(abuser && typeof abuser === 'object' ? { abuser } : {}),
      ...(company ? { company } : {}),
      ...(asn ? { asn } : {}),
      ...(loc ? { location: loc } : {}),
    };
  }

  async function lookupMany(ips) {
    const out = {};
    for (const ip of ips) out[ip] = await lookup(ip);
    return out;
  }

  async function lookupRaw(ip) {
    return JSON.stringify(await lookup(ip), null, 2);
  }

  return { mode: 'mmdb', hasKey: true, lookup, lookupMany, lookupRaw };
}

function createApiClient(options = {}) {
  const key = options.key ?? process.env.IPAPI_KEY ?? '';
  const baseUrl = String(options.baseUrl || process.env.IPAPI_BASE_URL || DEFAULT_API).replace(/\/?$/, '/');
  const fetchImpl = options.fetch || globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 10000;
  const ttlMs = options.cacheTtlMs ?? 5 * 60 * 1000;
  const cache = new Map();

  const headers = () => ({
    'content-type': 'application/json',
    'user-agent': 'ipapi.is-mcp/1.0.1',
    ...(key ? { authorization: `Bearer ${key}` } : {}),
  });

  async function postJson(payload) {
    const body = key ? { ...payload, key, v: 1 } : payload;
    const res = await fetchImpl(baseUrl, {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data || data.error) {
      const err = new Error(`ipapi.is: ${(data && data.error) || `HTTP ${res.status}`}`);
      err.status = res.status;
      err.code = data && data.error_code;
      throw err;
    }
    return data;
  }

  async function lookup(q, extra = {}) {
    const norm = normalize(q);
    const cacheKey = JSON.stringify([norm, extra]);
    const hit = cache.get(cacheKey);
    if (hit && Date.now() - hit.at < ttlMs) return hit.value;
    const payload = { ...(norm ? { q: norm } : {}), ...extra };
    const data = await postJson(payload);
    if (cache.size >= 5000) cache.delete(cache.keys().next().value);
    cache.set(cacheKey, { at: Date.now(), value: data });
    return data;
  }

  async function lookupMany(ips) {
    const unique = [...new Set(ips.map(normalize).filter(Boolean))];
    if (!unique.length) return {};
    if (!key) {
      // Keyless API forbids bulk POST; gracefully fall back for tiny lists.
      if (unique.length > 5) {
        throw new Error('Bulk lookups require an API key (free 1,000/day key at https://ipapi.is/app/signup; ro_* lookup-only key recommended).');
      }
      const out = {};
      for (const ip of unique) out[ip] = await lookup(ip);
      return out;
    }
    const out = {};
    for (let i = 0; i < unique.length; i += BULK_LIMIT) {
      const batch = unique.slice(i, i + BULK_LIMIT);
      const data = await postJson({ ips: batch });
      for (const ip of batch) {
        if (data[ip]) out[ip] = data[ip];
      }
    }
    return out;
  }

  async function lookupRaw(q, { format = 'toon', ...extra } = {}) {
    const norm = normalize(q);
    const payload = { ...(norm ? { q: norm } : {}), format, ...extra };
    const body = key ? { ...payload, key, v: 1 } : payload;
    const res = await fetchImpl(baseUrl, {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    if (!res.ok) {
      let data = null;
      try { data = JSON.parse(text); } catch { /* ignore */ }
      const err = new Error(`ipapi.is: ${(data && data.error) || text || `HTTP ${res.status}`}`);
      err.status = res.status;
      err.code = data && data.error_code;
      throw err;
    }
    return text;
  }

  return {
    mode: baseUrl === DEFAULT_API ? 'cloud' : 'self_hosted',
    baseUrl,
    hasKey: Boolean(key) || baseUrl !== DEFAULT_API,
    lookup,
    lookupMany,
    lookupRaw,
  };
}

module.exports = {
  DEFAULT_API,
  normalize,
  isPrivate,
  extractIps,
  createApiClient,
  createMmdbClient,
};
