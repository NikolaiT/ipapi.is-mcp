'use strict';

const dns = require('node:dns').promises;
const { normalize, isPrivate, extractIps } = require('./client');

const RISK_FLAGS = {
  vpn: 'is_vpn',
  proxy: 'is_proxy',
  tor: 'is_tor',
  datacenter: 'is_datacenter',
  abuser: 'is_abuser',
  crawler: 'is_crawler',
  mobile: 'is_mobile',
  satellite: 'is_satellite',
};

function falsePositiveWarnings(r) {
  const warnings = [];
  if (r.is_mobile) {
    warnings.push('Mobile ISP (CGNAT): many legitimate users share this IP — avoid permanent IP bans.');
  }
  if (r.is_satellite) {
    warnings.push(`Satellite ISP (${r.egress_service?.provider || 'satellite'}): shared CGNAT IP; geolocation reflects ground gateway, not user.`);
  }
  if (r.egress_service && r.egress_service.type === 'secure_web_gateway') {
    warnings.push(`Corporate Secure Web Gateway (${r.egress_service.provider}): legitimate enterprise user traffic, not a generic datacenter bot.`);
  }
  if (r.egress_service && r.egress_service.type === 'private_relay') {
    warnings.push(`Privacy relay (${r.egress_service.provider}): consumer privacy proxy (e.g. Apple iCloud Private Relay / WARP); consider challenge over hard block.`);
  }
  if (r.is_anycast) {
    warnings.push('Anycast prefix: announced from many sites globally; location.accuracy is VERY_LOW.');
  }
  if (typeof r.is_crawler === 'string') {
    warnings.push(`Identified crawler/bot (${r.is_crawler}): verify whether this bot should be allowlisted before blocking.`);
  }
  return warnings;
}

function buildRiskVerdict(ip, r, blockFlags = ['vpn', 'proxy', 'tor']) {
  if (!r || r.is_bogon) {
    return { ip, verdict: 'allow', blocked: false, reasons: [], warnings: ['Bogon or unroutable address.'] };
  }
  const keyless = !('is_vpn' in r) && !('is_tor' in r) && !('is_proxy' in r);
  if (keyless) {
    return {
      ip,
      verdict: 'unknown',
      blocked: false,
      reasons: [],
      warnings: ['Keyless lookup: detection flags (VPN, proxy, Tor, datacenter, abuser) require a free API key from https://ipapi.is/app/signup (use a scoped ro_* lookup-only key for agents).'],
    };
  }
  const reasons = blockFlags.filter((f) => RISK_FLAGS[f] && Boolean(r[RISK_FLAGS[f]]));
  const warnings = falsePositiveWarnings(r);
  let verdict = 'allow';
  if (reasons.length > 0) {
    // Soften to challenge if the only trigger is a consumer privacy relay or mobile CGNAT without Tor/abuser.
    const onlySoft = reasons.every((x) => x === 'datacenter' || x === 'mobile' || x === 'satellite')
      || (r.egress_service?.type === 'private_relay' && !r.is_tor && !r.is_abuser);
    verdict = onlySoft ? 'challenge' : 'block';
  } else if (r.is_abuser && r.abuser?.source_count >= 2) {
    verdict = 'challenge';
    warnings.push(`Listed on ${r.abuser.source_count}/${r.abuser.total_sources} abuse feeds (not in block_flags, flagged for review).`);
  }
  return {
    ip,
    verdict,
    blocked: reasons.length > 0,
    reasons,
    vpn: r.vpn?.service || null,
    datacenter: r.datacenter?.datacenter || null,
    egress_service: r.egress_service || null,
    crawler: typeof r.is_crawler === 'string' ? r.is_crawler : null,
    abuser: r.is_abuser ? (r.abuser || { listed: true }) : null,
    warnings,
  };
}

function formatCompactIpSummary(r) {
  if (!r || typeof r !== 'object') return 'No data returned.';
  const keyless = !('is_vpn' in r) && !('is_tor' in r);
  const lines = [`IP: ${r.ip}`];
  if (r.hostname) lines.push(`Hostname (PTR): ${r.hostname}`);
  if (r.is_bogon) lines.push('Bogon: true (non-routable)');

  const companyName = typeof r.company === 'object' ? r.company?.name : r.company;
  const companyType = typeof r.company === 'object' ? r.company?.type : null;
  const companyDomain = typeof r.company === 'object' ? r.company?.domain : null;
  if (companyName) {
    lines.push(`Company: ${companyName}${companyType ? ` [${companyType}]` : ''}${companyDomain ? ` (${companyDomain})` : ''}`);
  }
  if (typeof r.asn === 'object' && r.asn?.asn) {
    lines.push(`ASN: AS${r.asn.asn} ${r.asn.org || ''}${r.asn.type ? ` [${r.asn.type}]` : ''}${r.asn.route ? ` (${r.asn.route})` : ''}${r.asn.abuser_score ? ` | abuser_score: ${r.asn.abuser_score}` : ''}`.trim());
  } else if (typeof r.asn === 'string') {
    lines.push(`ASN: ${r.asn}`);
  }

  const loc = r.location || r;
  const geo = [loc.city, loc.state || loc.region, loc.country, loc.country_code ? `(${loc.country_code})` : null].filter(Boolean).join(', ');
  if (geo) lines.push(`Location: ${geo}${loc.timezone ? ` | tz: ${loc.timezone}` : ''}${loc.accuracy ? ` | accuracy: ${loc.accuracy}` : ''}`);

  if (!keyless) {
    const flags = [];
    if (r.is_tor) flags.push('TOR');
    if (r.is_vpn) flags.push(`VPN${r.vpn?.service ? ` (${r.vpn.service})` : ''}`);
    if (r.is_proxy) flags.push('PROXY');
    if (r.is_abuser) flags.push(`ABUSER${r.abuser ? ` (${r.abuser.source_count}/${r.abuser.total_sources} feeds)` : ''}`);
    if (r.is_datacenter) flags.push(`DATACENTER${r.datacenter?.datacenter ? ` (${r.datacenter.datacenter}${r.datacenter.service ? ` / ${r.datacenter.service}` : ''})` : ''}`);
    if (r.is_crawler) flags.push(`CRAWLER${typeof r.is_crawler === 'string' ? ` (${r.is_crawler})` : ''}`);
    if (r.egress_service) flags.push(`EGRESS (${r.egress_service.provider}: ${r.egress_service.type})`);
    if (r.is_mobile) flags.push('MOBILE');
    if (r.is_satellite) flags.push('SATELLITE');
    if (r.is_anycast) flags.push('ANYCAST');
    lines.push(`Signals: ${flags.length ? flags.join(', ') : 'none (clean residential/business)'}`);
    if (r.abuse?.email) lines.push(`Abuse contact: ${r.abuse.email}`);
  } else {
    lines.push('Signals: unavailable (keyless lookup — set IPAPI_KEY with a free 1,000/day key from https://ipapi.is/app/signup for VPN/proxy/Tor/datacenter/abuser flags)');
  }

  const warnings = falsePositiveWarnings(r);
  if (warnings.length) {
    lines.push('Caution:');
    for (const w of warnings) lines.push(`  - ${w}`);
  }
  return lines.join('\n');
}

function summarizeTriage(results) {
  const groups = {
    tor: [],
    vpn: {},
    proxy: [],
    abuser: [],
    crawler: [],
    egress_service: [],
    datacenter: [],
    mobile_or_satellite: [],
    residential_or_other: [],
  };
  for (const [ip, r] of Object.entries(results || {})) {
    if (!r || typeof r !== 'object' || r.error) continue;
    const item = {
      ip,
      hostname: r.hostname || null,
      country: r.location?.country_code || r.country || null,
      org: typeof r.company === 'object' ? r.company?.name : (r.company || null),
      asn: typeof r.asn === 'object' ? (r.asn?.asn ? `AS${r.asn.asn}` : null) : (r.asn || null),
    };
    let flagged = false;
    if (r.is_tor) { groups.tor.push(item); flagged = true; }
    if (r.is_vpn) {
      const svc = r.vpn?.service || 'Unknown VPN';
      (groups.vpn[svc] ||= []).push(item);
      flagged = true;
    }
    if (r.is_proxy) { groups.proxy.push(item); flagged = true; }
    if (r.is_abuser) {
      groups.abuser.push({ ...item, sources: r.abuser ? `${r.abuser.source_count}/${r.abuser.total_sources}` : null });
      flagged = true;
    }
    if (r.is_crawler) {
      groups.crawler.push({ ...item, bot: typeof r.is_crawler === 'string' ? r.is_crawler : 'known_bot' });
      flagged = true;
    }
    if (r.egress_service) {
      groups.egress_service.push({ ...item, type: r.egress_service.type, provider: r.egress_service.provider });
      flagged = true;
    }
    if (r.is_datacenter) {
      groups.datacenter.push({ ...item, datacenter: r.datacenter?.datacenter || null });
      flagged = true;
    }
    if (r.is_mobile || r.is_satellite) {
      groups.mobile_or_satellite.push({ ...item, mobile: !!r.is_mobile, satellite: !!r.is_satellite });
      flagged = true;
    }
    if (!flagged) groups.residential_or_other.push(item);
  }
  return groups;
}

function formatTriageReport(groups, totalPublic, skippedPrivate) {
  const lines = [`Triaged ${totalPublic} unique public IP(s)${skippedPrivate ? ` (skipped ${skippedPrivate} private/bogon)` : ''}:`];
  const base = (x) => [x.ip, x.country, x.org || x.asn, x.hostname].filter(Boolean).join(' | ');
  const section = (title, arr, fmt = base) => {
    if (!arr.length) return;
    lines.push(`\n${title} (${arr.length}):`);
    for (const x of arr) lines.push(`  - ${fmt(x)}`);
  };
  section('Tor exits', groups.tor);
  for (const [svc, arr] of Object.entries(groups.vpn)) section(`VPN — ${svc}`, arr);
  section('Open proxies', groups.proxy);
  section('Known abusers', groups.abuser, (x) => `${base(x)}${x.sources ? ` [feeds: ${x.sources}]` : ''}`);
  section('Crawlers / bots', groups.crawler, (x) => `${x.bot}: ${base(x)}`);
  section('Managed egress (SWG / Relay / Satellite — check before blocking)', groups.egress_service, (x) => `${x.provider} (${x.type}): ${base(x)}`);
  section('Datacenters / hosting', groups.datacenter, (x) => `${x.datacenter || 'Hosting'}: ${base(x)}`);
  section('Mobile / satellite (CGNAT — avoid hard IP bans)', groups.mobile_or_satellite);
  section('Residential / ISP / clean', groups.residential_or_other);
  return lines.join('\n');
}

const TOOLS = [
  {
    name: 'lookup_ip',
    description: 'Look up full IP intelligence for an IPv4 or IPv6 address (or omit `ip` for caller IP): company & org type, ASN, reverse DNS PTR hostname, geolocation, datacenter, named VPN exit node, proxy, Tor, managed egress service (Zscaler, Starlink, iCloud Private Relay), crawler/bot, anycast, and abuser feed count. Defaults to a compact LLM-friendly summary with false-positive warnings; also supports `format: "toon"` or `"json"`.',
    inputSchema: {
      type: 'object',
      properties: {
        ip: { type: 'string', description: 'IPv4 or IPv6 address (omit for caller IP)' },
        format: { type: 'string', enum: ['summary', 'toon', 'json'], default: 'summary', description: 'Output format: compact risk summary (default), TOON, or raw JSON' },
        all_companies: { type: 'boolean', description: 'Return every WHOIS record covering the address' },
        geoloc_meta: { type: 'boolean', description: 'Include RFC 8805 geofeed URLs that located the address' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'triage_ips',
    description: 'Security triage for multiple IPs or a raw log snippet (nginx, SSH auth.log, firewall, SIEM alert). Automatically extracts and deduplicates public IPv4/IPv6 addresses, skips private/bogon IPs for free, enriches via bulk API, and groups results into Tor, named VPN providers, open proxies, abusers (with feed counts), crawlers, managed egress services (SWG/Private Relay/Starlink), datacenters, mobile CGNAT, and residential ISPs.',
    inputSchema: {
      type: 'object',
      properties: {
        ips: { type: 'array', items: { type: 'string' }, description: 'List of IPv4/IPv6 addresses (up to 500)' },
        text: { type: 'string', description: 'Raw log text or alert payload to extract IPs from' },
        include_raw: { type: 'boolean', default: false, description: 'Also return structured JSON groups + per-IP records' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'lookup_asn',
    description: 'Look up Autonomous System metadata (org, type, RIR, country, abuse contact, abuser score, active status, prefix counts) with paginated/capped IPv4 and IPv6 prefixes so large networks like AS15169 never overflow context.',
    inputSchema: {
      type: 'object',
      required: ['asn'],
      properties: {
        asn: { type: 'string', description: 'AS number, e.g. "AS15169" or "15169"' },
        prefix_limit: { type: 'integer', minimum: 0, maximum: 200, default: 20, description: 'Max prefixes to include per IP version (default 20, max 200)' },
        prefix_offset: { type: 'integer', minimum: 0, default: 0, description: 'Offset for paginating prefixes' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'lookup_domain',
    description: 'Resolve a domain name to its A and AAAA IP addresses via DNS, then enrich every public IP with ipapi.is (hosting provider, CDN/anycast, ASN, company, abuse, location).',
    inputSchema: {
      type: 'object',
      required: ['domain'],
      properties: {
        domain: { type: 'string', description: 'Hostname or domain name, e.g. "example.com"' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'check_risk',
    description: 'Opinionated block/challenge/allow policy verdict for signup, login, checkout, or firewall decisions. Distinguishes true threats (Tor, named VPNs, open proxies, multi-feed abusers) from common false-positive traps (mobile CGNAT, Starlink satellite, Zscaler/Netskope corporate SWGs, Apple iCloud Private Relay, anycast, and allowlisted crawlers).',
    inputSchema: {
      type: 'object',
      required: ['ip'],
      properties: {
        ip: { type: 'string', description: 'IPv4 or IPv6 address to evaluate' },
        block_flags: {
          type: 'array',
          items: { type: 'string', enum: Object.keys(RISK_FLAGS) },
          default: ['vpn', 'proxy', 'tor'],
          description: 'Signals that trigger a block/challenge verdict (default: vpn, proxy, tor)',
        },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
];

async function executeTool(name, args = {}, client, { resolveDns } = {}) {
  const dnsLookup = resolveDns || ((host) => dns.lookup(host, { all: true }));

  if (name === 'lookup_ip') {
    const ip = args.ip ? normalize(args.ip) : '';
    if (ip && isPrivate(ip)) {
      return `IP: ${ip}\nPrivate/loopback/link-local address (not routable on the public Internet; skipped API call).`;
    }
    const extra = {};
    if (args.all_companies) extra.all_companies = '1';
    if (args.geoloc_meta) extra.geoloc_meta = '1';
    if (args.format === 'toon') {
      return await client.lookupRaw(ip, { format: 'toon', ...extra });
    }
    const data = await client.lookup(ip, extra);
    if (args.format === 'json') return JSON.stringify(data, null, 2);
    return formatCompactIpSummary(data);
  }

  if (name === 'triage_ips') {
    const combined = [...(Array.isArray(args.ips) ? args.ips : []), args.text || ''].join('\n');
    const { publicIps, privateIps } = extractIps(combined);
    if (publicIps.length === 0) {
      return `No public IP addresses found${privateIps.length ? ` (skipped ${privateIps.length} private/bogon)` : ''}.`;
    }
    const capped = publicIps.slice(0, 500);
    const truncated = publicIps.length - capped.length;
    const results = await client.lookupMany(capped);
    const groups = summarizeTriage(results);
    const report = formatTriageReport(groups, capped.length, privateIps.length)
      + (truncated > 0 ? `\n\nNote: capped at first 500 unique public IPs (${truncated} more omitted).` : '');
    if (args.include_raw) {
      return `${report}\n\n\`\`\`json\n${JSON.stringify({ groups, results }, null, 2)}\n\`\`\``;
    }
    return report;
  }

  if (name === 'lookup_asn') {
    const raw = String(args.asn || '').trim();
    if (!raw) throw new Error('asn is required (e.g. "AS15169")');
    const query = /^as\d+$/i.test(raw) ? raw.toUpperCase() : `AS${raw.replace(/\D/g, '')}`;
    const limit = Math.min(200, Math.max(0, Number.isFinite(args.prefix_limit) ? args.prefix_limit : 20));
    const offset = Math.max(0, Number.isFinite(args.prefix_offset) ? args.prefix_offset : 0);
    const data = await client.lookup(query);
    const v4 = Array.isArray(data.prefixes) ? data.prefixes : [];
    const v6 = Array.isArray(data.prefixesIPv6) ? data.prefixesIPv6 : [];
    const out = {
      ...data,
      prefixes_count: v4.length,
      prefixesIPv6_count: v6.length,
      prefix_window: { offset, limit },
      prefixes: v4.slice(offset, offset + limit),
      prefixesIPv6: v6.slice(offset, offset + limit),
    };
    return JSON.stringify(out, null, 2);
  }

  if (name === 'lookup_domain') {
    const domain = String(args.domain || '').trim().replace(/^https?:\/\//i, '').split('/')[0];
    if (!domain) throw new Error('domain is required');
    const records = await dnsLookup(domain);
    const allIps = [...new Set(records.map((r) => normalize(r.address)))];
    const pub = allIps.filter((ip) => !isPrivate(ip));
    if (!pub.length) {
      return JSON.stringify({ domain, resolved_ips: allIps, note: 'All resolved addresses are private/non-routable.' }, null, 2);
    }
    const results = pub.length === 1 ? { [pub[0]]: await client.lookup(pub[0]) } : await client.lookupMany(pub);
    const summaries = pub.map((ip) => formatCompactIpSummary(results[ip])).join('\n\n---\n\n');
    return `Domain: ${domain}\nResolved public IPs (${pub.length}): ${pub.join(', ')}\n\n${summaries}`;
  }

  if (name === 'check_risk') {
    const ip = normalize(args.ip || '');
    if (!ip) throw new Error('ip is required');
    if (isPrivate(ip)) {
      return JSON.stringify({ ip, verdict: 'allow', blocked: false, private: true, reasons: [], warnings: ['Private/loopback address; skipped API call.'] }, null, 2);
    }
    const blockFlags = Array.isArray(args.block_flags) && args.block_flags.length ? args.block_flags : ['vpn', 'proxy', 'tor'];
    const data = await client.lookup(ip);
    const verdict = buildRiskVerdict(ip, data, blockFlags);
    return JSON.stringify(verdict, null, 2);
  }

  throw new Error(`Unknown tool: ${name}`);
}

module.exports = {
  TOOLS,
  executeTool,
  buildRiskVerdict,
  formatCompactIpSummary,
  summarizeTriage,
  formatTriageReport,
};
