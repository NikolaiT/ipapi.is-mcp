'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { PassThrough } = require('node:stream');
const { createHttpServer, runStdio } = require('../src/mcp');

const FIXTURES = {
  '85.203.46.163': {
    ip: '85.203.46.163',
    hostname: 'exit-lon.example.net',
    is_vpn: true,
    is_proxy: false,
    is_tor: false,
    is_datacenter: true,
    is_abuser: true,
    abuser: { source_count: 4, total_sources: 12 },
    vpn: { service: 'Private Internet Access', type: 'exit_node' },
    datacenter: { datacenter: 'Equinix' },
    company: { name: 'EXPRESS-EQUINIX-LONDON', type: 'hosting' },
    asn: { asn: 12345, org: 'Equinix', type: 'hosting', abuser_score: '0.12 (High)' },
    location: { city: 'London', country: 'United Kingdom', country_code: 'GB', timezone: 'Europe/London', accuracy: 'HIGH' },
  },
  '170.203.212.1': {
    ip: '170.203.212.1',
    is_vpn: false,
    is_proxy: false,
    is_tor: false,
    is_datacenter: false,
    is_abuser: false,
    is_satellite: true,
    egress_service: { type: 'satellite', provider: 'Starlink' },
    company: { name: 'SpaceX Starlink', type: 'isp' },
    location: { city: 'Los Angeles', country: 'United States', country_code: 'US' },
  },
  '165.225.10.1': {
    ip: '165.225.10.1',
    is_vpn: false,
    is_proxy: false,
    is_tor: false,
    is_datacenter: false,
    is_abuser: false,
    egress_service: { type: 'secure_web_gateway', provider: 'Zscaler' },
    company: { name: 'Zscaler Inc.', type: 'business' },
  },
  '66.249.70.224': {
    ip: '66.249.70.224',
    hostname: 'crawl-66-249-70-224.googlebot.com',
    is_vpn: false,
    is_proxy: false,
    is_tor: false,
    is_datacenter: true,
    is_crawler: 'GoogleBot',
    datacenter: { datacenter: 'Google Cloud' },
    company: { name: 'Google LLC', type: 'hosting' },
  },
  '1.1.1.1': {
    ip: '1.1.1.1',
    hostname: 'one.one.one.one',
    is_anycast: true,
    is_vpn: false,
    is_proxy: false,
    is_tor: false,
    is_datacenter: true,
    location: { country: 'Australia', country_code: 'AU', accuracy: 'VERY_LOW' },
  },
  AS15169: {
    asn: 15169,
    org: 'Google LLC',
    type: 'hosting',
    active: true,
    abuser_score: '0.001 (Low)',
    prefixes: Array.from({ length: 50 }, (_, i) => `8.8.${i}.0/24`),
    prefixesIPv6: Array.from({ length: 30 }, (_, i) => `2001:4860:${i}::/48`),
  },
};

function makeFakeFetch() {
  const calls = [];
  const fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, body, auth: init.headers.authorization || '' });
    if (body.format === 'toon') {
      return { ok: true, status: 200, text: async () => `ip: ${body.q}\nis_vpn: true\nvpn:\n  service: Private Internet Access` };
    }
    if (body.ips) {
      return {
        ok: true,
        status: 200,
        json: async () => Object.fromEntries(body.ips.map((ip) => [ip, FIXTURES[ip] || { ip, is_vpn: false, is_proxy: false, is_tor: false }])),
      };
    }
    const val = FIXTURES[body.q] || { ip: body.q, company: 'Keyless Co', country: 'Germany' };
    return { ok: true, status: 200, json: async () => val };
  };
  return { fetch, calls };
}

test('stdio MCP: initialize, tools/list, lookup_ip (summary + toon), triage_ips, lookup_asn pagination, lookup_domain, check_risk', async () => {
  const { fetch, calls } = makeFakeFetch();
  const input = new PassThrough();
  const output = new PassThrough();
  const responses = [];
  let buf = '';
  output.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      responses.push(JSON.parse(buf.slice(0, nl)));
      buf = buf.slice(nl + 1);
    }
  });

  const rl = runStdio({
    key: 'ro_stdio_key',
    fetch,
    input,
    output,
    resolveDns: async (host) => (host === 'example.com' ? [{ address: '1.1.1.1' }, { address: '10.0.0.1' }] : []),
  });

  const send = async (msg) => {
    const before = responses.length;
    input.write(`${JSON.stringify(msg)}\n`);
    for (let i = 0; i < 100 && responses.length === before; i += 1) {
      await new Promise((r) => setTimeout(r, 5));
    }
    return responses[responses.length - 1];
  };

  try {
    const init = await send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
    assert.equal(init.result.protocolVersion, '2025-06-18');
    assert.equal(init.result.serverInfo.name, 'ipapi.is');

    const list = await send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.deepEqual(list.result.tools.map((t) => t.name), ['lookup_ip', 'triage_ips', 'lookup_asn', 'lookup_domain', 'check_risk']);
    assert.ok(list.result.tools.every((t) => t.annotations?.readOnlyHint === true));

    // lookup_ip summary
    const summary = await send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'lookup_ip', arguments: { ip: '85.203.46.163' } } });
    assert.match(summary.result.content[0].text, /VPN \(Private Internet Access\)/);
    assert.match(summary.result.content[0].text, /ABUSER \(4\/12 feeds\)/);
    assert.equal(calls[0].auth, 'Bearer ro_stdio_key');

    // lookup_ip TOON
    const toon = await send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'lookup_ip', arguments: { ip: '85.203.46.163', format: 'toon' } } });
    assert.match(toon.result.content[0].text, /service: Private Internet Access/);

    // triage_ips raw log extraction + private IP skipping
    const triage = await send({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'triage_ips',
        arguments: { text: 'ssh fail 192.168.0.5 85.203.46.163 165.225.10.1 66.249.70.224 170.203.212.1 10.0.0.1' },
      },
    });
    const triageText = triage.result.content[0].text;
    assert.match(triageText, /Triaged 4 unique public IP\(s\) \(skipped 2 private\/bogon\)/);
    assert.match(triageText, /VPN — Private Internet Access \(1\)/);
    assert.match(triageText, /Zscaler \(secure_web_gateway\)/);
    assert.match(triageText, /GoogleBot:/);

    // lookup_asn caps prefixes and exposes total counts + pagination
    const asn = await send({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'lookup_asn', arguments: { asn: '15169', prefix_limit: 5, prefix_offset: 10 } } });
    const asnObj = JSON.parse(asn.result.content[0].text);
    assert.equal(asnObj.prefixes_count, 50);
    assert.equal(asnObj.prefixesIPv6_count, 30);
    assert.equal(asnObj.prefixes.length, 5);
    assert.equal(asnObj.prefixes[0], '8.8.10.0/24');

    // lookup_domain resolves DNS and skips private IPs
    const dom = await send({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'lookup_domain', arguments: { domain: 'https://example.com/path' } } });
    assert.match(dom.result.content[0].text, /Domain: example\.com/);
    assert.match(dom.result.content[0].text, /ANYCAST/);
    assert.match(dom.result.content[0].text, /location\.accuracy is VERY_LOW/);

    // check_risk blocks VPN and warns (without blocking) on Starlink & Zscaler
    const vpnRisk = JSON.parse((await send({ jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'check_risk', arguments: { ip: '85.203.46.163' } } })).result.content[0].text);
    assert.equal(vpnRisk.verdict, 'block');
    assert.equal(vpnRisk.vpn, 'Private Internet Access');

    const zscalerRisk = JSON.parse((await send({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'check_risk', arguments: { ip: '165.225.10.1' } } })).result.content[0].text);
    assert.equal(zscalerRisk.verdict, 'allow');
    assert.match(zscalerRisk.warnings[0], /Secure Web Gateway \(Zscaler\)/);
  } finally {
    rl.close();
  }
});

test('Streamable HTTP MCP: requires Bearer key on hosted tools/call, isolates keys per request, serves health & discovery', async () => {
  const { fetch, calls } = makeFakeFetch();
  const server = createHttpServer({ fetch, requireKey: true });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    const health = await (await globalThis.fetch(`${base}/health`)).json();
    assert.equal(health.ok, true);

    const wellKnown = await (await globalThis.fetch(`${base}/.well-known/mcp.json`)).json();
    assert.equal(wellKnown.transport, 'streamable-http');

    // initialize & tools/list work without auth so MCP clients can inspect tools first
    const initRes = await globalThis.fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
    });
    assert.equal(initRes.status, 200);

    // tools/call without key returns 401 with signup hint
    const unauth = await globalThis.fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'lookup_ip', arguments: { ip: '1.1.1.1' } } }),
    });
    assert.equal(unauth.status, 401);
    assert.match(unauth.headers.get('www-authenticate') || '', /Bearer/);

    // Two tenants with different Bearer keys stay isolated
    const r1 = await globalThis.fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ro_tenant_a' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'lookup_ip', arguments: { ip: '1.1.1.1' } } }),
    });
    assert.equal(r1.status, 200);

    const r2 = await globalThis.fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': 'ro_tenant_b' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'lookup_ip', arguments: { ip: '1.1.1.1' } } }),
    });
    assert.equal(r2.status, 200);
    assert.deepEqual(calls.map((c) => c.auth), ['Bearer ro_tenant_a', 'Bearer ro_tenant_b']);

    // Notification returns 202 Accepted with empty body
    const notif = await globalThis.fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    });
    assert.equal(notif.status, 202);
  } finally {
    server.close();
  }
});
