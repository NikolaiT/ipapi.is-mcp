'use strict';

const http = require('node:http');
const readline = require('node:readline');
const { createApiClient, createMmdbClient } = require('./client');
const { TOOLS, executeTool } = require('./tools');

const SERVER_INFO = { name: 'ipapi.is', version: '1.0.1' };
const PROTOCOL_VERSIONS = new Set(['2025-06-18', '2025-03-26', '2024-11-05']);
const DEFAULT_PROTOCOL = '2025-06-18';
const MAX_HTTP_BODY = 1024 * 1024; // 1 MB

function extractHeaderKey(headers = {}) {
  const auth = typeof headers.authorization === 'string' ? headers.authorization.trim() : '';
  if (/^bearer\s+/i.test(auth)) {
    const tok = auth.replace(/^bearer\s+/i, '').trim();
    if (tok) return tok;
  }
  const xKey = typeof headers['x-api-key'] === 'string' ? headers['x-api-key'].trim() : '';
  return xKey || '';
}

function rpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function rpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}

async function handleJsonRpcMessage(msg, { getClient, resolveDns }) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return rpcError(msg?.id, -32600, 'Invalid JSON-RPC 2.0 request');
  }
  // Notifications have no `id` and expect no JSON-RPC response body.
  const isNotification = msg.id === undefined;

  if (msg.method === 'notifications/initialized' || msg.method === 'notifications/cancelled') {
    return null;
  }
  if (msg.method === 'initialize') {
    const requested = msg.params?.protocolVersion;
    const protocolVersion = PROTOCOL_VERSIONS.has(requested) ? requested : DEFAULT_PROTOCOL;
    return rpcResult(msg.id, {
      protocolVersion,
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
      instructions: 'ipapi.is IP intelligence tools. Prefer `triage_ips` for multi-IP logs, `lookup_ip` for single addresses, `check_risk` for block/challenge verdicts that guard against CGNAT/SWG/Starlink false positives, `lookup_asn` for paginated ASN data, and `lookup_domain` for DNS+IP enrichment.',
    });
  }
  if (msg.method === 'ping') {
    return isNotification ? null : rpcResult(msg.id, {});
  }
  if (msg.method === 'tools/list') {
    return rpcResult(msg.id, { tools: TOOLS });
  }
  if (msg.method === 'tools/call') {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments || {};
    try {
      const client = getClient();
      const text = await executeTool(toolName, toolArgs, client, { resolveDns });
      return rpcResult(msg.id, { content: [{ type: 'text', text }] });
    } catch (err) {
      return rpcResult(msg.id, {
        content: [{ type: 'text', text: `Error: ${err.message}` }],
        isError: true,
      });
    }
  }
  if (isNotification) return null;
  return rpcError(msg.id, -32601, `Method not found: ${msg.method}`);
}

/** Local stdio MCP transport (Claude Desktop, Cursor, VS Code, Claude Code, Antigravity). */
function runStdio(options = {}) {
  const mmdbDir = options.mmdbDir || process.env.IPAPI_MMDB_DIR || '';
  const client = mmdbDir
    ? createMmdbClient(mmdbDir)
    : createApiClient({
      key: options.key ?? process.env.IPAPI_KEY ?? '',
      baseUrl: options.baseUrl || process.env.IPAPI_BASE_URL,
      fetch: options.fetch,
    });
  const input = options.input || process.stdin;
  const output = options.output || process.stdout;
  const rl = readline.createInterface({ input, crlfDelay: Infinity });

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      output.write(`${JSON.stringify(rpcError(null, -32700, 'Parse error'))}\n`);
      return;
    }
    const resp = await handleJsonRpcMessage(parsed, { getClient: () => client, resolveDns: options.resolveDns });
    if (resp) output.write(`${JSON.stringify(resp)}\n`);
  });

  return rl;
}

/**
 * Hosted Streamable HTTP MCP transport (https://mcp.ipapi.is/mcp).
 * Stateless per request: each caller authenticates via `Authorization: Bearer <key>`
 * or `X-API-Key: <key>` so multi-tenant callers never share a single IP quota.
 */
function createHttpServer(options = {}) {
  const baseUrl = options.baseUrl || process.env.IPAPI_BASE_URL;
  const mmdbDir = options.mmdbDir || process.env.IPAPI_MMDB_DIR || '';
  const sharedMmdb = mmdbDir ? createMmdbClient(mmdbDir) : null;
  const requireKey = options.requireKey ?? (!sharedMmdb && !baseUrl);
  const publicUrl = options.publicUrl || 'https://mcp.ipapi.is/mcp';

  // Tiny per-key client cache (keyed by API key) so repeated calls reuse lookup cache safely.
  const clients = new Map();
  const clientFor = (key) => {
    if (sharedMmdb) return sharedMmdb;
    let c = clients.get(key);
    if (!c) {
      if (clients.size >= 500) clients.delete(clients.keys().next().value);
      c = createApiClient({ key, baseUrl, fetch: options.fetch });
      clients.set(key, c);
    }
    return c;
  };

  return http.createServer((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, Mcp-Session-Id, MCP-Protocol-Version');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const urlPath = new URL(req.url, 'http://localhost').pathname;

    if (req.method === 'GET' && urlPath === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, server: SERVER_INFO, mode: sharedMmdb ? 'mmdb' : (baseUrl ? 'self_hosted' : 'cloud') }));
      return;
    }

    if (req.method === 'GET' && urlPath === '/.well-known/mcp.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        name: 'ipapi.is',
        description: 'IP intelligence MCP server: VPN, proxy, Tor, datacenter, abuser, ASN, reverse DNS, and geolocation.',
        endpoint: publicUrl,
        transport: 'streamable-http',
        authentication: { type: 'bearer', header: 'Authorization', note: 'Use a free or paid ipapi.is API key (ro_* lookup-only key recommended): https://ipapi.is/app/signup' },
        documentation: 'https://ipapi.is/llms.txt',
      }, null, 2));
      return;
    }

    if (urlPath !== '/mcp' && urlPath !== '/') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found. MCP endpoint is POST /mcp' }));
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'POST, OPTIONS' });
      res.end(JSON.stringify({ error: 'Method Not Allowed. Send MCP JSON-RPC requests via POST /mcp.' }));
      return;
    }

    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_HTTP_BODY) {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(rpcError(null, -32600, 'Request body too large')));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', async () => {
      if (res.writableEnded) return;
      let msg;
      try {
        msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(rpcError(null, -32700, 'Parse error')));
        return;
      }

      const key = extractHeaderKey(req.headers) || options.fallbackKey || '';
      const needsAuth = requireKey && msg?.method === 'tools/call';
      if (needsAuth && !key) {
        res.writeHead(401, {
          'Content-Type': 'application/json',
          'WWW-Authenticate': 'Bearer realm="ipapi.is", error="invalid_token", error_description="Send Authorization: Bearer <IPAPI_KEY> (free 1,000/day key at https://ipapi.is/app/signup; ro_* lookup-only key recommended)"',
        });
        res.end(JSON.stringify(rpcError(msg?.id, -32001, 'API key required on hosted MCP. Send Authorization: Bearer <IPAPI_KEY> (get a free 1,000/day key at https://ipapi.is/app/signup; ro_* lookup-only key recommended).')));
        return;
      }

      const resp = await handleJsonRpcMessage(msg, {
        getClient: () => clientFor(key),
        resolveDns: options.resolveDns,
      });
      if (!resp) {
        res.writeHead(202);
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(resp));
    });
  });
}

module.exports = {
  SERVER_INFO,
  handleJsonRpcMessage,
  runStdio,
  createHttpServer,
  extractHeaderKey,
};
