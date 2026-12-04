#!/usr/bin/env node
'use strict';

const { runStdio, createHttpServer } = require('../src/mcp');

const HELP = `ipapi.is-mcp — MCP server for ipapi.is IP intelligence

Usage:
  ipapi-mcp                              Run over stdio (Claude Desktop, Cursor, VS Code, Claude Code)
  ipapi-mcp --http [--port 3900]         Run Streamable HTTP server (POST /mcp)

Options:
  --http                  Enable Streamable HTTP transport instead of stdio
  --host <addr>           Bind address for --http (default: 127.0.0.1)
  --port <num>            Bind port for --http (default: $PORT or 3900)
  --base-url <url>        Point at self-hosted ipapid (e.g. http://127.0.0.1:3899)
  --mmdb-dir <path>       Air-gapped offline mode using local ipapi.is .mmdb files
  --allow-keyless         Allow unauthenticated requests on --http (only for local/private networks)
  -h, --help              Show this help

Environment:
  IPAPI_KEY               API key (ro_* lookup-only key recommended for AI agents)
  IPAPI_BASE_URL          Self-hosted ipapid base URL (overrides https://api.ipapi.is/)
  IPAPI_MMDB_DIR          Path to local ipapi.is .mmdb files (air-gapped mode; requires mmdb-lib)
`;

const args = process.argv.slice(2);
let httpMode = false;
let host = process.env.HOST || '127.0.0.1';
let port = Number(process.env.PORT || 3900);
let baseUrl = process.env.IPAPI_BASE_URL || '';
let mmdbDir = process.env.IPAPI_MMDB_DIR || '';
let allowKeyless = false;

for (let i = 0; i < args.length; i += 1) {
  const a = args[i];
  if (a === '-h' || a === '--help') {
    process.stdout.write(HELP);
    process.exit(0);
  } else if (a === '--http') {
    httpMode = true;
  } else if (a === '--host') {
    host = args[++i];
  } else if (a === '--port') {
    port = Number(args[++i]);
  } else if (a === '--base-url') {
    baseUrl = args[++i];
  } else if (a === '--mmdb-dir') {
    mmdbDir = args[++i];
  } else if (a === '--allow-keyless') {
    allowKeyless = true;
  } else {
    process.stderr.write(`Unknown option: ${a}\n`);
    process.exit(1);
  }
}

if (httpMode) {
  const server = createHttpServer({
    baseUrl: baseUrl || undefined,
    mmdbDir: mmdbDir || undefined,
    requireKey: allowKeyless ? false : undefined,
    fallbackKey: process.env.IPAPI_KEY || '',
  });
  server.listen(port, host, () => {
    process.stderr.write(`[ipapi-mcp] Streamable HTTP listening on http://${host}:${port}/mcp\n`);
  });
} else {
  runStdio({ baseUrl: baseUrl || undefined, mmdbDir: mmdbDir || undefined });
}
