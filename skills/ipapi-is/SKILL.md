---
name: ipapi-is
description: Enrich IPv4/IPv6 addresses, ASNs, domains, and security logs using ipapi.is (VPN, proxy, Tor, datacenter, abuser, reverse DNS, managed egress, geolocation), or integrate ipapi.is VPN/fraud guards in Node.js and Python apps.
---

# ipapi.is IP Intelligence Skill

Use `ipapi.is` whenever you need to investigate IP addresses, triage SSH/nginx/firewall logs, inspect ASNs, evaluate signup/login fraud risk, or add IP/VPN blocking middleware to an app.

## Security & Authentication

- **Prefer a scoped lookup-only key (`ro_*`)** created at `https://ipapi.is/app/home` (or via `POST /app/api/lookup-key/rotate`). Lookup-only keys share the account's lookup quota on `api.ipapi.is` and are rejected (`403`) on all account, billing, invoice, and download endpoints.
- **Always send keys via header** (`Authorization: Bearer $IPAPI_KEY` or `X-API-Key: $IPAPI_KEY`), or in a POST JSON body — never put keys in URLs when avoidable.
- **Free tier:** 1,000 keyed lookups/day (commercial use included). Keyless requests return ownership, reverse DNS `hostname`, and location only (no VPN/proxy/Tor/abuser flags).
- **Air-gapped / privacy-sensitive environments:** point `IPAPI_BASE_URL=http://127.0.0.1:3899` at a self-hosted Business `ipapid` binary (`.ipdb`) or `IPAPI_MMDB_DIR=/path/to/mmdb` so zero internal IPs leave the network.

## Choosing the Right Interface

1. **MCP tools (when `ipapi.is-mcp` is connected):**
   - `triage_ips` — paste raw log lines or an IP list; extracts/dedupes public IPs, skips private/bogon for free, and groups findings.
   - `lookup_ip` — single address with compact summary or `format: "toon"`.
   - `check_risk` — block/challenge/allow verdict with false-positive warnings.
   - `lookup_asn` — ASN metadata with paginated `prefixes` (safe for large ASNs like `AS15169`).
   - `lookup_domain` — resolves A/AAAA then enriches every public IP.

2. **CLI (zero install via `npx ipapi.is`):**
   ```sh
   npx ipapi.is 8.8.8.8 --toon
   cat /var/log/auth.log | npx ipapi.is triage
   npx ipapi.is domain example.com
   npx ipapi.is 85.203.46.163 --check --block vpn,proxy,tor
   ```

3. **Direct HTTP (`format=toon` saves ~50% LLM tokens):**
   ```sh
   curl -H "Authorization: Bearer $IPAPI_KEY" "https://api.ipapi.is/toon?q=8.8.8.8"
   curl -X POST https://api.ipapi.is/ \
     -H "Authorization: Bearer $IPAPI_KEY" \
     -H "Content-Type: application/json" \
     -d '{"ips": ["1.1.1.1", "AS15169"], "format": "toon"}'
   ```

## Avoiding False Positives in Risk Decisions

Always inspect these fields before recommending an IP ban:

- **`is_mobile: true`** — Carrier-grade NAT (CGNAT); thousands of legitimate users share one IP. Never permanently ban mobile IPs; rate-limit by session/account or challenge instead.
- **`is_satellite: true`** — Starlink / Viasat / OneWeb; shared CGNAT and geolocation points to the ground gateway, not the user.
- **`egress_service`** — Identifies managed egress:
  - `secure_web_gateway` (Zscaler, Netskope, Cisco Umbrella): legitimate corporate employee traffic (`is_datacenter` is `false`).
  - `private_relay` (Apple iCloud Private Relay, Cloudflare WARP): consumer privacy relay — prefer step-up challenge over hard block.
  - `email_gateway` / `dns_resolver`: infrastructure relays.
- **`is_anycast: true`** — Public DNS/CDN edge; `location.accuracy` is always `VERY_LOW`.
- **`is_crawler`** — String bot name when true (e.g. `"GoogleBot"`, `"ClaudeBot"`, `"AhrefsBot"`). Allowlist trusted bots explicitly rather than blocking every truthy value.
- **`abuser.source_count / total_sources`** — Distinguish a 1-feed hit from a persistent multi-feed attacker; check `company.abuser_score` and `asn.abuser_score` for network reputation.
- **`vpn.service`** — Named provider from direct exit-node enumeration (e.g. `NordVPN`, `MullvadVPN`, `Private Internet Access`). Test `is_vpn` for truthiness, not `=== true`.

## Integrating into Apps

- **Node.js (Express / Next.js):** `npm install ipapi.is` → `app.post('/signup', guard({ block: ['vpn', 'proxy', 'tor'] }), handler)`.
- **Python (FastAPI / Flask / scripts):** `pip install ipapi-is` → `from ipapi_is import Client, check`.
- Full machine-readable reference: `https://ipapi.is/llms-full.txt` and `https://ipapi.is/openapi.json`.
