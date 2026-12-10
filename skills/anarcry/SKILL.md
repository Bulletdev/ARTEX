---
name: anarcry
author: Bulletdev
description: AnarCry scanner integration via artex-middleware MCP - 30 scan tools covering 48 vulnerability modules with caching, circuit breakers and rate limiting.
---

# AnarCry Scanner (via Middleware)

Use this skill to run vulnerability scans through the artex-middleware MCP gateway. The middleware wraps AnarCry's 48 scanner modules behind 30 MCP tools, adding L1/L2 caching, circuit breakers per target+group, rate limiting (4 req/s, 60/min) and retry with exponential backoff. You do NOT invoke AnarCry directly - always go through the MCP tools.

**Trigger conditions:** any active vulnerability testing phase - after recon/discovery identifies live endpoints, authenticated or unauthenticated. Use when you need to scan for specific vulnerability classes or run broad compound scans.

---

## Architecture

```
Worker -> MCP tool call -> artex-middleware (:9090) -> AnarCry subprocess -> findings
```

The middleware handles concurrency (max 4 parallel scans), circuit breaking per target group, and result normalization. All findings return in a standard schema with title, severity, endpoint, evidence, impact, reproduction steps, recommendation, CWE and CVSS.

---

## Individual Scan Tools (20)

Each tool maps 1:1 to an AnarCry module. All accept `{"url": "...", "auth_token": "...", "timeout": 120}`.

| Tool | Vuln Class | CWE | When to use |
|------|-----------|-----|-------------|
| `scan_sqli` | SQL Injection | CWE-89 | DB-backed endpoints, search/filter params |
| `scan_xss` | Cross-Site Scripting | CWE-79 | Input reflection, stored content, DOM sinks |
| `scan_ssrf` | Server-Side Request Forgery | CWE-918 | URL params, webhooks, file imports, PDF generators |
| `scan_ssti` | Server-Side Template Injection | CWE-1336 | Template rendering, email templates, PDF gen |
| `scan_idor` | Insecure Direct Object Ref | CWE-639 | Sequential IDs, UUID-less resource access |
| `scan_lfi` | Local File Inclusion | CWE-98 | File params, path traversal vectors, lang params |
| `scan_rce` | Remote Code Execution | CWE-78 | OS command params, eval sinks, deserialization |
| `scan_xxe` | XML External Entity | CWE-611 | XML upload, SOAP, SVG, DOCX processing |
| `scan_cors` | CORS Misconfiguration | CWE-942 | API endpoints, cross-origin resource access |
| `scan_csrf` | Cross-Site Request Forgery | CWE-352 | State-changing POST/PUT/DELETE without tokens |
| `scan_jwt` | JWT Flaws | CWE-347 | JWT auth, alg confusion, weak secrets |
| `scan_auth_bypass` | Auth Bypass | CWE-287 | Login flows, MFA, password reset, session mgmt |
| `scan_open_redirect` | Open Redirect | CWE-601 | Redirect params, login callbacks, OAuth flows |
| `scan_smuggling` | HTTP Request Smuggling | CWE-444 | Reverse proxied endpoints, CDN-fronted targets |
| `scan_crlf` | CRLF Injection | CWE-93 | Header reflection, redirect params |
| `scan_graphql` | GraphQL Introspection/Injection | CWE-200 | GraphQL endpoints, schema exposure |
| `scan_websocket` | WebSocket Security | CWE-1385 | WS endpoints, upgrade headers, message handling |
| `scan_cache_poison` | Web Cache Poisoning | CWE-444 | CDN-cached pages, unkeyed headers/params |
| `scan_race_condition` | Race Condition | CWE-362 | Coupon use, transfer ops, vote/like endpoints |
| `scan_prototype_pollution` | Prototype Pollution | CWE-1321 | JSON merge, deep copy, query string parsers |

## Compound Scan Tools (5)

Group related modules for broader coverage.

| Tool | Modules | Use case |
|------|---------|----------|
| `scan_recon` | Crawler + Infra | Initial endpoint discovery and infra fingerprinting |
| `scan_config` | Headers + Actuator | Config leaks, security headers, Spring Boot actuator |
| `scan_authn` | JWT + OAuth | Full authentication attack surface |
| `scan_crypto` | TLS + PQC | Cryptographic posture assessment |
| `scan_api` | IDOR + MassAssign + GraphQL | API-specific vulnerability sweep |

## Utility Tools (5)

| Tool | Purpose |
|------|---------|
| `crawl_target` | Discover endpoints before targeted scans. Accepts `depth` param (default 3) |
| `fuzz_endpoint` | Generic HTTP fuzzer for custom payloads |
| `validate_finding` | Re-exploit a finding to confirm it's real (reduces false positives) |
| `query_kb` | Query AnarCry's vulnerability knowledge base for techniques/references |
| `get_oast_url` | Get out-of-band interaction callback URL for blind vulns (SSRF, XXE, RCE) |

---

## Scan Strategy

### Phase 1: Reconnaissance
```
crawl_target(url, depth=3) -> endpoint list
scan_recon(url) -> infrastructure fingerprint
```

### Phase 2: Config and Surface
```
scan_config(url) -> misconfigurations, info leaks
scan_cors(url) -> CORS policy issues
```

### Phase 3: Authentication
```
scan_authn(url) -> JWT + OAuth issues
scan_auth_bypass(url) -> auth flow weaknesses
scan_csrf(url) -> missing CSRF tokens
```

### Phase 4: Injection (prioritize by context)
```
scan_sqli(url) -> for DB-backed params
scan_xss(url) -> for reflected/stored input
scan_ssti(url) -> for template-rendered content
scan_rce(url) -> for command execution vectors
scan_xxe(url) -> for XML processing endpoints
scan_crlf(url) -> for header injection points
scan_lfi(url) -> for file inclusion params
```

### Phase 5: Logic and Transport
```
scan_idor(url) -> for resource access patterns
scan_smuggling(url) -> for proxied endpoints
scan_cache_poison(url) -> for CDN-cached content
scan_race_condition(url) -> for concurrent state changes
scan_websocket(url) -> for WS endpoints
scan_graphql(url) -> for GraphQL APIs
```

### Phase 6: Validation
```
validate_finding(url) -> confirm each critical/high finding
```

---

## Important Notes

- **Rate limits**: The middleware enforces 4 req/s and 60 req/min globally. Don't flood it - space your scans.
- **Circuit breakers**: If a target group trips the breaker (too many failures), scans auto-pause. Wait for cooldown.
- **Caching**: Results are cached in L1 (memory LRU) and L2 (Redis). Re-scanning the same URL+tool returns cached results. This is good for efficiency but means you won't see changes without cache expiry.
- **Timeout**: Default 120s per scan. For large targets, pass `timeout: 300` or higher.
- **Auth tokens**: For authenticated scanning, pass `auth_token` with a valid JWT/session token.
- **OAST**: For blind vulnerabilities (blind SSRF, blind XXE, blind RCE), call `get_oast_url` first to get a callback URL, then include it in your scan payloads.
- **Validation**: Always validate critical/high findings with `validate_finding` before reporting. This runs an exploitation pass to confirm the vulnerability is real.
- **Knowledge base**: Use `query_kb` to look up specific vulnerability classes, bypass techniques, or reference payloads before custom testing.
