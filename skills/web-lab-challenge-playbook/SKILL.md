---
name: web-lab-challenge-playbook
description: Generic playbook for solving web security labs / CTF challenges on any platform (WebVerse, PortSwigger, HTB, Juice Shop, etc.). Use when you need to: enumerate a challenge target (HTML/JS/API/headers), classify the vulnerability from the hint/story, exploit (CMDI, auth/OTP/2FA, cookies/session tampering, JWT, IDOR/mass-assignment, file upload→RCE, LFI/path traversal, SQLi, GraphQL, XSS, SSRF, XXE, NoSQLi), locate and capture the flag (env FLAG, /flag.txt, /proc/self/environ, admin/staff panels), and submit it. Includes a generic workflow, per-class payloads, and multi-agent locking guidance.
---
# Web lab / challenge playbook (generic)

Platform-agnostic methodology for solving web labs & CTF challenges (WebVerse, PortSwigger,
HTB, Juice Shop, custom). Site-specific profiles live in separate skills (e.g. `webverse-challenges`).
Reference docs: `references/techniques.md`, `references/flag-hunting.md`.

## 1) Universal workflow (repeat per challenge)
1. **Read the hint/story** (description, title, category, difficulty). It almost names the vuln and often hints the victim (e.g. "admin@…", "the dashboard works but 2FA screen…").
2. **Spin up the target** (start instance → get URL/subdomain). Note TTL and any one-active-at-a-time limit.
3. **Enumerate, don't guess**:
   - `curl -sSL -D hdr.txt -o body.html "$URL/"` → forms, `<input name=>`, comments, hidden fields, script src.
   - `robots.txt`, `sitemap.xml`, `/.git/HEAD`, `.env`, `*.bak`, `/api/*`, `/swagger`, `/graphql`.
   - Fetch JS: `grep -rhoE '(/api/[^"'\''` ]+|fetch\(|axios\.|"/[a-z][a-z0-9/_-]+")' *.js` for endpoints, keys, feature flags, `user_id`, base64 tokens, secrets.
   - Directory brute (ffuf/wordlist) only when needed; prefer reading the app's own routes.
4. **Classify the vuln** from step 1+3, then pull the matching payload section in `references/techniques.md`.
5. **Exploit minimally** (one request proof), capture the flag string.
6. **Flag hunting**: the flag is in one of: env `FLAG` (in-process / `/proc/self/environ`), a file `/flag`, `/flag.txt`, `/etc/flag`, DB row/column, an admin/staff panel text (reconciliation/reference/signing key/Internal SKU), HTML comment, cookie, header, or JS. See `references/flag-hunting.md`.
7. **Submit** (platform endpoint) and confirm `correct:true`; then stop/release the instance.

## 2) Fast decision table (hint → vuln)
| Clue | Likely vuln | Core trick |
|---|---|---|
| input echoed without quotes, `item=` / `q=` reflected | reflected XSS | break attribute/context; CSP-report or bot `/status` |
| `file=`, `page=`, `path=`, `doc=` | LFI / traversal | `/etc/passwd`, `/flag.txt`, double-encode `%252e%252e%252f` |
| `id=`, `user_id=`, `account=` | IDOR | sequential IDs, swap owner, mass assignment `role=admin` |
| login/OTP/2FA/reset | auth bypass | OTP no rate-limit, pre-2FA session, reset admin, default weak pw |
| login form (SQLi) | SQLi bypass | username `admin' -- -` → logged in as admin |
| `/staff` 403 "internal network only" | header trust | `X-Forwarded-For: 127.0.0.1` (also `::1`/`localhost`) |
| cookie/JWT visible | session tamper | plaintext `role=user`→`admin`; base64(JSON) unsigned; JWT alg=none; weak HMAC key |
| upload (avatar/review/photo) | file-upload | `.php` w/ image MIME, double ext, polyglot, .htaccess, webshell |
| query param into SQL | SQLi | `'` error, UNION (count cols w/ ORDER BY), boolean/time-blind |
| GraphQL endpoint | introspection, hidden fields | `{__schema...}`, then query non-UI fields |
| URL/param fetched by server | SSRF | `127.0.0.1`, internal host, metadata, `gopher://` |
| XML body | XXE | external entity, file read, OOB |
| JSON login/query | NoSQLi | `{"$ne":null}`, `{"$gt":""}`, operator injection |
| template input `{{...}}` | SSTI | `{{7*7}}`, engine-specific RCE |

## 3) Cross-cutting lessons (from 17 solved challenges)
- **Auth**: short numeric OTP without rate-limit (10k requests is fine); **session cookie issued before 2FA is accepted by protected routes**; **unsigned base64 session** → tamper `role`; **JWT alg=none** → forge admin; **SQLi login bypass** `admin' -- -`; **plaintext unsigned cookies** (`role=user`→`admin`) trivially mutated.
- **IDOR/access control**: `/staff/*` or `/admin/*` routes sometimes have **no auth middleware** at all (forced browsing); `export {user_id:…}` often skips ownership; **mass assignment** on `PATCH /api/profile {"role":"admin"}`; **header trust** — `X-Forwarded-For: 127.0.0.1` bypasses "internal network only" allowlists.
- **Upload→RCE**: servers often validate only the *declared* Content-Type (image/jpeg) and keep original `.php` extension → webshell in uploads dir.
- **LFI**: two classic bypasses — no filter (absolute `/flag.txt`), or filter that checks then decodes twice → `%252e%252e%252f...`.
- **SQLi**: use `ORDER BY N` to find column count, then `UNION SELECT`; look for `released=0`/hidden rows; flag in a description/notes column.
- **GraphQL**: introspection ON → look for a non-UI field (`systemConfigs`, `adminNotes`) holding the flag.
- **XSS**: reflected output needs a solve trigger — often a CSP report-only endpoint + `/__status` page instead of a real bot.
- **Per-instance flags**: some challenges regenerate the flag on each start → always read fresh, never hardcode.
- **Tooling**: bash+curl+python3 cover ~all; ffuf/wordlists for brute; base64/echo for token forging; gcc/perl/curl are often present *inside* containers after RCE.

## 4) Operational rules for platforms & multi-agent
- **One active target per user** is common → serialize with a file lock: `mkdir lock` (spin, steal stale >15 min), `start → poll active → exploit → submit → stop → rmdir`.
- Many agents sharing one token WILL contend for the lock: run the lock-wait in background (`nohup … &` + poll log) instead of blocking/killing.
- **Rate limits are per token, shared across all agents** (e.g. 60 req/min). 8 agents polling every 2s = ~240 req/min → instant `429`. Budget requests, poll at ≥10s.
- **Pausing a task does NOT kill its `nohup` background loops** — they keep hitting the API. Kill them by scanning `/proc/$pid/cwd` under `tasks/<id>/` (`kill`, then `kill -9`), then verify `active == null` and no `curl`/`start.sh` procs left.
- **Bursts look like a bot**: race conditions, OTP brute (10k), rapid start/stop → platform admins notice / may ban. Prefer human cadence (1 agent, 1 target, spaced polling).
- Lock dirs with stray `owner_*` files block `rmdir` → `rm -f lock/owner_* && rmdir lock`.
- Challenge domains are usually HTTPS with a unique subdomain; **challenges often need no VPN**, while *labs/ranges/VMs* may need an OpenVPN tunnel.
- Always **stop/release** after solving; always **submit** and record `correct:true` before moving on.
- Track results in an append-only jsonl (`slug, flag, correct, xp, where, notes`).

## 5) Flag format & capture
- Common formats: `FLAG{...}`, `CTF{...}`, `<PLATFORM>{hex}`. Read the platform UI placeholder to confirm.
- First try in-app sources (response text, admin panel, comments); then via a read primitive (LFI/RCE/SSRF): `env`, `/proc/self/environ`, `/flag`, `/flag.txt`, `/etc/flag*`, DB dump.
- See `references/flag-hunting.md` for exact commands.
