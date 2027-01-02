# WebVerse Pro — site-specific profile (challenges + labs)

> Generic, cross-platform methodology lives in the skill **`web-lab-challenge-playbook`**.
> This skill only holds the WebVerse specifics (API, endpoints, rules, tokens).

Token: recon/.token ; API: `https://api.webverselabs-pro.com` ; App: dashboard.webverselabs-pro.com.

## Rules
- **1 ativo por vez** por usuário (challenge/lab/range). Multi-agente → file lock (ver abaixo).
- **Challenges não precisam de VPN** (subdomínio HTTPS único, TTL 2h). **Labs/Ranges exigem VPN** (OpenVPN).
- Flag: `WEBVERSE{32 hex}`.

## Endpoints
- Challenge: `POST /api/challenges/<slug>/start` → `{url, subdomain, expires_at}`; `GET /api/challenges/active`;
  `POST /api/challenges/<slug>/submit-flag` body `{"flag":"..."}` → `{correct, newly_solved, xp_awarded, rank}`; `POST /api/challenges/stop`.
- Labs: `/api/labs`, `/api/labs/<slug>`, `/api/labs/<slug>/start|stop`, `/api/labs/active`.
  Runtime fields `gateway_ip`, `hostnames[]`, `hosts_file_entry` só vêm no start (catálogo traz null).
- Ranges: `/api/ranges`, `/api/ranges/<slug>` (flags com `flag_number,name,xp_award`), `/start`, `/active`, `/stop`.
- VPN: `/api/vpn/provision`, `/api/vpn/regions`, `/api/vpn/status`, `/api/vpn/download?protocol=udp` → `openvpn --config webverselabs.ovpn --daemon`.
- User: `/api/user/progress`, `/api/user/cooldowns`, `/api/user/achievements`.

## Descobertas específicas
- Submit de flag fica em **`/submit-flag`** (não `/submit`).
- Catalog: 55 labs, 122 challenges, 4 ranges, 8 foundational, 198 mystery.
- Container hardening (challenge netcheck): NoNewPrivs=1, seccomp filter restritivo (unshare/keyctl/bpf/io_uring/userfaultfd/mount→EPERM; ptrace mesmo-uid OK), AppArmor docker-default enforce, CapEff=0, userns-remap 100000, pids.max=96, mem 256MB, cpu 0.2; fraquezas: /tmp executável, ip_forward=1.
- Labs/ranges: hostname via `Host: <lab>.local`; gateway responde HTTP 80.

## Lock multi-agente (reuso)
`tools/start.sh <slug>` (mkdir `.challenge.lock`, steal stale >15m, stop órfão, POST start, poll running, imprime URL=),
`tools/stop.sh` (POST stop + rmdir lock), `tools/submit.sh <slug> <flag>`.
Dica: rodar start.sh em background (`nohup`) + poll no log — contenda no lock exauriu vários intents.