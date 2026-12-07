---
id: auth_flow
title: "Authentication Flow Vulnerabilities"
module: "AuthFlow"
severity: "CRITICAL"
cwe_id: "CWE-287"
cwe_title: "Improper Authentication"
cvss_vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
vrt_id: "broken_authentication_and_session_management"
---

## Summary

Detecta vulnerabilidades no fluxo de autenticacao incluindo login sem rate limiting, enumeracao de usuarios, tokens previsiveis, falta de MFA, e fluxos de reset de senha inseguros.

## Description

Vulnerabilidades de fluxo de autenticacao abrangem uma classe ampla de falhas na implementacao de login, registro, reset de senha e gerenciamento de sessao. Essas falhas frequentemente existem porque desenvolvedores implementam autenticacao custom em vez de usar frameworks testados.

O modulo testa multiplos aspectos do fluxo de autenticacao:

- Rate limiting em endpoints de login (brute force protection)
- Enumeracao de usuarios via diferenca de resposta entre usuario valido/invalido
- Complexidade e previsibilidade de tokens de reset
- Presenca de headers de seguranca em paginas de login
- Fluxo de registro para auto-registro nao autorizado
- Mecanismos de lockout de conta
- Session fixation (session ID que nao regenera apos login)

Fases de deteccao:

1. Descoberta de endpoints de login ativos
2. Account enumeration via timing e response body/status
3. Session fixation (pre-auth session == post-auth session)
4. Account lockout (N tentativas sem rate limiting)
5. Password reset flow analysis (token exposure, predictability)

## Impact

- Brute force de credenciais sem protecao
- Enumeracao de usuarios validos para ataques direcionados
- Account takeover via reset de senha inseguro
- Bypass de autenticacao em fluxos mal implementados
- Acesso nao autorizado a contas sem MFA
- Credential stuffing em escala sem rate limiting

## Payloads and Bypasses

Teste de account enumeration:

```bash
# Usuario invalido
curl -X POST -H 'Content-Type: application/json' \
     'https://TARGET/api/auth/login' \
     -d '{"email":"noexist@example.com","password":"WrongPass!"}'

# Usuario valido com senha errada
curl -X POST -H 'Content-Type: application/json' \
     'https://TARGET/api/auth/login' \
     -d '{"email":"test@example.com","password":"WrongPass!"}'

# Comparar status codes, body e timing
```

Teste de rate limiting:

```bash
# Enviar 20 tentativas consecutivas
for i in $(seq 1 20); do
  curl -s -o /dev/null -w '%{http_code} ' \
    -X POST -H 'Content-Type: application/json' \
    'https://TARGET/api/auth/login' \
    -d '{"email":"test@example.com","password":"WrongPass!"}'
done
# Se nenhuma retornar 429 ou 423, sem rate limiting
```

Teste de session fixation:

```bash
# Obter session pre-auth
curl -c - -X POST 'https://TARGET/login' -d '{}'
# Login com session fixa
curl -b 'SESSION=<pre-auth-id>' -X POST \
     'https://TARGET/login' \
     -d '{"email":"test@example.com","password":"TestPass123!"}'
# Verificar se session ID mudou no Set-Cookie
```

Teste de password reset token exposure:

```bash
curl -X POST -H 'Content-Type: application/json' \
     'https://TARGET/api/forgot-password' \
     -d '{"email":"test@example.com"}'
# Se a resposta contem token/reset_token, e vulneravel
```

## Target Context (Crawler Hints)

- **Paths:** `/login`, `/signin`, `/auth/login`, `/api/auth/login`, `/api/v1/auth/login`, `/register`, `/signup`, `/forgot-password`, `/reset-password`, `/api/auth/register`, `/oauth/authorize`, `/api/v1/auth/token`

## Notable CVEs

| CVE | Produto | Ano | Descricao | Tipo |
|-----|---------|-----|-----------|------|
| CVE-2023-22515 | Atlassian Confluence | 2023 | Broken access control permitindo criacao de conta admin sem autenticacao | Auth Bypass -- Admin Account Creation |
| CVE-2024-1709 | ConnectWise ScreenConnect | 2024 | Authentication bypass via path traversal no setup wizard | Auth Bypass via Path Traversal |
| CVE-2023-46805 | Ivanti Connect Secure | 2023 | Authentication bypass permitindo acesso a recursos restritos sem credenciais | Auth Bypass |

## Recommendation

Implementar rate limiting progressivo em endpoints de autenticacao. Usar respostas genericas que nao revelem existencia de usuario. Implementar MFA obrigatorio para contas privilegiadas. Usar tokens de reset criptograficamente seguros com expiracao curta. Implementar account lockout temporario apos tentativas falhas. Usar frameworks de autenticacao estabelecidos (Spring Security, Passport.js, etc.).
