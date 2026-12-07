---
id: swagger_discovery
title: "Swagger/OpenAPI Specification Exposure"
module: "SwaggerDiscovery"
severity: "MEDIUM"
cwe_id: "CWE-200"
cwe_title: "Exposure of Sensitive Information to an Unauthorized Actor"
cvss_vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
vrt_id: "server_security_misconfiguration.unsafe_file_upload.no_antivirus"
---

## Summary

Detecta exposicao de especificacoes Swagger/OpenAPI em ambientes de producao, revelando a superficie completa da API incluindo endpoints, parametros, schemas e modelos de dados internos.

## Description

Swagger e OpenAPI sao frameworks de documentacao de API que geram especificacoes legiveis por maquina descrevendo todos os endpoints, parametros, tipos de dados e modelos de autenticacao de uma API. Quando essas especificacoes ficam acessiveis em producao, atacantes obtem um mapa completo da superficie de ataque sem necessidade de fuzzing ou engenharia reversa.

O modulo testa caminhos conhecidos como /swagger.json, /openapi.json, /v2/api-docs, /v3/api-docs, /swagger-ui.html, /api-docs e variacoes comuns em frameworks populares (Spring Boot, FastAPI, Express, .NET). Alem de detectar a exposicao, o modulo analisa o conteudo da especificacao para identificar endpoints sensiveis (admin, internal, debug), schemas que revelam modelos de dados internos, e endpoints que aceitam operacoes destrutivas (DELETE, PUT) sem autenticacao documentada.

## Impact

- Mapeamento completo da superficie de ataque sem fuzzing
- Descoberta de endpoints administrativos e internos
- Compreensao de modelos de dados e schemas internos
- Identificacao de endpoints sem autenticacao documentada
- Facilitacao de ataques direcionados (IDOR, injection, mass assignment)
- Exposicao de versoes internas e informacoes de infraestrutura

## Payloads and Bypasses

Caminhos comuns de spec Swagger/OpenAPI:

```text
/swagger.json
/openapi.json
/v2/api-docs
/v3/api-docs
/swagger-ui.html
/swagger-ui/index.html
/api-docs
/swagger/v1/swagger.json
/swagger-resources
/api/swagger.json
/api/v1/swagger.json
/api/openapi.json
/docs/api-docs
/api/api-docs
/swagger.yaml
/openapi.yaml
/v3/api-docs.yaml
```

Bypass de autenticacao em Swagger UI:

```bash
# Testar sem auth
curl -s https://TARGET/swagger.json | python3 -m json.tool

# Testar com path traversal
curl -s https://TARGET/api/../swagger.json

# Testar com prefixos de versao
curl -s https://TARGET/api/v1/swagger.json
curl -s https://TARGET/api/v2/swagger.json
```

## Target Context (Crawler Hints)

- **Paths:** `/swagger.json`, `/openapi.json`, `/v2/api-docs`, `/v3/api-docs`, `/swagger-ui.html`, `/swagger-ui/`, `/api-docs`, `/docs`, `/redoc`

## Notable CVEs

| CVE | Produto | Ano | Descricao | Tipo |
|-----|---------|-----|-----------|------|
| CVE-2018-25031 | Swagger UI | 2018 | Swagger UI permite Server-Side Request Forgery via URL de spec customizada | SSRF via Swagger UI |
| CVE-2019-17495 | Swagger UI | 2019 | Swagger UI vulneravel a CSS injection/XSS via parametro de configuracao | XSS via Swagger UI |
| CVE-2021-21364 | Swagger-codegen | 2021 | SSRF e path traversal em Swagger Codegen ao processar specs maliciosas | SSRF + Path Traversal |

## Recommendation

Desabilitar Swagger/OpenAPI em producao via configuracao do framework. Em Spring Boot, usar springdoc.api-docs.enabled=false e springdoc.swagger-ui.enabled=false. Se documentacao for necessaria em producao, proteger com autenticacao e restringir por IP/VPN. Remover dependencias de documentacao do build de producao quando possivel.
