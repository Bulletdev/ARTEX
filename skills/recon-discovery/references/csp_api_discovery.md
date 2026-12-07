---
id: csp_api_discovery
title: "CSP-Based API Surface Discovery"
module: "CspApiDiscovery"
severity: "INFO"
cwe_id: "CWE-200"
cwe_title: "Exposure of Sensitive Information to an Unauthorized Actor"
cvss_vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
vrt_id: "server_security_misconfiguration.lack_of_security_headers"
---

## Summary

Analisa headers Content-Security-Policy para descobrir APIs internas, endpoints de backend e servicos terceiros referenciados nas diretivas connect-src, script-src e outras.

## Description

Content-Security-Policy (CSP) headers sao projetados para prevenir XSS e injection, mas frequentemente revelam informacoes valiosas sobre a infraestrutura da aplicacao. As diretivas connect-src, script-src e outros listam dominios e URLs que a aplicacao utiliza, efetivamente documentando a superficie de API e servicos de backend.

O modulo extrai e analisa todas as URLs e dominios presentes no CSP, classificando-os como:

- APIs internas (contendo indicadores como 'internal', 'staging', 'admin', 'dev')
- Endpoints de API (connect-src)
- CDNs conhecidos (filtrados para reduzir ruido)
- Dominios de terceiros

Apos a analise passiva, o modulo tenta probing ativo de APIs internas descobertas para verificar se sao acessiveis externamente. Tambem analisa connect-src para mapear endpoints de API de terceiros que podem estar acessiveis sem autenticacao.

Fontes de CSP analisadas:

1. Header Content-Security-Policy
2. Header Content-Security-Policy-Report-Only (geralmente mais verboso)
3. Meta tag HTML `<meta http-equiv="Content-Security-Policy">`

## Impact

- Mapeamento de APIs internas e de staging
- Descoberta de endpoints de backend nao documentados
- Identificacao de servicos terceiros utilizados
- Reconhecimento passivo sem gerar alertas de WAF
- Facilitacao de ataques direcionados a APIs internas
- Descoberta de ambientes de desenvolvimento expostos

## Payloads and Bypasses

Extracao de CSP via curl:

```bash
# Extrair CSP header
curl -sI 'https://TARGET/' | grep -i content-security-policy

# Extrair CSP de meta tag
curl -s 'https://TARGET/' | grep -i 'content-security-policy'

# Parsear connect-src
curl -sI 'https://TARGET/' | grep -i content-security-policy | \
  tr ';' '\n' | grep connect-src
```

Probing de APIs internas descobertas:

```bash
# Para cada URL encontrada no CSP
curl -s 'https://INTERNAL-API-FROM-CSP/' -w '\n%{http_code}'

# Testar acesso sem auth
curl -s 'https://API-FROM-CSP/api/v1/users'
```

## Target Context (Crawler Hints)

- **Paths:** `/`, `/index.html`, `/app`, `/dashboard`

## Notable CVEs

| CVE | Produto | Ano | Descricao | Tipo |
|-----|---------|-----|-----------|------|
| CVE-2020-6519 | Google Chrome | 2020 | CSP bypass via injecao de policy em paginas com CSP report-only | CSP Bypass |
| CVE-2022-1096 | Google Chrome V8 | 2022 | Type confusion permitindo bypass de CSP e execucao de codigo arbitrario | CSP Bypass via V8 |
| CVE-2023-4357 | Google Chrome | 2023 | Insufficient validation em XML permitindo bypass de CSP | CSP Bypass via XML |

## Recommendation

Minimizar dominios listados no CSP. Usar nonces ou hashes em vez de domain allowlists. Nunca incluir URLs de APIs internas ou de staging no CSP de paginas publicas. Implementar CSP report-only primeiro para identificar violacoes. Revisar periodicamente as diretivas CSP para remover entradas obsoletas. Considerar uso de connect-src 'self' quando possivel.
