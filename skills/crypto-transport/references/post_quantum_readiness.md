---
id: post_quantum_readiness
title: "Post-Quantum Cryptography Readiness Gap"
module: "pqc"
severity: "LOW"
cwe_id: "CWE-311"
cwe_title: "Missing Encryption of Sensitive Data"
cvss_vector: "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
vrt_id: "cryptography_issues.weak_tls"
---

## Summary

Ausência de criptografia híbrida pós-quântica (ML-KEM) em TLS e outros canais permite "harvest now, decrypt later": tráfego capturado hoje pode ser decifrado por um computador quântico futuro. É um risco de longo prazo, não uma exploração imediata.

## Description

Algoritmos de chave pública tradicionais (RSA, ECDH, ECDSA) são vulneráveis ao algoritmo de Shor em um computador quântico suficientemente grande. A migração recomendada é híbrida: combinar um KEM pós-quântico (ML-KEM, FIPS 203) com um algoritmo clássico (X25519), de modo que o canal permaneça seguro se qualquer um dos dois resistir.

O grupo híbrido `X25519MLKEM768` é o padrão de facto para TLS 1.3 e já está disponível em OpenSSL 3.5+, BoringSSL, Chrome e Java 27 (JEP 496/497 para ML-KEM e ML-DSA). A ausência desse grupo não é uma falha explorável hoje, mas indica dívida criptográfica: inventário incompleto, bibliotecas antigas, impossibilidade de trocar algoritmos rapidamente e dados de longa vida (saúde, financeiro, segredos de estado) expostos a descriptografia futura.

O finding deve ser classificado como LOW/INFO e contextualizado: não há PoC de quebra, mas há risco estratégico e requisitos regulatórios emergentes (NIST IR 8547, CNSA 2.0, orientações de bancos centrais).

## Impact

- Dados sensíveis capturados hoje podem ser lidos no futuro ("harvest now, decrypt later").
- Atraso na migração aumenta custo e risco de ruptura quando a criptografia clássica for depreciada.
- Sistemas com longo ciclo de vida (IoT, firmware, arquivos, backups, VPN) são os mais afetados.
- Potencial não conformidade com requisitos de agilidade criptográfica e normas setoriais.
- Sem impacto imediato em confidencialidade/integridade; por isso a severidade é baixa.

## Payloads and Bypasses

```bash
# Verificar suporte a grupos híbridos no servidor
openssl s_client -connect alvo.com:443 -servername alvo.com -groups X25519MLKEM768 -tls1_3

# Listar grupos suportados
nmap --script ssl-enum-ciphers -p 443 alvo.com
testssl.sh --protocols --groups alvo.com

# Verificar a pilha local
openssl version -a
openssl list -kem-algorithms | grep -i mlkem
openssl list -signature-algorithms | grep -i mldsa

# Java 27: confirmar algoritmos disponíveis
java --list-modules | grep -i crypto
```

Indicadores de prontidão a coletar:

```text
- TLS 1.3 habilitado
- Grupo X25519MLKEM768 ou SecP256r1MLKEM768 negociado
- Biblioteca TLS com suporte a ML-KEM (OpenSSL 3.5+, BoringSSL, AWS-LC)
- Certificados/assinaturas com migração planejada para ML-DSA
- Inventário de dependências criptográficas e plano de agilidade
- VPN/IPsec, SSH, S/MIME e code signing cobertos pelo plano
```

Casos reais e mentalidade de ataque (RWBH): a mentalidade é de risco futuro -- inventariar onde a criptografia clássica protege dados de longa vida e simular a migração híbrida antes que a quebra seja viável.

## Target Context (Crawler Hints)

- **Parâmetros comuns:** não se aplica (transporte); observar `SNI`, `Host` e versão TLS.
- **Paths comuns:** endpoints TLS 1.3, VPN, API gateways, mTLS entre serviços, `/health`, `/metrics`.
- **Sinais:** TLS 1.3 ausente, apenas grupos clássicos (`X25519`, `P-256`), bibliotecas antigas, ausência de política de criptografia.

## Escalation Techniques

- **Harvest now, decrypt later (HNDL):** adversarios estatais capturam trafego encriptado com RSA/ECDH classico hoje para decriptar quando computadores quanticos forem viaveis. Dados de longa vida (saude, financeiro, segredos de Estado) sao alvos prioritarios.
- **Signature forgery:** quando ML-DSA/SLH-DSA nao estiverem implementados, certificados e firmware assinados com RSA/ECDSA poderao ser forjados.
- **Supply chain attack:** dependencias com criptografia classica hardcoded podem ser o elo mais fraco mesmo apos migrar a aplicacao principal.

## Hunting Methodology

1. Verificar se TLS 1.3 esta habilitado e se grupos hibridos PQC (X25519MLKEM768, SecP256r1MLKEM768) sao oferecidos.
2. Usar `testssl.sh` ou `sslyze` para listar os grupos de key exchange suportados.
3. Inventariar bibliotecas criptograficas (OpenSSL, BouncyCastle, AWS-LC) e suas versoes -- versoes antigas nao suportam PQC.
4. Identificar onde RSA/ECDH classico e usado para proteger dados de longa vida (backups, tokens de longa duracao, VPN entre sites).
5. Verificar se ha plano de agilidade criptografica documentado.

## False Positive Indicators

- Servidor nao oferece grupos PQC mas usa TLS 1.3 com X25519/P-256 -- nao e vulneravel HOJE, apenas nao esta preparado para o futuro.
- Aplicacao lida apenas com dados efemeros (chat, streaming) que nao tem valor em 10+ anos -- HNDL e baixo risco.
- Grupo PQC ausente no handshake mas CDN/proxy na frente suporta PQC e termina TLS -- o link externo esta protegido.
- Biblioteca suporta PQC mas o runtime (Java, Python) nao expoe a API -- limitacao de plataforma, nao da aplicacao.

## Notable CVEs

| CVE | Produto | Ano | Descricao | Tipo |
|-----|---------|-----|-----------|------|
| CVE-2024-36405 | liboqs (Open Quantum Safe) | 2024 | Timing side-channel em Kyber (ML-KEM-512) compilado com Clang permite recuperacao de chave em ~10 minutos | PQC Implementation Flaw |
| CVE-2024-37880 | Kyber (reference implementation) | 2024 | Branch dependente de segredo emitido pelo Clang em poly_frommsg permite timing attack na implementacao de referencia | PQC Implementation Flaw |
| CVE-2024-31497 | PuTTY | 2024 | Bias na geracao de nonces ECDSA P-521 permite recuperacao da chave privada com ~60 assinaturas -- demonstra fragilidade de crypto classica | ECDSA Key Recovery |
| CVE-2023-48795 | OpenSSH (Terrapin) | 2023 | Prefix truncation attack no SSH Binary Packet Protocol compromete integridade do canal -- motiva transicao para protocolos PQC-safe | SSH Handshake Manipulation |
| CVE-2022-21449 | Java JDK 15-18 (Psychic Signatures) | 2022 | Verificacao ECDSA aceita assinatura vazia -- qualquer JWT ou TLS handshake pode ser forjado | ECDSA Signature Bypass |
| CVE-2024-3596 | RADIUS Protocol (Blast-RADIUS) | 2024 | Collision attack em MD5 permite forjar respostas de autenticacao -- motiva transicao para crypto PQC-resistant | Protocol Crypto Weakness |

## Recommendation

1. Habilitar TLS 1.3 e o grupo híbrido `X25519MLKEM768` (ou `SecP256r1MLKEM768`) nos terminadores TLS, load balancers, CDN e API gateways.
2. Atualizar OpenSSL/BoringSSL/AWS-LC e runtime Java; validar interoperabilidade com clientes antes de tornar o grupo preferencial.
3. Criar inventário de criptografia (algoritmos, bibliotecas, certificados, protocolos) e um plano de agilidade criptográfica.
4. Priorizar dados de longa vida: backups, arquivos, saúde, financeiro e segredos de infraestrutura.
5. Planejar migração de assinaturas para ML-DSA (FIPS 204) e SLH-DSA (FIPS 205) em certificados, firmware e code signing.
6. Não remover algoritmos clássicos prematuramente: usar modo híbrido durante a transição.
7. Monitorar suporte de clientes e fallback; medir a taxa de negociação híbrida antes de exigir o grupo.

Exemplo Nginx/OpenSSL (quando suportado):

```nginx
ssl_protocols TLSv1.3 TLSv1.2;
ssl_conf_command Groups X25519MLKEM768:X25519:P-256;
```

Exemplo Java 27 (JEP 496/497, conforme disponibilidade da build):

```java
KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM");
kpg.initialize(MLKEMParameterSpec.ML_KEM_768);
KeyPair kp = kpg.generateKeyPair();
```
