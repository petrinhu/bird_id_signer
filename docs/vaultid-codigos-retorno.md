<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Códigos de retorno VaultID (subconjunto acionável)

Referência dos códigos de **negócio** da VaultID (campo `code`/`status` no corpo JSON, faixa
1000+). Fonte: `docs.vaultid.com.br/workspace/codigos-de-retorno` (lido 2026-06-15). **Não são
códigos HTTP** — a página confirma que só há códigos de aplicação. Capturado só o subconjunto que
o **nosso cliente trata** (erros + validação); o catálogo completo (~200) está na fonte.

Uso: alimenta (a) a tradução de erro sem jargão na UI (ADR-013, `describe_step_error`), (b) a
classificação `StepErrorKind` (Transient / Permanent / NetworkUnavailable) no Mid, (c) a
apresentação do `ValidationResult` (C7). Implementação rastreada em **S17**.

## Validação de assinatura (C7 — eixos do `ValidationResult`)

| Código | Significado | Eixo |
|---|---|---|
| 1185 | Todas as assinaturas válidas | signature ✓ |
| 1186 | Uma ou mais assinaturas não íntegras | signature ✗ |
| 1187 | Data do certificado válida | date ✓ |
| 1188 | Data do certificado expirada | date ✗ |
| 1189 | Cadeia do certificado confiável | trust ✓ |
| 1190 | Cadeia não confiável | trust ✗ |
| 1191 | LCR (CRL) válida | crl ✓ |
| 1192 | LCR inválida | crl ✗ |
| 1099 / 1065 | Assinatura válida / inválida | geral |

## Erros que o cliente trata (com classificação sugerida p/ `StepErrorKind`)

**Permanent** (repetir igual não adianta — corrigir entrada/credencial):
- 1056 INVALID_CREDENTIALS, 1167 AUTHENTICATION_FAILED, 1037 FAIL_TO_CHECK_CREDENTIALS
- 1063 INVALID_OTP_ID, 1038 FAILED_TO_CHECK_OTP, 1111 INVALID_OTP_TYPE
- 1115 INVALID_CERTIFICATE, 1248 INVALID_CERTIFICATE_ALIAS, 1110 NO_CERTIFICATE_FOUND, 1172 CRT_EXPIRED, 1180 CRT_REVOKED
- 1055 INVALID_CONTENT, **1114 INVALID_SIGNED_CONTENT** ("Conteúdo de assinatura inválido" — é o erro do probe de auto-cadastro), 1249 INVALID_DOCUMENTS
- 1205 INVALID_SCOPE, 1220 UNSUPPORTED_GRANT_TYPE, 1168 INVALID_HASH, 1211 INVALID_HASH_OID
- 1246 WEAK_PASSWORD, 1247 UNAUTHORIZED_USER, 1255 FORBIDDEN_USER, 1264 APPLICATION_WITHOUT_PERMISSION, 1126 USER_NOT_FOUND
- 1224 BILLING_LOCK ("Créditos insuficientes") — mensagem dedicada; 1244 INVALID_LICENSE

**Re-autenticar** (token expirou/ inválido → refazer login, ADR-008):
- 1014 EXPIRED_TOKEN, 1012 INVALID_TOKEN, 1049 INVALID_ACCESS_TOKEN, 1067 INVALID_TOKEN_AUTH, 1158 ACCESS_TOKEN_REQUIRED, 1137 EMPTY_ACCESS_TOKEN

**Transient** (vale tentar de novo):
- 1268 POSSIBLE_DELAY_OTP_DEVICE ("Possível atraso no dispositivo OTP")
- 1213 TEMPORARY_LOCK ("Bloqueio temporário")
- 1091 UNKNOWN_ERROR, 1103/1104/1105 UNEXPECTED_RESPONSE_*, 1092 UNKNOWN_ERROR_ON_CHECK_OTP

**NetworkUnavailable:**
- 1072 NETWORK_COMMUNICATION_FAILURE

## Sucessos relevantes (não-erro)
- 1022 AUTHENTICATED, 1086 SIGNED, 1073 OTP_CHECKED, 1018 APPLICATION_CREATED, 1095 VALID_ACCESS_TOKEN, 1109 CERTIFICATES_LISTED, 1152 HASH_VERIFIED

> **Cautela:** mapear por código é melhor que por string de `message` (a mensagem pode mudar/variar
> idioma). O parser já lê o `code` em alguns pontos (ex.: `ValidationCheck.code` do C7). A
> classificação acima é **ponto de partida** — confirmar os códigos reais em homologação (T1),
> pois nem todos aparecem em todos os endpoints.
