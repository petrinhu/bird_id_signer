# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Projeto

GUI desktop em **C++/GTK** para assinar documentos com o certificado digital **Bird-ID** (VaultID). Suporta **PDFs** (PDFSignature/PAdES) e **qualquer arquivo** (CMS-attached, CMS-detached — imagens, DOCX, ZIP, etc.). Integra com dois serviços:
- **Bird-ID Cloud API** (`https://api.birdid.com.br/v0`) — autenticação OAuth2 e assinatura de hash
- **CESS (servidor local)** (`http://cess.local` ou `https://cess.lab.vaultid.com.br`) — preparação do documento, junção da assinatura e validação

O fluxo completo é: autenticar usuário → preparar documento no CESS (gera hash) → enviar hash à Cloud API Bird-ID para assinatura criptográfica → juntar assinatura ao documento no CESS → baixar documento assinado.

**Licença:** AGPL-3.0-or-later (copyleft de rede). Cabeçalho `SPDX-License-Identifier: AGPL-3.0-or-later` nos fontes; `LICENSE` na raiz (ADR-010).

---

## Stack

- **Linguagem:** C++23 (`CMAKE_CXX_STANDARD 23` + `CMAKE_CXX_STANDARD_REQUIRED ON`; `std::expected` nativo — GCC 13+/Clang 16+)
- **GUI:** GTK 4 via **gtkmm-4.0** + **libadwaita-1**
- **HTTP:** libcurl
- **JSON:** nlohmann/json
- **Secrets:** libsecret (GNOME Keyring)
- **Build:** CMake 3.20+ (`FetchContent` **pinado por commit SHA** ou `URL_HASH`, nunca tag mutável; gtkmm/libadwaita/libcurl/libsecret de sistema via PkgConfig)
- **Distribuição:** pacotes nativos RPM (Fedora) + DEB (Ubuntu) + PKGBUILD (Manjaro/Arch) (ADR-011)

---

## Decisões de Arquitetura (ADRs)

Decisões aprovadas pelo líder supremo (petrus) via AskUserQuestion. **Fonte canônica detalhada: o bloco de ADRs no header de `TODO.md`** (hub-and-spoke — não duplicar). Resumo de referência:

- **ADR-001 Camadas** — 4 camadas + vocabulário neutro: Front (`src/ui/`) / Mid (`src/app/`) / Back (`src/core/`) / Foundation (`src/platform/`) / **Shared (`src/shared/`)** — camada neutra acessível por todos os layers sem ciclo de dependência (vocabulary types como `SecureString`). Modelos de domínio no **Back**, sem plataforma; orquestrador no **Mid**, sem gtkmm (progresso via callback → `Glib::Dispatcher`); Foundation só mecanismo (adapters libcurl/libsecret, `Redactor`).
- **ADR-002 Deps** — CMake `FetchContent` (pin por **commit SHA**/`URL_HASH`) + PkgConfig (gtkmm/libadwaita/libcurl/libsecret de sistema; nlohmann/json + gtest via `FetchContent`).
- **ADR-003 JSON** — nlohmann/json.
- **ADR-004 Threading** — `std::thread` + `Glib::Dispatcher`; cancelamento cooperativo via `std::stop_source`/`std::stop_token` propagado ao `CURLOPT_XFERINFOFUNCTION`; timeouts connect/read.
- **ADR-005 FlowState + SAGA** — Pipeline + `enum class FlowState` + SAGA; `std::expected<void, StepError>` por etapa (C++23); inventário explícito de compensações; retry só em GET idempotente.
- **ADR-006 Segurança (REVISADO)** — `client_secret` **e** `access_token` de sessão no keyring (libsecret) com `expires_at`/revoke-no-logout/apagamento-na-expiração (revoga o antigo "token só em memória"); `otp` nunca persiste; `SecureString` com `explicit_bzero` (**nunca `std::fill`**) + `mlock` + `prctl(PR_SET_DUMPABLE,0)`; TLS `VERIFYPEER=1`/`VERIFYHOST=2` **sempre** (sem toggle), `CAINFO` configurável, TLS 1.2 mín.; `ILogger` único caminho + `Redactor::sanitize()`; proibir `CURLOPT_VERBOSE` em release; config/estado em **XDG**, nunca relativo ao repo.
- **ADR-007 Stack C++23** — `std::expected` nativo.
- **ADR-008 Escopo OAuth** — `scope=signature_session` (reutilizável) no fluxo desktop; torna etapas 7-8 reentráveis.
- **ADR-009 UI toolkit** — gtkmm-4.0 + libadwaita-1.
- **ADR-010 Licença** — AGPL-3.0-or-later; SPDX nos fontes; `LICENSE` na raiz.
- **ADR-011 Distribuição** — pacotes nativos RPM + DEB + PKGBUILD.
- **ADR-012 Visualizador PDF embutido** — tela de assinatura em Layout B (viewer em cima, form embaixo) com zoom; `poppler-glib` (lib de sistema via PkgConfig, padrão do Evince) + render `cairo` em `GtkDrawingArea`; zoom/navegação/overlay de rubrica arrastável; não-PDF sem viewer (fallback). Aprovado pelo líder supremo em 2026-06-12.
- **ADR-013 Política de assinatura e UX sem jargão** — política fixa **PAdES AD-RB** (Referência Básica, OID `2.16.76.1.7.1.11.1`), calibrada por análise de doc médico real do usuário (SOLUTI/Lacuna, sem ACT); não exposta na UI; tipo automático por extensão (PDF→PAdES, demais→CMS-attached; CMS-detached em "Avançado"); rubrica = padrão do Bird-ID, center-bottom arrastável. Data/hora vai no conteúdo assinado pelo Bird-ID, mas **não** é carimbo de tempo de ACT. Aprovado pelo líder supremo em 2026-06-12.

---

## API Bird-ID Cloud — Referência Completa

> **Referência VERIFICADA (2026-06-15):** os blocos de API abaixo têm imprecisões pontuais corrigidas no crawl completo da doc oficial — ver **`docs/vaultid-referencia-completa.md`** (101/101 páginas), `docs/vaultid-codigos-retorno.md` e `docs/vaultid-homologacao-pedido.md`. Correções a aplicar/confirmar no T1 estão rastreadas em **S18** (ex.: VCSchema = `base64("PROVIDER-|ACCESSTOKEN")`; user-discovery exige `client_id`+`client_secret` no body; status = `SIGNED`/`WAITING`/`ERROR`; token CESS pode expirar em ~900 s; join pode gerar novo TCN). **ACT** está tecnicamente disponível (CESS `tsaAdapter`/Gateway-ACT) — o "sem carimbo" do ADR-013 é decisão de política consciente, revisável.

Base URL produção: `https://api.birdid.com.br/v0`
Base URL homologação: `https://apihom.birdid.com.br/v0`

### Autenticação — Password Grant (fluxo desktop)

```
POST https://api.birdid.com.br/v0/oauth/pwd_authorize
Content-Type: application/json
Accept: application/json

{
  "client_id":     "<id da aplicação>",
  "client_secret": "<secret da aplicação>",
  "username":      "<CPF 11 dígitos ou CNPJ 14 dígitos>",
  "password":      "<OTP do Bird-ID>",
  "grant_type":    "password",
  "scope":         "signature_session",   // omitido = "authentication_session"
  "lifetime":      604800,               // segundos; máx 7 dias PF / 30 dias PJ
  "provider":      "<alias do provider>" // opcional; obtido via user-discovery
}
```

Escopos disponíveis:
| Escopo | Comportamento |
|--------|---------------|
| `authentication_session` | Padrão; sem permissão de assinar |
| `single_signature` | Uma assinatura única; token invalidado após uso |
| `multi_signature` | Múltiplos hashes em única requisição; invalidado após uso |
| `signature_session` | Sessão reutilizável dentro do prazo |

Resposta 200:
```json
{
  "access_token": "0c95bfe4d60a3c9f1ac66fade5111849950c4297",
  "expires_in":   259200,
  "token_type":   "bearer",
  "scope":        "signature_session service_2fa",
  "provider":     "SOLUTIHOM",
  "Authorization":"VCSchema U09MVVRJSE9NLXw0MTQ0MmE4YzJiYjA2MDlkMjQ4Y2M0NjczNDJjNGYxYjBhNTFjOTJj"
}
```

### Autenticação — Authorization Code + PKCE (fluxo web/alternativo)

Passo 1 — redirecionar o navegador:
```
GET https://api.birdid.com.br/v0/oauth/authorize
  ?client_id=<id>
  &response_type=code
  &redirect_uri=<uri url-encoded>
  &state=<opaque>
  &login_hint=<cpf/cnpj>
  &scope=signature_session
  &lifetime=<segundos>
  &code_challenge=<PKCE S256>
  &code_challenge_method=S256
```

Passo 2 — trocar code por token:
```
POST https://api.birdid.com.br/v0/oauth/token
Content-Type: application/json
{ "code": "...", "code_verifier": "...", "client_id": "...",
  "client_secret": "...", "redirect_uri": "...", "grant_type": "authorization_code" }
```

Resposta 200:
```json
{
  "access_token": "b923575f1ced0ee732ee274b2e02784040bd9606",
  "expires_in":   300,
  "token_type":   "Bearer",
  "authorized_identification_type": "CPF",
  "authorized_identification":      "00000000001"
}
```

### User Discovery

Identifica em qual nuvem o usuário tem conta. Necessário para preencher `provider` no login.

```
POST https://api.birdid.com.br/v0/oauth/user-discovery
Content-Type: application/json

{ "user_cpf_cnpj": "<cpf/cnpj>", "val_cpf_cnpj": "<cpf/cnpj>" }
```

Retorna array `slots` com `slot_alias` e rótulos de certificado.

### Certificate Discovery

Lista os certificados disponíveis para o usuário autenticado.

```
GET https://api.birdid.com.br/v0/oauth/certificate-discovery
Authorization: Bearer <access_token>
```

Retorna aliases de certificados e PEM.

### Assinatura de Hash (Bird-ID Cloud)

```
POST https://api.birdid.com.br/v0/oauth/signature
Authorization: Bearer <access_token>
Content-Type: application/json
Accept: application/json

{
  "certificate_alias": "<alias do certificado>",
  "include_chain": true,
  "hashes": [
    {
      "id":              "doc-1",
      "alias":           "Contrato.pdf",
      "hash":            "<hex do hash SHA-256 do documento preparado>",
      "hash_algorithm":  "2.16.840.1.101.3.4.2.1",  // OID SHA-256
      "signature_format":"CMS"                        // RAW ou CMS
    }
  ]
}
```

Resposta 200:
```json
{
  "certificate_alias": "CERTIFICADO TESTE 1:12345678900",
  "signatures": [
    { "id": "doc-1", "raw_signature": "<base64>" }
  ]
}
```

`signature_format`:
- `RAW` — PKCS#1 v1.5 puro
- `CMS` — CMS-detached (necessário para juntar no CESS com `join-signature`)

### QR Code / Push (alternativa ao OTP)

Iniciar desafio:
```
POST https://api.birdid.com.br/v0/oauth/start
→ { challenge, short_token, qr_code, auth_ttl, notified }
```

Trocar JWT do webhook por access_token:
```
GET https://api.birdid.com.br/v0/oauth/token
Authorization: Bearer <jwt_do_callback>
→ { access_token, expires_in, scope, username }
```

---

## API CESS (servidor local) — Referência Completa

Base URL: `http://cess.local` (produção interna) ou `https://cess.lab.vaultid.com.br` (homologação)

O CESS aceita três formas de autorização no header `Authorization`:
- `Basic <base64(username:otp)>`
- `Bearer <access_token>`
- `VCSchema <base64(schema)>` — schemas: `username:otp`, `username|accesstoken`, `provider-username:otp`, `provider-username|accesstoken`; opcionalmente com `@ip[:port]`

Header adicional para abrir sessão via Basic:
```
VCSchemaCfg: returnAccessToken=true;lifetime=604800;autoRevoke=false
```
O token é retornado em `VCSchemaData: accessToken;lifetime;provider`.

### 1. Criar Transação de Assinatura

```
POST http://cess.local/signature-service
Authorization: <Basic|Bearer|VCSchema>
Content-Type: application/json
Accept: application/json

{
  "certificate_alias": "<alias>",
  "type":              "PDFSignature",   // CMS-attached, CMS-detached, PDFSignature,
                                         // CAdES-attached, CAdES-detached, PAdES, XAdES
  "hash_algorithm":    "SHA256",
  "mode":              "async",          // sync ou async
  "documents_source":  "UPLOAD_REFERENCE", // DATA_URL, FILE_PATH, AWS_S3, GCP_STORAGE, HASH
  "documents_destination": null,         // AWS_S3, GCP_STORAGE ou null (temporário)
  "policy":            "AD_RB",          // Default, TSA, AD_RB, AD_RT, AD_RC, AD_RA
  "auto_fix_document": true,
  "notification_callback": "https://meu-server/callback",
  "return_signature":  false,
  "checksum_algorithm":"SHA256",
  "signature_settings": [
    {
      "id":                "default",
      "contact":           "11999999999",
      "location":          "São Paulo, SP",
      "reason":            "Aprovação",
      "visible_signature": true,
      "visible_sign_page": 1,
      "visible_sign_x":    0,
      "visible_sign_y":    790,
      "visible_sign_width":230,
      "visible_sign_height":50,
      "visible_sign_img":  "data:image/png;base64,..."  // opcional
    }
  ]
}
```

Resposta 201:
```json
{ "tcn": "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74", "certificate_alias": "..." }
```

`tcn` = Transaction Control Number; usado em todos os endpoints seguintes.

### 2. Upload do Documento

```
POST http://cess.local/file-transfer/<tcn>/<eot>/<signature_setting_id>
Content-Type: multipart/form-data
Accept: application/json

form-data:
  document   = <arquivo binário>          // único
  document[0]= <arquivo>                  // múltiplos
  document[1]= <arquivo>
```

`<eot>`: `eot` (último batch), `continue` (mais por vir), ou vazio.

Resposta 201:
```json
{ "tcn": "...", "eot": true, "executed_mode": "batch" }
```

### 3. Consultar Transação / Obter Hash

```
GET http://cess.local/signature-service/<tcn>
Content-Type: application/json
Accept: application/json
```

Resposta 201:
> **Nota:** GET retornando 201 é anomalia de contrato do CESS; o cliente HTTP deve tolerar toda a família 2xx (ver F2/C3), não só 200. Logar o status exato e confirmar em homologação.
```json
{
  "tcn": "...",
  "certificate_alias": "...",
  "type": "PDFSignature",
  "hash_algorithm": "SHA256",
  "status": 200,
  "eot": true,
  "documents": [
    {
      "id": 0,
      "original_file_name": "contrato.pdf",
      "status": "SIGNED",
      "lifetime": 86372,
      "result": "http://cess.local/file-transfer/<tcn>/0",
      "checksum": "2bb5292b25e540903b088b1343b43de47952ba69",
      "prepared_hash": "<hex do hash para enviar ao Bird-ID>",
      "prepared_result": "<url do documento preparado>",
      "prepared_checksum": "<checksum>"
    }
  ]
}
```

Status do documento: `SIGNED`, `WAITING`, `ERROR` (doc oficial VaultID, verificado 2026-06-15; a forma `PENDING` citada antes **não consta**). O cliente espera o `prepared_hash` ficar não-vazio (robusto a variações de status), mas deve tratar `ERROR` como **falha rápida** em vez de esperar o watchdog (ver S16 no TODO).

### 4. Juntar Assinatura ao Documento

Chamado após receber `raw_signature` do Bird-ID Cloud.

```
POST http://cess.local/join-signature/<tcn>
Authorization: <Basic|Bearer|VCSchema>
Content-Type: application/json
Accept: application/json

{
  "documents": [
    { "id": 0, "raw_signature": "<base64 da raw_signature retornada pelo Bird-ID>" }
  ],
  "certificates": ["<URL-encoded PEM da cadeia de certificados>"]
}
```

Resposta 200: mesma estrutura do GET `/signature-service/<tcn>` com `status: "SIGNED"` e URL de download em `documents[].result`.

### 5. Download do Documento Assinado

```
GET http://cess.local/file-transfer/<tcn>/<document_id>
```

Retorna bytes do arquivo assinado. Arquivos expiram após `lifetime` segundos (padrão 86400 = 24h).

### 6. Informações do Certificado

```
GET http://cess.local/certificate-service
Authorization: Bearer <access_token>
Accept: application/json
```

Com `?format=pem` retorna o PEM do certificado em vez do parse.

Resposta inclui: `alias`, `detail` (validação: data, CRL, trust), `certificate` (version, dn, cn, validity, keyUsage, serialNumberHex, algorithm, publicKey, issuer, subject com CPF/email/RG/data nascimento).

### 7. Validação de Assinatura

```
POST http://cess.local/validator-service
Content-Type: multipart/form-data
Accept: application/json

form-data:
  type      = CMS | CAdES
  signature = <arquivo de assinatura>
  document  = <arquivo original>  // obrigatório apenas para assinaturas detached
```

Resposta 200:
```json
{
  "status": true,
  "detail": {
    "signature": { "status": true, "code": 1185, "message": "All digital signatures of the document are intact" },
    "date":      { "status": true, "code": 1187, "message": "Date of certificate is valid" },
    "crl":       { "status": true, "code": 1191, "message": "CRL is valid" },
    "trust":     { "status": true, "code": 1189, "chain": "Chain of certificate is trusted" }
  }
}
```

Não substitui validação oficial ITI.

### 8. Revogar Sessão

```
POST http://cess.local/revoke
Content-Type: application/json

{ "token": "<access_token>" }
→ { "revoked": true }
```

---

## Fluxo Completo de Assinatura (Passo a Passo)

```
1. [OPCIONAL] user-discovery (CPF → provider)
2. pwd_authorize → access_token  (escopo: signature_session)
3. [OPCIONAL] certificate-discovery → certificate_alias
4. CESS: POST /signature-service → tcn
5. CESS: POST /file-transfer/<tcn>/eot/default  (upload PDF)
6. CESS: GET  /signature-service/<tcn>          (obter prepared_hash)
7. Bird-ID: POST /v0/oauth/signature            (assinar hash → raw_signature base64)
8. CESS: POST /join-signature/<tcn>             (juntar assinatura)
9. CESS: GET  /file-transfer/<tcn>/0            (baixar PDF assinado)
```

---

## Tipos de Documento Suportados pelo CESS

| Tipo | Arquivo | Assinatura |
|------|---------|------------|
| `PDFSignature` / `PAdES` | PDF ≥ 1.3 | Integrada ao PDF |
| `CMS-attached` / `CAdES-attached` | Qualquer | Conteúdo anexado |
| `CMS-detached` / `CAdES-detached` | Qualquer | Separada do conteúdo |
| `XMLDsig` / `XAdES` | XML | Integrada ao XML |
| `Raw` | Qualquer | PKCS#1 v1.5 puro |

---

## Pendências

A tabela de pendências e planejamento do projeto está em `TODO.md` na raiz (ordenada por execução, coluna Onda marca passos paralelizáveis).

---

## Endereços de Rede Necessários

| Ambiente | URL |
|----------|-----|
| Bird-ID produção | `https://api.birdid.com.br` |
| Bird-ID homologação | `https://apihom.birdid.com.br` |
| VaultID Cloud produção | `https://apicloudid.vaultid.com.br` |
| VaultID Cloud homologação | `https://apicloudid.hom.vaultid.com.br` |
| CESS homologação | `https://cess.lab.vaultid.com.br` |
| CESS local (produção on-prem) | `http://cess.local` |
