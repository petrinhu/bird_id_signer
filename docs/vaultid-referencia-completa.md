<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Referência completa da documentação VaultID (para o Assinador Digital Bird-ID)

> **Fonte:** `docs.vaultid.com.br` — crawl completo em **2026-06-15**, **101/101 páginas**
> (0 falhas). Esta é a consolidação canônica da doc oficial para o nosso projeto.
> Onde a doc contradiz o `CLAUDE.md`/código, ver **[Correções às nossas premissas](#correcoes-as-nossas-premissas)**.
> Códigos de retorno tratados: ver [`vaultid-codigos-retorno.md`](vaultid-codigos-retorno.md).
> Como obter acesso/homolog: ver também [`vaultid-homologacao-pedido.md`](vaultid-homologacao-pedido.md).

Convenção de marcação:
- **[RELEVANTE]** — toca diretamente o fluxo/contrato do nosso app (a implementar/conferir).
- **[contexto]** — bom saber, mas fora do caminho do app (outro produto/integração).

## Mapa mental: três (na verdade seis) componentes distintos

O ecossistema VaultID/Bird-ID tem **componentes separados** que o `CLAUDE.md` mistura ou não cita.
Saber qual é qual evita confundir endpoints, auth e códigos:

| Componente | O que é | Nosso app usa? | Base URL (prod / homolog) |
|---|---|---|---|
| **Bird-ID Cloud API** (Nuvem Pública) | API REST pública de auth de usuário + assinatura de hash (RAW/CMS). Compatível DOC-ICP-17.01. | **SIM (núcleo)** | `api.birdid.com.br/v0` / `apihom.birdid.com.br/v0` |
| **CESS = "BirdID Pro"** | Motor de assinatura on-prem (Docker) que agrega formatos (PDF/PAdES/CMS/CAdES/XAdES). Licenciado. | **SIM (núcleo)** | `cess.local` / `cess.lab.vaultid.com.br` |
| **CEAS** | *Cloud-Based Enterprise Authentication Service*: intermediário OAuth2 on-prem multi-PSC (só sessão/token; assina RAW/CMS direto no PSC). Licenciado. | Não (alternativa de auth) | `ceas.endpoint` (placeholder) |
| **Gateway-ACT** | Produto separado de **carimbo do tempo (ACT)** + assinatura. Auth Basic, gate no Wings. | Não (ADR-013 = sem ACT) | `gateway-act.hom.vaultid.com.br` (homolog) |
| **Wings / Billing** | Gestão de conta/corporação/créditos. Host próprio. | Não (gestão, não assinatura) | `billing.vaultid.com.br` / `billing.hom.vaultid.com.br` |
| **Middleware** (Assistente Utilitário, PKCS#11, CSP, OpenSSL engine, JCA/JCE) | Drivers/utilitário local que expõem o cert em nuvem como A3. | Não (arquitetura alternativa) | `utility-assistant.local:8000` |

**Divisão de papéis no nosso fluxo:** CESS prepara o documento e gera o hash → **Bird-ID Cloud** assina o hash (RAW/CMS) → CESS junta a assinatura e entrega o documento. (CEAS = caminho alternativo de sessão; não usamos.)

---

## 1. Fluxo recomendado

**[RELEVANTE]** A doc define a ordem oficial e os pré-requisitos do nosso caminho.

- **Pré-requisito absoluto:** a aplicação precisa estar **cadastrada em cada nuvem/PSC** antes de
  usar (origem do `client_id`/`client_secret`). Multi-nuvem ⇒ potencialmente **um par por nuvem**.
- **Ordem de auth:** **Descoberta** (CPF/CNPJ → nuvem/PSC) → **Autenticação Password**. Uma vez
  conhecida a nuvem, login direto sem repetir descoberta.
- **A API Pública NÃO valida** se o certificado está válido/expirado — **a aplicação DEVE checar**
  (via `certificate-discovery` / `certificate-service`). Com Password pode haver >1 certificado
  válido ⇒ deixar o usuário **escolher o `certificate_alias`**.
- **Recomendação de UX/persistência:** guardar **provider (PSC)** e **`certificate_alias`** no 1º
  login para otimizar logins futuros (impacta desenho do keyring/preferências XDG — ADR-006).
- **Dois sabores de fluxo CESS:**
  - **Assíncrono (9 passos)** — o que o `CLAUDE.md` assume (preparar → upload → consultar hash →
    Bird-ID `signature` → join → download). **[RELEVANTE]**
  - **Síncrono** — `POST /signature-service` com `mode:"sync"` + `documents_source:"DATA_URL"`
    (PDF base64 inline) **já retorna a URL do assinado** em `documents[].result` na própria
    resposta de criação, sem upload/join/download separados. **[RELEVANTE — avaliar como caminho
    mais simples p/ PDF]** (ver §3 e Achados novos).

### 1.1 Autenticação no CESS (BirdID Pro) — fluxo recomendado

**[RELEVANTE]** Login no CESS via `POST /oauth` (OAuth2 Password) retorna o `provider` da nuvem.
- Persistir o `provider` (ex.: `VAULTIDHOM`) no 1º login e **reenviá-lo do 2º login em diante**.
- A resposta já traz `Authorization: VCSchema base64("provider-|access_token")` pronta para reuso.
- No exemplo do 1º login: `expires_in: 900` (15 min!), `scope: "signature_session service_2fa"`,
  `token_type: bearer`. Lifetime longo (604800) vem por `VCSchemaCfg`/`lifetime`, não no token cru.

---

## 2. Bird-ID Cloud API (Nuvem Pública)

Base: `https://api.birdid.com.br/v0` (prod) · `https://apihom.birdid.com.br/v0` (homolog).
**[RELEVANTE]** — é o núcleo de auth+assinatura do app.

### 2.1 Autenticação de usuário — Password grant (desktop)

`POST /v0/oauth/pwd_authorize` — o fluxo central do app (ADR-008).
- Body: `client_id`, `client_secret`, `username` (CPF 11 / CNPJ 14 dígitos, **zeros à esquerda**),
  `password` = **OTP**, `grant_type:"password"`, `scope`, `lifetime` (seg; máx **7 dias PF / 30 dias PJ**).
- **`scope` omitido ⇒ `authentication_session`** (não assina). Sempre enviar `signature_session`.
- Resposta 200 (exemplo oficial): `access_token`, `expires_in` (ex. 259200 = 3 dias),
  `token_type`, `scope` (ex. `"signature_session service_2fa"`).
- **Nota:** a página oficial **não mostra** `provider` nem `Authorization`/`VCSchema` na resposta
  — esses campos estão só no `CLAUDE.md` (que está mais detalhado que a fonte para este endpoint).

### 2.2 Autenticação de usuário — Authorization Code + PKCE (web)

`GET /v0/oauth/authorize` (com `code_challenge` S256, `login_hint`, `redirect_uri` url-encoded,
`state`, `scope`, `lifetime`) → `POST /v0/oauth/token` (`code` + `code_verifier` + creds). **[contexto]**
— alternativa web; o app desktop usa Password. `expires_in` curto (ex. 300s); retorna
`authorized_identification_type`/`authorized_identification`. `redirect_uri` deve estar na lista
autorizada (se omitida, usa a 1ª cadastrada).

### 2.3 QR Code / Push (auth alternativa ao OTP)

`POST {BASE}/oauth/start` → **201** `{challenge, short_token, qr_code, ws_token, can_notify, notified,
auth_ttl(300s), client_name, environment}`. `qr_code` no formato `birdid://auth-request/<short_token>?env=...`.
Webhook recebe **JWT temporário** + `short_token`; troca via `GET {BASE}/oauth/token` com
`Authorization: Bearer <jwt>` → 200 `{access_token, expires_in, token_type, scope, username}`.
**[contexto/achado]** — exige **permissão da Soluti (comercial)**. O `start` **não** retorna
`access_token` (só vem no `GET /oauth/token`). Ambientes: prod `portalapi.birdid.com.br`,
homolog `portalapihom.birdid.com.br`. *(Possível UX futura: login por push em vez de digitar OTP.)*

### 2.4 Assinatura de Push — `/async-signature` (assinatura assíncrona por notificação)

**Distinto do QR/Push de auth.** `POST {BASE}/async-signature` (`client_id`+`client_secret`+`username`+
`message`+`hashes[]`+`callback_url`+`signature_format` RAW|CMS+`lifetime`) → **201** `{client_name,
token(JWT), environment, ttl}`; depois `GET {BASE}/async-signature` com `Authorization: Bearer <token>`
→ `{rawSignatures:[PKCS7 PEM]}`. **[contexto]** — exige permissão **"assinatura por notificação"** no
`client_id`, configurada pela corporação no **Wings**. Não é o nosso fluxo (usamos `/oauth/signature`).

### 2.5 Assinatura de hash — `POST /v0/oauth/signature`

**[RELEVANTE]** — o passo 7 do fluxo. `Authorization: Bearer <access_token>`.
- Body: `certificate_alias`, `include_chain` (bool; inclui cadeia nas assinaturas CMS),
  `hashes[]{id, alias, hash (hex), hash_algorithm (OID), signature_format}`.
- **`signature_format` aceita SÓ `RAW` (PKCS#1 v1.5) e `CMS`** (CMS-detached, usa o hash no campo
  `messageDigest`). `CMS` é o necessário para o `join-signature` do CESS. *Confere com o `CLAUDE.md`.*
- Resposta 200: `signatures[]{id, raw_signature (base64)}`.
- Se >1 hash for enviado mas o token for de **assinatura única** (scope), retorna erro
  (1145 `INVALID_SIGNATURE_SCOPE`).

### 2.6 Auxiliares

- **User-discovery** `POST /v0/oauth/user-discovery` (Bird) ou em `apicloudid.vaultid.com.br`
  (Vault). **[RELEVANTE — corrige o `CLAUDE.md`]**: o body **exige também `client_id` + `client_secret`**
  (além de `user_cpf_cnpj` e `val_cpf_cnpj`). Resposta 200: `slots[]{slot_alias, label}` + `status:"S"`.
  Recomenda **persistir provider + `certificate_alias`**; cache 2–12h para usuários sem certificado.
  *(Sobre o significado dos dois campos, ver "confirmar" nas Correções.)*
- **Certificate-discovery** `GET /v0/oauth/certificate-discovery`, `Authorization: Bearer` → 200
  `{status:"S", certificates:[{alias, certificate(PEM)}]}`. **[RELEVANTE]** Password retorna **todos**
  os certificados da conta (deixar usuário escolher se >1); Authorization Code retorna só o escolhido;
  Client Credentials lista todos, mas só de usuários que já autenticaram ≥1 vez no app.

### 2.7 Autenticação de aplicação — Client Credentials

`POST /v0/oauth/client_token` (`grant_type=client_credentials`, `client_id`, `client_secret`) → 200
`{access_token, expires_in:7200, token_type:Bearer}`. **[contexto]** — **NÃO assina** nem acessa
chaves de usuário; serve só para **registro da app + listagem pública** de usuários vinculados.
(Para assinar é obrigatório o fluxo password/authorization_code com scope de assinatura.)

### 2.8 Manutenção da aplicação (obtenção de credenciais) — ver também §Caminho de acesso

- **Cadastro** `POST /v0/oauth/application` (sem `Authorization` no header) → 200 `{client_id,
  client_secret, status:"success", message}`. Body: `name, comments, redirect_uris[], email,
  client_secret (senha desejada), client_id (nome desejado)`. **[RELEVANTE]** — caminho direto p/
  obter credenciais. *(No servidor real de homolog, corpo vazio → 400 "Invalid signature content":
  exige JWS — ver Caminho de acesso.)*
- **Auto-cadastro** `POST /v0/oauth/application` via **JWS RS256** (header `x5c` = certificado **SSL
  ICP-Brasil** PEM), payload `{name, comments, host, redirect_uris (do host do cert, sem fragments),
  aud (nome único do PSC), email}`. **Sem pré-autenticação**, mas **exige o cert SSL** (e-CPF pessoal
  não satisfaz — confirmado no servidor). **[RELEVANTE]**
- **Alteração** `PUT /v0/oauth/client_maintenance` (auth Basic/Bearer/VCSchema); body `client_id*`
  + `name/comments/email/redirect_uris[]` (reincluir as URIs que se deseja manter). **[contexto]**

---

## 3. CESS (BirdID Pro)

Base: `http://cess.local` (prod on-prem) · `https://cess.lab.vaultid.com.br` (homolog). **[RELEVANTE]**
> **Nome comercial:** toda a doc chama o CESS de **"BirdID Pro"**. O `CLAUDE.md` o trata como
> "servidor local genérico". **Privacidade:** o **arquivo original nunca sai da máquina local** —
> só o **hash** vai à nuvem. O CESS **não persiste** os assinados (só durante `lifetime`, default
> 86400s/24h) ⇒ o app **DEVE baixar e guardar**.

### 3.1 Autenticação / Autorização

Três modos no header `Authorization` (confirma o `CLAUDE.md`):
- `Basic base64(username:otp)`
- `Bearer <access_token>`
- `VCSchema base64(schema)` — **12 variantes**: `username:otp` | `username|accesstoken` |
  `provider-username:otp` | `provider-username|accesstoken`, cada uma opcional com `@ip` ou `@ip:port`.
- **Formato concreto do schema visto nos exemplos:** `base64(id_nuvem + "-|" + access_token)`, i.e.
  **`PROVIDER-|ACCESSTOKEN`** (traço+pipe). Alinhar o construtor a isso. **[RELEVANTE]**
- **Abrir sessão via Basic:** header `VCSchemaCfg: returnAccessToken=true;lifetime=N;autoRevoke=false`
  → o token volta no header de resposta `VCSchemaData: accessToken;lifetime;provider`.
- **Default de escopo (sem informar) = `authentication_session`** (não assina).
- `POST /revoke {"token":...}` → `{"revoked": true}`.
- **Endpoint de token próprio do CESS:** `POST /oauth` (path `/oauth`, **distinto** do
  `/v0/oauth/pwd_authorize` da Bird-ID Cloud). Body como o password grant; retorna `access_token`,
  `expires_in` (curto, ex. **900s**), `scope`, `provider` e `Authorization: VCSchema <base64>` pronto.
  **[RELEVANTE]** — o app pode autenticar **direto no Bird-ID Cloud OU via `/oauth` do CESS**.

### 3.2 Preparação de documento(s) — `POST /signature-service`

**[RELEVANTE]** Assíncrono, gera **TCN**; devolve `prepared_hash`/`prepared_result`/`prepared_checksum`.
Campos do body:
- `type`: `PDFSignature`/`PAdES`, `CMS-attached`/`CAdES-attached`, `CMS-detached`/`CAdES-detached`,
  `XMLDsig`/`XAdES`, `Raw`.
- **`policy` é POR TIPO** (refina ADR-013):
  - `CMS`/`PDFSignature` → `{Default, TSA}`
  - `CAdES`/`PAdES` → `{AD_RB, AD_RT}` ← **PAdES só tem AD_RB e AD_RT (NÃO há AD_RC/AD_RA)**
  - `XAdES` → `{AD_RB, AD_RT, AD_RC, AD_RA}`
  - ⇒ A política fixa **AD-RB** do app é válida; o bloco do `CLAUDE.md` que lista todas as policies
    juntas está impreciso (AD_RC/AD_RA não se aplicam a PAdES).
- `hash_algorithm`: `SHA1`/`SHA256`/`SHA384`/`SHA512`.
- `mode`: `sync` | `async`. `documents_source`: `DATA_URL` | `FILE_PATH` | `UPLOAD_REFERENCE` |
  `AWS_S3` | `GCP_STORAGE` | `FTP_STORAGE` | `HASH` (o `CLAUDE.md` omitia **`FTP_STORAGE`**).
- `signature_settings[]` extras p/ PDF: `extraInfo` (metadados por OID — ex. `2.16.76.1.12.1.2`
  "Atestado Médico" p/ prescrição), `prepare_fields_value` (preencher formulários PDF),
  `visible_sign_page` aceita `1` / `-1` (última) / `*` ou `-100` (todas), `visible_sign_scale`,
  `visible_sign_img` = PNG em DATA URI (RFC 2397).
- **Download do preparado:** `GET /file-transfer/<tcn>/<id>?prepared=true`.

### 3.3 Upload do documento — `POST /file-transfer/<tcn>/<eot>/<signature_setting_id>`

**[RELEVANTE]** `multipart/form-data`; `document` (único) ou `document[0..n]` (múltiplos).
`<eot>`: `eot` (último batch) | `continue` (mais por vir) | vazio. → 201 `{tcn, eot, executed_mode}`.

### 3.4 Consultar transação / obter hash — `GET /signature-service/<tcn>`

**[RELEVANTE]** Retorna `documents[]` com `prepared_hash` (o hash a enviar ao Bird-ID), `original_file_name`,
`status`, `result` (URL de download), `checksum`, `lifetime` (ex. 86372s).
- **Anomalia de contrato confirmada:** o exemplo oficial responde **HTTP 201** (não 200). ⇒ o cliente
  deve **tolerar toda a família 2xx** (regra F2/C3). Há **dois "status" distintos**: o **HTTP** e o
  campo numérico **`status: 200`** dentro do corpo (status lógico da transação). Não confundir.
- **`documents[].status` textual = `SIGNED` | `WAITING` | `ERROR`** ⇐ **corrige o `CLAUDE.md`**, que
  diz "SIGNED, PENDING, entre outros". O enum é **WAITING, não PENDING** (confirmar a string exata em
  homologação).

### 3.5 Juntar assinatura — `POST /join-signature/<tcn>`

**[RELEVANTE]** Após receber a `raw_signature` do Bird-ID. Body: `documents[]{id, raw_signature}` +
`certificates` (array de PEM da cadeia **URL-encoded**, ex. `-----BEGIN%20CERTIFICATE-----%0A...`).
Auth Basic/Bearer/VCSchema. Resposta **200** (não 201) com `status:200`, `documents[].status:"SIGNED"`,
`tsa:false`, `result` = URL de download.
- **ATENÇÃO (achado):** a doc afirma que o join é **assíncrono e GERA UM NOVO TCN** para recuperar o
  assinado. O fluxo do `CLAUDE.md` reusa o **mesmo** `<tcn>` no `GET /file-transfer` pós-join.
  **Confirmar em homologação se o download usa o TCN original ou o novo TCN retornado pelo join.**

### 3.6 Download do assinado — `GET /file-transfer/<tcn>/<document_id>`

**[RELEVANTE]** Retorna os bytes do arquivo. Expira após `lifetime` (default 86400s).

### 3.7 Validação de integridade — `POST /validator-service`

**[RELEVANTE — com ressalva]** `multipart`: `type` (**`CMS` | `CAdES` apenas** — não lista
PAdES/PDFSignature), `signature` (arquivo), `document` (só se detached). Resposta 200
`{status:bool, detail:{signature(1185), date(1187), crl(1191), trust(1189)}}`.
- **Para validar PDF assinado**, usar o **verificador oficial do ITI** (prescrição:
  `assinaturadigital.iti.gov.br`; demais ICP-Brasil: `verificador.iti.gov.br`). A doc reforça:
  **não substitui a validação oficial do ITI**.

### 3.8 Informações do certificado — `GET /certificate-service`

**[RELEVANTE]** `Authorization: Bearer`. Sem `format` → JSON parseado (`alias`, `detail{date 1187,
crl 1191, trust 1189}`, `certificate{DN, validade, keyUsage, policy.oid, publicKey PEM, issuer,
subject{CPF, email, dataNascimento, RG, NIS, tituloEleitor}}`). Com `?format=pem` → PEM cru.
`policy.oid` identifica o tipo (ex. `2.16.76.1.2.3.37` = A3 PF).

### 3.9 Operacionais / não-assinatura

- `GET /license` → `{"license":"<base64>"}` (decodifica p/ `{signedData, signature, detail}`).
  **Sem Authorization** listado (só Content-Type). **[contexto]**
- `GET /dashboard` → `{"time":"43200","status":{"SIGNED":2466,"WAITING":1}}` (reforça enum
  **WAITING**). `GET /health-check?full=true` → `{status:"OK"|"ERROR", messages, details{memory,
  swap, cpu_usage, disk_*, signature}}`. Úteis p/ **readiness/diagnóstico antes de iniciar
  transação**; **sem Authorization** (endpoints abertos do container). **[contexto útil]**
- **Integrações S3/GCP/FTP** (`AWS_S3`/`GCP_STORAGE`/`FTP_STORAGE` via env vars `awsCredentials`/
  `googleCloudCredentials`/`ftpCredentials` base64): **[contexto]** — o app usa `UPLOAD_REFERENCE`.
- **Monitoramento:** o CESS envia métricas do container ao sistema Soluti a cada 1h (desativável
  com `sendMonitoring=false`; disponível a partir da v1.0.33). **[contexto]**
- **Formatos suportados (Recursos):** PDFSignature/PAdES só PDF ≥ 1.3 (auto-correção de versão via
  `auto_fix_document`); CMS/CAdES = qualquer arquivo como bytes; detached exige os dois arquivos
  (assinatura + original) na validação. **[RELEVANTE]**

### 3.10 Assinatura síncrona (caminho alternativo) — `fluxo-recomendado/cess-assinatura-sincrona`

**[RELEVANTE — avaliar]** `POST /signature-service` com `mode:"sync"` + `documents_source:"DATA_URL"`
(PDF base64 inline) + `Authorization: VCSchema` (o exemplo usa `Basic` + `VCSchemaCfg`) ⇒ a **própria
resposta de criação** já traz a URL do assinado em `result` quando `status=SIGNED` — **sem etapas
separadas** de upload, `/oauth/signature`, `/join-signature` e download. Suporta `extraInfo[]` com OIDs.
HTTP **201** com corpo `status:200`. Erros documentados: 401 Unauthorized, 400 JSON malformado.
- **Observação:** o exemplo síncrono usa **Basic + VCSchemaCfg** (não Bearer puro). A doc reforça:
  *"Utilize o header `Authorization: VCSchema <schema>` e não o Bearer"* para o BirdID Pro.

---

## 4. CEAS (Cloud-Based Enterprise Authentication Service)

Base: `https://ceas.endpoint` (placeholder na doc). **[contexto]** — produto **separado**, não usado
pelo app, mas relevante porque o `CLAUDE.md` só cobre Bird-ID Cloud + CESS e esta fatia tem **paths e
nomes de header diferentes**.

- **O que é:** facilitador on-prem de **autenticação/abertura de sessão multi-nuvem (multi-PSC)** via
  OAuth2 Authorization Code, atendendo DOC-ICP-17.01. Pode operar **sozinho** (assina **RAW** PKCS#1 v1.5
  e **CMS** direto no PSC) ou **auxiliar o CESS** no fluxo web completo (PAdES/CAdES/XAdES exigem CESS).
  Tem **localização de titular** (CPF/CNPJ → quais PSCs), cache e auto-ban de provedor indisponível.
- **Auth — Authorization Code:** `GET /oauth/authorize` (`response_type=code`, `client_id`,
  `redirect_uri` url-encoded, `state`, `lifetime`, `scope`; `integration=true` mostra tela
  intermediária) → `POST /oauth` (`{redirect_uri, client_id, client_secret, code,
  grant_type=authorization_code}`). **NÃO usa `code_verifier`/PKCE** (≠ do Authorization Code+PKCE da
  Bird-ID Cloud). Resposta 200 traz `access_token, expires_in, token_type=bearer, scope, provider` e
  **`vcschema` (minúsculo, base64) DENTRO do corpo** (≠ do header VCSchema do CESS — vem pronto p/ reuso).
- **Auth — Password:** `POST /oauth/pwd_authorize` (espelha o do Bird-ID). **`scope` default =
  `single_signature`** quando omitido (≠ `authentication_session` do Bird-ID Cloud — **divergência de
  default entre produtos**; ADR-008 pede `signature_session` explícito, o que evita o problema).
- **Info do certificado:** `GET /certificate/info` usa header **`Authentication`** (não `Authorization`)
  para o token — **inconsistência de nomenclatura da própria doc**; atenção se for implementar.
  `detail` traz `date=1187, crl=1191, trust=1189`.
- **Operacionais:** `GET /health-check` → `{"status":"OK|ERROR","messages":[...]}` (validar ambiente
  antes de assinar); `GET /dashboard` retorna HTML.
- **Provider/nuvem em homolog:** exemplos retornam **`VAULTIDHOM`** (não `SOLUTIHOM`).

---

## 5. Middleware (drivers / Assistente Utilitário)

**[contexto]** — **arquitetura alternativa** ao nosso app (que fala REST com a Cloud API + CESS).
Não confundir.

- **Assistente Utilitário** (`birdid-utility-assistant`): mini HTTP server **local**
  (`http://utility-assistant.local`, porta padrão **8000**), com **cache local de usuários** e que
  **gera as client credentials no próprio computador** via `POST /application` (`GET /application`
  devolve `client_id`/`client_secret` em claro — hex de 40 chars). Flags: `--base_uri`, `--port`,
  `--selected_username`, `--client_name` (auto-registra app), `-no_bind_local`. Endpoints: `/application`,
  `/user` (CRUD cache; criar exige `username`+OTP; credencial inválida → 1056), `/selected-user`
  (trocar usuário ativo; `/selected-user/certificates` → `alias` usado como `certificate_alias`).
  Console TUI equivalente (`-console`). **Bloqueio de app / revogação de sessões só no Portal do
  usuário** (não pela API/console).
- **PKCS#11 / CSP (MSCAPI) / Engine OpenSSL / JCA-JCE:** expõem o certificado em nuvem como **A3**
  (token/smartcard) para apps que já falam esses padrões. Implementam **só assinatura/login/listagem**
  (não encrypt/decrypt/keygen). Gestão de PIN/objetos/conta delegada ao **Portal do usuário**.

---

## 6. Emissão Online (de certificado)

**[contexto]** — fluxo de **emissão de certificado**, irrelevante para o app (que **assina**, não emite).
Endpoints: `POST /api/login` (voucher+username+otp), `POST /api/just-auth` (username+otp),
`GET /api/ar-data/[ar]` (dados da AR), `POST /api/emit` (emite novo certificado). Retornam
`sessionId`/`sessionData` criptografados.

---

## 7. Gateway-ACT (carimbo do tempo)

Base: `https://gateway-act.hom.vaultid.com.br` (homolog; **nova — não estava na tabela do `CLAUDE.md`**;
prod provável `gateway-act.vaultid.com.br`, **confirmar**). **[contexto — impacta ADR-013]**
- Produto **separado** de **carimbo do tempo (ACT)** + assinatura. Auth **Basic base64(client_id:client_secret)**;
  body inclui o `access_token` do usuário Bird-ID. **Gate adicional: o `client_id` precisa estar cadastrado
  E EXPLICITAMENTE PERMITIDO no portal Wings.**
- `POST /api/sign` (1 hash) → 200 **CMS binário/DER** (não JSON). `POST /api/batch-sign` (vários hashes)
  → CMS DER base64 por hash. `POST /api/act` = **TSA RFC3161 puro** (envia `.tsq` de
  `openssl ts -query`, recebe `.tsr`). `skip_timestamp:true` devolve o CMS **sem** carimbo.
- **Relevância ADR-013:** o ACT é serviço **separado** (outra integração/credencial), **não** um
  parâmetro do CESS. A política **AD-RB sem ACT** do app permanece válida; se um dia precisar de
  carimbo, é por este Gateway (+ liberação Wings). (Detalhe de config no CESS em Achados novos.)

---

## 8. Wings / Billing

Base: `https://billing.vaultid.com.br` (prod) · `https://billing.hom.vaultid.com.br` (homolog)
· `billing.dev.vaultid.com.br` (dev). **[contexto]** — gestão de conta/corporação/**créditos**, **NÃO
assinatura**. Hosts **distintos** dos do `CLAUDE.md`.

- **Auth de usuário:** `POST /auth` (≠ `/v0/oauth/pwd_authorize`), `grant_type=password`,
  **`scope=application_ext`** (≠ `signature_session`), sucesso **HTTP 201**. Erro de credencial: 400
  `invalid_grant`, code **1056** INVALID_CREDENTIALS.
- **Auth de aplicação (external client credentials):** `POST /auth/client` (`client_id`+`client_secret`,
  `grant_type=client_credentials`) → Bearer, `expires_in: 900` (15 min). Erro: 400 `invalid_client`,
  code **1054** INVALID_CLIENT_ID. (4º tipo de auth, não citado no `CLAUDE.md`.)
- **Definir corporação:** `PUT /auth` (Bearer) fixa `corporationId`.
- **Corporativo (CRUD de usuários PJ):** `GET/PUT/PATCH /corporation-user`, `PATCH /user-signer`. **[contexto]**
- **Usuário Varejo (créditos):** **[RELEVANTE p/ billing]** —
  - `GET /user-retail-corporation?page&page_size` (default 25, máx 500): lista usuários varejo com
    `billingLimits.limitRules{login, signature, dueDate}`.
  - `GET /user-data-external/[:username]` (username=CPF): dados + `billingLimits` (cota `signature`/`login`).
  - `POST /event-increment-limits`: incrementa créditos (`credits{days|dueDate, signature, login}`);
    sucesso **201** corpo vazio.
  - `PATCH /user-retail/{username}`: muda tipo normal↔trial; sucesso **201**.
  - **Relevância:** existe **modelo de créditos** — `signature` é a cota de assinaturas digitais. Saldo
    insuficiente bloqueia (**1224 BILLING_LOCK**). Útil saber em homologação (garantir créditos).

---

## 9. Códigos de retorno

**[RELEVANTE]** Tabela canônica 1000–1268 (`code`/`status` no **corpo** JSON — **não** são códigos
HTTP). O subconjunto que **o nosso cliente trata** (erros + validação + classificação `StepErrorKind`)
está em **[`vaultid-codigos-retorno.md`](vaultid-codigos-retorno.md)**. Destaques:
- **Assinatura:** `1086` SIGNED (ok), `1085` SIGN_FAILED (falha), `1101` VERIFY_SIGNATURE_FAILED,
  `1145` INVALID_SIGNATURE_SCOPE, `1168` INVALID_HASH, `1211` INVALID_HASH_OID, `1249` INVALID_DOCUMENTS,
  `1250` INVALID_TCN, `1253` UNKNOWN_SIGNATURE_TYPE.
- **Validação (validator-service):** `1185/1186` (signature ✓/✗), `1187/1188` (date), `1189/1190`
  (trust), `1191/1192` (crl); `1180` CRT_REVOKED, `1172` CRT_EXPIRED, `1179` CRL_EXPIRED.
- **Auth/billing/permissão:** `1224` BILLING_LOCK (créditos insuficientes), `1205` INVALID_SCOPE,
  `1014` EXPIRED_TOKEN, `1049` INVALID_ACCESS_TOKEN, `1264` APPLICATION_WITHOUT_PERMISSION,
  `1247` UNAUTHORIZED_USER, `1244` INVALID_LICENSE, `1156` MISSING_PASSWORD_GRANT.
- **Importante:** **não existe** código único para "WAITING"/"ERROR" do `documents[].status` — esse é um
  enum textual no GET `/signature-service`, distinto dos códigos numéricos. Para erro de assinatura,
  usar `SIGN_FAILED`/`BILLING_LOCK`/etc.

---

## Correções às nossas premissas

Consolidado e deduplicado de tudo que **contradiz ou refina** o `CLAUDE.md`/código. Ordenado por impacto.

1. **`documents[].status` = `SIGNED | WAITING | ERROR`** (não "SIGNED, PENDING"). O `CLAUDE.md` (§3,
   "Consultar Transação") e qualquer parse devem usar o trio; **`WAITING`, não `PENDING`**. (Confirmar
   a string exata em homologação — T1.) **[CÓDIGO]**
2. **Anomalia HTTP 201 confirmada** no `GET /signature-service/<tcn>` (e em vários endpoints do
   ecossistema: cadastro de app, QR/Push `start`, sync, Wings login/varejo). ⇒ cliente HTTP deve
   **tolerar toda a família 2xx** (regra F2/C3 já documentada). **Dois "status" distintos:** o HTTP
   (ex. 201) e o campo numérico `status:200` no corpo — não confundir. **[CÓDIGO — já previsto, reforça]**
3. **user-discovery exige `client_id` + `client_secret` no body** (o `CLAUDE.md` mostra só
   `user_cpf_cnpj`/`val_cpf_cnpj`). **[CÓDIGO]**
4. **`policy` é por tipo:** PAdES/CAdES só têm `AD_RB`/`AD_RT`; `AD_RC`/`AD_RA` **só em XAdES**;
   `PDFSignature`/`CMS` só `Default`/`TSA`. O bloco do `CLAUDE.md` que lista todas juntas é impreciso.
   A política fixa **AD-RB do app continua válida** (refina ADR-013). **[DOC]**
5. **`signature_format` na assinatura de hash = só `RAW` e `CMS`** (confirma o `CLAUDE.md`; `CMS` =
   CMS-detached com `messageDigest`, necessário para `join-signature`). **[OK — reforço]**
6. **Join gera (possivelmente) um NOVO TCN.** A doc diz que o `/join-signature` é assíncrono e gera
   outro TCN para recuperar o assinado; o `CLAUDE.md` reusa o mesmo TCN no download. **Confirmar em
   homolog qual TCN usar no `GET /file-transfer` pós-join.** **[CÓDIGO — confirmar]**
7. **`validator-service` só aceita `type` `CMS`/`CAdES`** (não PAdES/PDFSignature). Para validar PDF
   assinado, usar o **verificador oficial do ITI**. (Consistente com "não substitui ITI".) **[CÓDIGO/UX]**
8. **`documents_source` tem `FTP_STORAGE`** além dos listados. O app usa `UPLOAD_REFERENCE`, então não
   afeta — mas o enum do `CLAUDE.md` estava incompleto. **[DOC]**
9. **CESS = "BirdID Pro"** (nome comercial em toda a doc). O `CLAUDE.md` não cita esse nome. **[DOC]**
10. **Token do CESS pode ser CURTO** (`expires_in: 900`/15 min nos exemplos), não os 7 dias presumidos
    pela "sessão reutilizável" — o lifetime grande (604800) vem por `VCSchemaCfg`/`lifetime` no request.
    Tratar expiração/renovação no keyring conforme ADR-006. **[CÓDIGO]**
11. **Formato exato do VCSchema = `base64("PROVIDER-|ACCESSTOKEN")`** (traço+pipe juntando provider e
    token). Alinhar o construtor do schema. **[CÓDIGO]**
12. **Auth preferida no CESS pode não ser Bearer puro:** os exemplos usam **`Basic` + `VCSchemaCfg`** e a
    doc reforça *"use `VCSchema`, não Bearer"* para o BirdID Pro. Os 3 modos seguem válidos, mas o
    preferido aparenta ser VCSchema/Basic. **[CÓDIGO — confirmar preferência]**
13. **O CESS tem endpoint de token próprio `POST /oauth`** (≠ `/v0/oauth/pwd_authorize` do Bird-ID). O
    app pode autenticar **direto no Bird-ID Cloud OU via `/oauth` do CESS**. **[ARQUITETURA]**
14. **`pwd_authorize` resposta enxuta na fonte:** a doc oficial **não** mostra `provider`/`Authorization`/
    `VCSchema` na resposta 200 (só `access_token`/`expires_in`/`token_type`/`scope`). O `CLAUDE.md` está
    **mais detalhado que a fonte** — não tratar `provider`/`VCSchema` como garantidos nesse endpoint
    (vêm garantidos no `/oauth` do CESS e no QR/Push). **[DOC — confirmar]**
15. **Divergência de default de `scope` entre produtos:** Bird-ID Cloud omitido ⇒ `authentication_session`;
    **CEAS** omitido ⇒ `single_signature`; **CESS** omitido ⇒ `authentication_session`. Sempre enviar
    `signature_session` explícito (ADR-008 já resolve). **[OK — reforço]**
16. **CEAS ≠ CESS ≠ Bird-ID Cloud** (três componentes; o `CLAUDE.md` cobre só os dois últimos). CEAS usa
    paths próprios (`/oauth/authorize`, `/oauth`, `/oauth/pwd_authorize`, `/certificate/info`,
    `/health-check`), header **`Authentication`** (não `Authorization`) em `/certificate/info`, e traz
    `vcschema` **no corpo** (≠ header do CESS). **[ARQUITETURA]**
17. **client_credentials NÃO assina** (`POST /v0/oauth/client_token`): só registro + listagem pública.
    O `CLAUDE.md` não cobre esse grant. **[DOC]**
18. **Obtenção de credenciais não é console self-service:** é `POST /v0/oauth/application` (cadastro, ou
    auto-cadastro via **JWS RS256 + x5c ICP-Brasil**). O `CLAUDE.md` não documenta o provisionamento.
    **[DOC — ver Caminho de acesso]**
19. **Hosts novos não mapeados no `CLAUDE.md`:** `billing(.hom).vaultid.com.br` (Wings),
    `gateway-act.hom.vaultid.com.br` (ACT), `harbor.lab.vaultid.com.br` (registry de imagem),
    `utility-assistant.local:8000` (middleware), `ceas.endpoint` (placeholder CEAS),
    `portalapi(hom).birdid.com.br` / `portalapicloudid(.hom).vaultid.com.br` (QR/Push). **[DOC]**
20. **(confirmar)** **Semântica de `user_cpf_cnpj`/`val_cpf_cnpj`:** uma fonte sugere que `user_cpf_cnpj`
    recebe o **TIPO** (`"CPF"`/`"CNPJ"`) e `val_cpf_cnpj` o **VALOR** numérico (zeros à esquerda),
    enquanto o `CLAUDE.md` trata ambos como o número. **Confirmar em homologação** antes de implementar.
    **[CÓDIGO — confirmar]**

---

## Caminho de acesso / homologação

Consolidado. **Detalhe operacional e modelo de pedido já estão em
[`vaultid-homologacao-pedido.md`](vaultid-homologacao-pedido.md)** — aqui o resumo do que a doc revelou.

### Como obter `client_id` / `client_secret`
- **Não há portal self-service simples.** Caminhos:
  1. **`POST /v0/oauth/application`** (cadastro direto) — **mas** no servidor real de homolog corpo
     vazio devolve `400 "Invalid signature content"`: exige **JWS RS256 com certificado SSL ICP-Brasil**
     (header `x5c`). **e-CPF pessoal NÃO satisfaz** (provado).
  2. **Pedir as credenciais de aplicação de homologação à Soluti** (via gerente de conta / equipe de
     integração) — **caminho seguro/recomendado** para nós.
  3. **Multi-nuvem** ⇒ potencialmente **um par de credenciais por nuvem/PSC** (cadastro em cada).
- **Auto-registro local (middleware):** o Assistente Utilitário gera client credentials no próprio
  computador (`POST http://utility-assistant.local/application`) — caminho **alternativo** (não é a
  REST da Cloud nem o CESS; não é o que o app usa).

### CESS de homologação (sem licença)
- **Modo homologação NÃO requer licença** — basta apontar para endpoints de homolog e montar o
  **truststore de homologação** (descomentar `./hom-truststore:/var/www/data/trust` no compose de
  `github.com/VaultID/docker-cess`, branch `HUB-de-integracao`). **Produção** exige `./license` (baixada
  do `billing.vaultid.com.br`).
- A **imagem** do BirdID Pro/CESS está em registry privado `harbor.lab.vaultid.com.br` — **solicitar
  acesso à integração Soluti** (`docker login` com usuário/senha fornecidos).
- **PORÉM (achado empírico 2026-06-15):** o **CESS de homologação já está hospedado e no ar** em
  `https://cess.lab.vaultid.com.br` (Bird ID Pro CESS **v1.12.5**, API 1.5.0): `/oauth` existe (405 =
  POST-only), `/certificate-service` exige auth (403). ⇒ **talvez não seja preciso subir a imagem
  Docker** — apontar o app direto para o hospedado (confirmar liberação de conta/IP com a Soluti).
- **Egress sem MITM:** a comunicação CESS↔PSC **não pode passar por inspeção SSL/TLS** (proxy MITM
  quebra a abertura de sessão — corrobora ADR-006 `VERIFYPEER`/`VERIFYHOST` sempre). Liberar:
  `api(hom).birdid.com.br`, `apicloudid(.hom).vaultid.com.br`, `painel/portalapi*`,
  `cess.lab.vaultid.com.br`, `harbor.lab.vaultid.com.br`, LCRs `ccd/ccd2.acsoluti.com.br`,
  `certifierauthhub.vaultid.com.br`, e (se ACT) o endpoint da ACT. Lista oficial de PSCs no LPSC do ITI.
- **Variáveis-chave do compose:** `urlsMultiCloud` (mapeia `SOLUTI`=`apihom.birdid.com.br` /
  `VAULTID`=`apicloudid.hom.vaultid.com.br` com `client_id`/`secret` por nuvem), `clientIdMd`/
  `clientSecretMd` (habilita o próprio CESS como provedor `/oauth`), `lifetime` (TTL dos arquivos,
  default 86400), `validateCertificate` (default true), `tsaAdapter`/`tsaConfig` (ACT).

### Bird-ID pessoal autentica em homologação
- O **Bird-ID pessoal (CPF + OTP)** serve no **password grant** com `signature_session` contra a
  homologação. Provider de teste: **`SOLUTIHOM`** (exemplos Cloud) / **`VAULTIDHOM`** (CESS) — o alias
  depende do PSC/ambiente (**confirmar o correto em homolog**).

### O que só a Soluti fornece (gates)
- **Credenciais de aplicação de homologação** (`client_id`/`client_secret`) — bloqueio remanescente
  real (self-service exige SSL ICP-Brasil).
- **Acesso ao registry de imagem** `harbor.lab.vaultid.com.br` (se não usar o CESS hospedado).
- **Truststore/CA de homologação** (`.pem`) para validação de cadeia e TLS do cliente.
- **Licença de produção** (criada pelo comercial Soluti; só prod).
- **Permissões no Wings:** "assinatura por notificação" (push), permissões de scope, e o gate do
  **Gateway-ACT** (1264 APPLICATION_WITHOUT_PERMISSION se faltar). **Créditos** suficientes (1224
  BILLING_LOCK).
- **Mecanismo de descoberta da doc:** qualquer página `.md` aceita `GET <url>.md?ask=<pergunta>`
  (GitBook) para recuperar páginas-stub/detalhes ausentes (pode dar timeout esporádico; reexecutar).

---

## Achados novos acionáveis

Itens que **abrem decisão/ação** no projeto, com impacto.

1. **Fluxo SÍNCRONO do CESS** (`mode:"sync"` + `documents_source:"DATA_URL"`) — **avaliar como caminho
   primário para PDF**: colapsa preparar+upload+`signature`+join+download num único `POST` que já
   devolve a URL do assinado. *Impacto:* simplifica drasticamente o orquestrador (Mid/SAGA) para o caso
   PDF; menos etapas = menos compensações. **Trade-off:** envia o PDF base64 inline (DATA_URL) ao CESS
   (ainda local, privacidade mantida) e usa Basic/VCSchema. **Decisão p/ líder supremo** (muda o desenho
   do FlowState — ADR-005). **Confirmar** se a assinatura criptográfica continua acontecendo no Bird-ID
   nesse modo ou se o CESS a delega internamente.
2. **ACT / carimbo do tempo — refina ADR-013:** o ACT é **tecnicamente suportado** (CESS via
   `tsaAdapter`/`tsaConfig` apontando `act.acsoluti.com.br/api/act`, liberado pelo comercial; e o produto
   **Gateway-ACT** dedicado). ⇒ **"sem carimbo" é decisão de política/configuração, não limitação**. Se
   um dia o uso médico exigir ACT (ex. AD-RT), o caminho existe sem trocar de arquitetura — só credencial/
   liberação Wings. *Atualizar a nota do ADR-013 para registrar que o ACT está disponível e foi
   conscientemente desligado.*
3. **Créditos / billing (1224 BILLING_LOCK):** existe **modelo de créditos** (`billingLimits.signature`).
   Em homologação, **garantir créditos** antes dos testes T1. Na UX, tratar 1224 com **mensagem dedicada
   "créditos insuficientes"** (já previsto em `vaultid-codigos-retorno.md`). *Impacto:* item de teste de
   homologação + string de erro sem jargão.
4. **QR Code / Push como login sem OTP digitado** (`/oauth/start` → QR/push → webhook JWT →
   `/oauth/token`): **possível melhoria de UX** futura (assinar via notificação no celular em vez de
   digitar OTP). *Impacto:* requer permissão da Soluti + servidor de callback; fora do MVP, mas vale como
   item de backlog. (Há também `/async-signature` para **assinatura** por push, com permissão própria no
   Wings.)
5. **client_credentials (`/v0/oauth/client_token`)** existe mas **não assina** — útil só para listar
   usuários vinculados / registro. *Impacto:* **não** tentar usá-lo para o fluxo de assinatura (erro
   garantido); documentar como "não aplicável ao app".
6. **`/oauth` do CESS como auth alternativa:** o CESS expõe password grant próprio que já devolve o
   VCSchema pronto. *Impacto:* opção de **autenticar uma vez no CESS** em vez de no Bird-ID + montar
   schema manualmente — pode simplificar o adapter de auth. **Avaliar** contra autenticar direto no Bird-ID.
7. **CESS hospedado v1.12.5 já no ar** (`cess.lab.vaultid.com.br`) — *Impacto:* **destrava T1 sem Docker**
   se a Soluti liberar a conta; reduz o pedido de homologação a basicamente as credenciais de app.
8. **Persistir `provider` + `certificate_alias`** (recomendação oficial) — *Impacto:* desenho do keyring/
   preferências XDG (ADR-006) deve reservar campos para esses dois, populados no 1º login e reusados
   depois (evita user-discovery repetido e re-escolha de certificado).
9. **Join pode retornar novo TCN** (ver Correção #6) — *Impacto:* o passo de download do SAGA precisa
   **capturar o TCN da resposta do join** e usá-lo (com fallback ao original) — **confirmar em T1** antes
   de fixar.
10. **`extraInfo` por OID no PDF** (ex. `2.16.76.1.12.1.2` "Atestado Médico") — *Impacto:* para o caso de
    uso médico (prescrição/atestado), há campo oficial para marcar o tipo de documento no PDF assinado.
    **Avaliar** se o app deve preencher para conformidade da prescrição eletrônica (ITI
    `assinaturadigital.iti.gov.br`). Fora do MVP, mas relevante ao domínio.
