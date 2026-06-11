# Assinador Digital Bird-ID — Tabela de Pendências

Ordenada por execução (topological sort + WSJF). Coluna **Onda** marca passos paralelizáveis.

> Arquitetura aprovada pelo usuário (petrus, líder supremo). Decisões registradas como ADRs:
> - **ADR-001 Camadas** — 4 camadas com inversão de dependência: Front (`src/ui/`) / Mid (`src/app/`) / Back (`src/core/`) / Foundation (`src/platform/`).
> - **ADR-002 Deps** — CMake FetchContent + find_package/PkgConfig (GTK de sistema via dnf; nlohmann/json + gtest via FetchContent com tags fixadas).
> - **ADR-003 JSON** — nlohmann/json.
> - **ADR-004 Threading** — std::thread + Glib::Dispatcher.
> - **ADR-005 Máquina de estados I1** — Pipeline + enum FlowState + SAGA de compensações.
> - **ADR-006 Segurança** — libsecret/keyring para client_secret; access_token só em memória; recusa de HTTP fora de loopback (opt-in em G3 + banner persistente); logs com tipos seguros (`OAuthToken::reveal()`) + `Redactor::sanitize()` na Foundation.

| ID | Onda | Grupo | Descrição Técnica | Prioridade | Pré-requisito | Dificuldade | Status | Estado Auditado |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| F1 | W1 | Fundação | Setup CMake 3.20+, estrutura de pastas em 4 camadas (`src/ui/` Front, `src/app/` Mid, `src/core/` Back, `src/platform/` Foundation, `include/`, `tests/`), deps via CMake FetchContent + find_package/PkgConfig (GTK de sistema via dnf, nlohmann/json + gtest via FetchContent com tags fixadas) | Alta | — | Baixa | ⏳ Pendente | — |
| F2 | W2 | Fundação | HTTP client: wrapper libcurl (GET, POST JSON, POST multipart/form-data, header Authorization, HTTPS) | Alta | F1 | Média | ⏳ Pendente | — |
| F3 | W2 | Fundação | JSON: integração nlohmann/json, helpers de serialização e deserialização de structs | Alta | F1 | Baixa | ⏳ Pendente | — |
| F4 | W2 | Fundação | Interfaces de gateway no Back (`src/core/`): `IBirdIdGateway` e `ICessGateway` — contratos de inversão de dependência (ADR-001). Pré-requisito de A2, A3, A4, A5, C1–C7 (implementações concretas dependem dos contratos) | Alta | F1 | Média | ⏳ Pendente | — |
| F5 | W2 | Fundação | Observabilidade segura (`src/platform/`): `ILogger` + sink com `Redactor::sanitize()`; tipos seguros (`OAuthToken::reveal()` sem `operator<<` revelador); `TransactionContext` com campos efêmeros zerados pós-uso (ADR-006) | Alta | F1 | Média | ⏳ Pendente | — |
| F6 | W2 | Fundação | Gestão de secrets via libsecret (`src/platform/`): gravar/ler `client_secret` no GNOME Keyring; `access_token` só em memória; degradação segura (sem keyring → não persiste) (ADR-006) | Alta | F1 | Média | ⏳ Pendente | — |
| G1 | W2 | GUI | Janela principal GTK4 (gtkmm-4.0), main loop, estrutura de widget hierarchy, Glib::Dispatcher para threads (ADR-004) | Alta | F1 | Média | ⏳ Pendente | — |
| A1 | W3 | Domínio | Modelos de domínio (Foundation): OAuthToken, Certificado, Usuario, Documento, TransacaoCESS (TCN + docs[]), `TransactionContext` e `enum class FlowState`; campos efêmeros (`otp`, `client_secret`) zerados pós-uso via `explicit_bzero`/`std::fill` (ADR-005, ADR-006) | Alta | F1, F3, F5 | Baixa | ⏳ Pendente | — |
| G3 | W3 | GUI | Diálogo de configurações: campos CESS URL, client_id, client_secret, seleção de ambiente prod/homologação. (a) opt-in explícito de HTTP fora de loopback + banner de aviso persistente (ADR-006); (b) ler/gravar `client_secret` via F6 (libsecret); (c) botão "Testar" para validar CESS URL + credenciais ao vivo | Alta | G1, F6 | Média | ⏳ Pendente | — |
| G4 | W3 | GUI | FileChooser dialog para seleção do arquivo a assinar (PDF, imagens, qualquer tipo); seletor de tipo de assinatura: `PDFSignature` / `CMS-attached` / `CMS-detached` — visível e obrigatório; opções de assinatura visível (G9) só habilitadas para PDFSignature | Alta | G1 | Baixa | ⏳ Pendente | — |
| G6 | W3 | GUI | Barra de progresso + área de log/status (thread-safe via Glib::Dispatcher) | Média | G1 | Baixa | ⏳ Pendente | — |
| G8 | W3 | GUI | Indicador de sessão no header (badge "🟢 Sessão · Xd" / "🔴 Sem sessão") + reutilização automática do `access_token` do keyring (F6) ao iniciar; lógica de expiração (validade 7 dias); abre direto na tela Assinar se sessão válida | Alta | G1, G3, F6 | Média | ⏳ Pendente | — |
| A2 | W4 | Auth | OAuth2 Bird-ID (implementa `IBirdIdGateway`): POST /v0/oauth/pwd_authorize (CPF, OTP, scope, lifetime, provider), gestão do bearer token; persistência do `access_token` no keyring via F6 | Alta | F2, F3, F4, F6, A1 | Média | ⏳ Pendente | — |
| A3 | W5 | Auth | CESS sessão (implementa `ICessGateway`): suporte a Basic/Bearer/VCSchema no header Authorization, revoke (POST /revoke), header VCSchemaCfg | Alta | A2, F4 | Média | ⏳ Pendente | — |
| A4 | W5 | Auth | User Discovery: POST /v0/oauth/user-discovery (CPF/CNPJ → slot_alias / provider) | Média | A2 | Baixa | ⏳ Pendente | — |
| A5 | W5 | Auth | Certificate Discovery: GET /v0/oauth/certificate-discovery (lista aliases + PEM do certificado) | Alta | A2 | Baixa | ⏳ Pendente | — |
| F7 | W5 | Auth | Login por Push/QR: POST /oauth/start (challenge, short_token, qr_code, auth_ttl), polling/webhook de status, exibir QR na UI; GET /oauth/token para trocar JWT do callback por access_token | Alta | A2 | Média | ⏳ Pendente | — |
| G2 | W5 | GUI | Tela de login: campos CPF, OTP, botão entrar, tratamento de erro, integração com A2 e A4; verifica sessão existente via G8 antes de exibir | Alta | G1, A2, G8 | Média | ⏳ Pendente | — |
| C1 | W6 | CESS | CESS criar transação: POST /signature-service (type dinâmico via G4: PDFSignature / CMS-attached / CMS-detached, mode=async, hash_algorithm, signature_settings só para PDF) → TCN | Alta | A3, G4 | Média | ⏳ Pendente | — |
| G5 | W6 | GUI | Dropdown de seleção de certificado (alimentado por A5); subtítulo dinâmico com CN do titular e validade do certificado | Alta | G2, A5 | Baixa | ⏳ Pendente | — |
| G9 | W6 | GUI | Opções de assinatura visível (AdwExpanderRow recolhido): posição x/y, página, imagem PNG da rubrica (DATA URI), motivo/local/contato; alimenta o `signature_settings` da criação de transação C1 | Média | G1, G3 | Média | ⏳ Pendente | — |
| C2 | W7 | CESS | CESS upload do documento: POST /file-transfer/\<tcn\>/eot/\<sig_id\> multipart/form-data | Alta | C1, G4 | Média | ⏳ Pendente | — |
| C3 | W8 | CESS | CESS consultar transação: GET /signature-service/\<tcn\> → extrair prepared_hash e prepared_checksum | Alta | C2 | Baixa | ⏳ Pendente | — |
| C4 | W9 | Bird-ID | Bird-ID assinar hash: POST /v0/oauth/signature (hashes[], hash_algorithm OID, signature_format=CMS) → raw_signature base64 | Alta | C3, A2 | Média | ⏳ Pendente | — |
| C5 | W10 | CESS | CESS juntar assinatura: POST /join-signature/\<tcn\> (raw_signature + certificates PEM URL-encoded) | Alta | C4 | Média | ⏳ Pendente | — |
| C6 | W11 | CESS | CESS download documento assinado: GET /file-transfer/\<tcn\>/\<doc_id\> → salvar bytes em disco | Alta | C5 | Baixa | ⏳ Pendente | — |
| G7 | W12 | GUI | Tela de resultado: path do arquivo salvo, checksum, botão abrir pasta, resumo da transação | Alta | C6, G6 | Baixa | ⏳ Pendente | — |
| I1 | W13 | Integração | Orquestrador do fluxo completo (Pipeline + `enum class FlowState` + SAGA de compensações, ADR-005): login → selecionar arquivo → C1 → C2 → C3 → C4 → C5 → C6 → G7. Cada etapa retorna `std::expected<void, StepError>`; retry só em GET idempotente; compensações de rollback por etapa; zeragem de secrets ao fim | Alta | G7, C6 | Alta | ⏳ Pendente | — |
| C7 | W14 | CESS | Validação de assinatura: POST /validator-service (type, signature file, document file para detached) | Média | I1 | Baixa | ⏳ Pendente | — |
| T1 | W14 | Qualidade | Testes de integração em homologação (cess.lab.vaultid.com.br + apihom.birdid.com.br), fluxo ponta a ponta | Alta | I1 | Média | ⏳ Pendente | — |
| D1 | W15 | Docs | Wiki do repo + documentação `.md` para iniciante: guia de instalação, configuração e uso passo a passo, glossário | Média | T1 | Média | ⏳ Pendente | — |
