<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Design Doc — I1: Orquestrador do fluxo de assinatura

**Status:** Proposta (design; sem código de produção). Aguarda 1 decisão one-way door do líder supremo (ver §10).
**Camada:** Mid (`src/app/`) — **sem gtkmm** (ADR-001).
**Autor:** software-architect. **Data:** 2026-06-14.
**ADRs vinculados:** ADR-001 (camadas), ADR-004 (threading/cancelamento), ADR-005 (Pipeline+FlowState+SAGA), ADR-006 (secrets), ADR-008 (escopo reutilizável).
**Itens de TODO endereçados:** `I1` (este), `Q5(a)` (autoridade canônica de transição + retry no Back), `S5(d)` (gap CWE-22 — recomendação ao líder).

---

## 0. Sumário executivo

O I1 é o **hub crítico** do projeto: orquestra as 8 etapas do fluxo de assinatura
(login → C1 criar TCN → C2 upload → C3 prepared_hash → C4 Bird-ID assina →
C5 join → C6 download) numa **SAGA** com `FlowState` e compensações explícitas.
Vive no Mid, **não conhece gtkmm**, expõe progresso por **callback** que a Front
liga ao `Glib::Dispatcher`. Roda numa **worker thread** com **cancelamento
cooperativo** (`std::stop_token`) e **zeragem determinística de segredos**.

Decisões que **tomei como arquiteto** (técnicas, sem trade-off de produto): §1–§9.
Decisões que **escalei ao líder supremo** (one-way door ou impacto de UX): §10.

> **Nota de processo:** a ferramenta `AskUserQuestion` não está disponível neste
> contexto de subagent. As decisões de alto valor abaixo (§10) estão **PENDENTES
> de aprovação do líder supremo (petrus)** e devem ser apresentadas a ele pelo
> orquestrador antes da implementação de I1. Cada uma traz minha **recomendação
> fundamentada** — mas **nenhuma foi fechada unilateralmente**.

---

## 1. Máquina de estados `FlowState` (resolve Q5(a))

### 1.1 Achado e decisão

Hoje a regra de transição vive **só** em `tests/domain_models_test.cpp`
(`transicao_legal`) e como comentário em `flow_state.h` — não há autoridade no
produto (ACHADO-Q3-1). O orquestrador I1 e os testes precisam consumir **a mesma
fonte** (DRY / single source of truth), senão a tabela do teste vira fonte
paralela que dá *drift*.

**Decisão (técnica, tomada):** expor no **Back** (`src/core/`) a função canônica
`can_transition(from, to)` e a tabela de transição, junto ao `enum FlowState`. O
teste `domain_models_test.cpp` passa a chamá-la (remove o helper local
`transicao_legal`); o I1 chama-a antes de toda mudança de estado (programação
defensiva — uma transição ilegal é bug de orquestração, não erro de negócio).

**Onde vive:** novo header `src/core/models/flow_state_machine.h` (Back puro,
header-only, sem plataforma — coerente com `flow_state.h`). Mantém `flow_state.h`
só com os *tipos* (`enum`, `StepError`); a **lógica** de transição/retry fica no
novo header para não inchar o arquivo de tipos e para o nome anunciar a intenção.

### 1.2 Diagrama de estados

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Authenticating : iniciar fluxo (sessão ausente/expirada)
    Idle --> PreparingTransaction : sessão válida reaproveitada (ADR-008)

    Authenticating --> PreparingTransaction : token OK (C1 a seguir)
    PreparingTransaction --> Uploading : TCN criado (C1 → C2)
    Uploading --> GettingHash : upload eot=true (C2 → C3)
    GettingHash --> SigningHash : prepared_hash pronto (C3 → C4)
    GettingHash --> GettingHash : PENDING — re-poll (GET idempotente)
    SigningHash --> JoiningSignature : raw_signature obtida (C4 → C5)
    JoiningSignature --> Downloading : assinatura juntada (C5 → C6)
    Downloading --> Done : arquivo salvo em disco (C6)

    Authenticating --> Error : falha de auth
    PreparingTransaction --> Error : falha ao criar TCN
    Uploading --> Error : falha no upload
    GettingHash --> Error : falha/timeout do polling
    SigningHash --> Error : falha na assinatura Bird-ID
    JoiningSignature --> Error : falha no join
    Downloading --> Error : falha no download

    Done --> Idle : novo fluxo (reset)
    Error --> Idle : novo fluxo (reset)
    Done --> [*]
    Error --> [*]
```

### 1.3 Diferença vs. a tabela do teste atual (extensão proposta)

A tabela do teste (`transicao_legal`) modela só `Idle → Authenticating → ...`.
Para honrar o **ADR-008** (sessão `signature_session` reutilizável → etapas
reentráveis) e o **G8** (abre direto na tela Assinar se sessão válida), proponho
**uma transição nova**:

| Transição nova | Justificativa |
| :--- | :--- |
| `Idle → PreparingTransaction` | Sessão válida no keyring (G8) → pula `Authenticating`. Sem isso, todo fluxo forçaria re-login mesmo com token válido — contraria ADR-008/G8. |

O *self-loop* `GettingHash → GettingHash` (re-poll do `prepared_hash`) **não** é
mudança de estado observável pela UI — o I1 permanece em `GettingHash` enquanto
faz polling. **Não** entra em `can_transition` como transição de estado (seria
ruído); é laço interno da etapa C3 (ver §5). Documento aqui para não confundir o
implementador.

### 1.4 Tabela canônica de transição (a entrar no Back)

| De \ Para | Idle | Authenticating | PreparingTransaction | Uploading | GettingHash | SigningHash | JoiningSignature | Downloading | Done | Error |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| **Idle** | ✓(no-op) | ✓ | ✓ (G8/ADR-008) | – | – | – | – | – | – | – |
| **Authenticating** | – | – | ✓ | – | – | – | – | – | – | ✓ |
| **PreparingTransaction** | – | – | – | ✓ | – | – | – | – | – | ✓ |
| **Uploading** | – | – | – | – | ✓ | – | – | – | – | ✓ |
| **GettingHash** | – | – | – | – | – | ✓ | – | – | – | ✓ |
| **SigningHash** | – | – | – | – | – | – | ✓ | – | – | ✓ |
| **JoiningSignature** | – | – | – | – | – | – | – | ✓ | – | ✓ |
| **Downloading** | – | – | – | – | – | – | – | – | ✓ | ✓ |
| **Done** | ✓ (reset) | – | – | – | – | – | – | – | – | – |
| **Error** | ✓ (reset) | – | – | – | – | – | – | – | – | – |

Regras transversais codificadas: (a) qualquer estado **de trabalho** → `Error`;
(b) `Done`/`Error` terminais, só `→ Idle` (reset) sai deles; (c) sem pulos de
etapa; (d) sem andar para trás no happy path.

---

## 2. Inventário de compensações SAGA (detalha ADR-005)

A SAGA do I1 é uma **saga de orquestração linear** com compensação **reversa**: ao
falhar na etapa *N*, compensa de *N-1* até *1* (só as etapas com efeito colateral
compensável). O *cancelamento* do usuário é tratado **igual a uma falha
`Transient`/`Cancelled`** no ponto de checagem corrente (ver §4).

### 2.1 Princípio-chave: o efeito do CESS é **autodescartável**

O CESS dá `lifetime` aos artefatos (transação e arquivos expiram, default 24h —
ver `CessDocument.lifetime` no contrato). Isso simplifica radicalmente a
compensação: **a maioria das etapas não precisa de "undo" ativo** — basta **não
prosseguir** e deixar o TCN expirar. Não há endpoint de "delete transaction" no
contrato do CESS (CLAUDE.md), então a compensação de C1–C6 é **passiva por
design** (deixar expirar), não uma chamada de rollback.

### 2.2 Tabela etapa → ação → compensação

| # | FlowState | Ação (forward) | Efeito colateral | Compensação em falha/cancelamento | Tipo |
|:-:|:---|:---|:---|:---|:---|
| 2 | `Authenticating` | `pwd_authorize` (ou push/QR) | Token de sessão criado **no servidor** + persistido no keyring (F6) | **Revoke CONDICIONAL** (ADR-005/008): revoga **só se o token foi criado NESTE fluxo E a sessão não será reaproveitada**. Se reaproveitou token pré-existente do keyring → **NÃO revoga** (pertence ao usuário, vale p/ próximos fluxos). | Compensável (condicional) |
| 4 | `PreparingTransaction` | `create_transaction` → TCN | TCN aberto no CESS | **Passiva**: descartar o TCN da memória; deixar expirar pelo `lifetime`. Sem chamada de delete (não existe no contrato). | Compensável (passiva) |
| 5 | `Uploading` | `upload_document` (multipart) | Arquivo enviado, vinculado ao TCN | **Passiva**: idem — expira com o TCN. | Compensável (passiva) |
| 6 | `GettingHash` | `get_transaction` (GET) | **Nenhum** (read-only) | **Nenhuma** (idempotente, sem efeito). | Não-compensável (read-only) |
| 7 | `SigningHash` | `sign_hash` (Bird-ID) | `raw_signature` gerada (consome 1 assinatura SE escopo fosse single; com `signature_session` é **reentrante** — ADR-008) | **Nenhuma ativa**: a `raw_signature` é zerada na limpeza (§6). Com `signature_session`, re-assinar é seguro (idempotente do ponto de vista de cota). | Não-compensável (idempotente p/ a sessão) |
| 8 | `JoiningSignature` | `join_signature` (CESS) | Documento assinado materializado no CESS (URL em `result`) | **Passiva**: expira com o TCN. **Ponto de idempotência C4↔C5** (ver §2.3). | Compensável (passiva) |
| 9 | `Downloading` | `download_document` (GET → disco) | **Arquivo gravado no disco do usuário** | **Local**: se o download falhar **após** abrir o arquivo destino, remover o parcial. A escrita já é **atômica** (C6: mkstemp+fsync+rename) → um `rename` que não ocorreu não deixa lixo no destino final; o `mkstemp` temporário órfão é removido no erro. | Compensável (local) |

### 2.3 Idempotência C4 (assinar) ↔ C5 (juntar) — o checkpoint crítico

O par assinar→juntar é o trecho **mais perigoso** da SAGA: se C4 **sucede** mas
C5 **falha** (rede caiu no meio), o que fazer?

- **Com `signature_session` (ADR-008):** o token **não** é invalidado após uso →
  **re-assinar o mesmo `prepared_hash` é seguro e barato** (não consome cota
  única). Portanto a estratégia de recuperação é: **se C5 falha de forma
  transiente, o retry de C5 reusa a `raw_signature` já em memória** (não
  re-assina). Só se a `raw_signature` for perdida (ex.: processo reiniciou) é que
  se voltaria a C4 — mas, como o fluxo é uma única execução em memória, isso não
  ocorre dentro de um fluxo; um novo fluxo recomeça do TCN.
- **Guard de idempotência:** antes de `join_signature`, o I1 verifica via C3
  (`get_transaction`) se o documento **já** está `SIGNED` (join anterior pode ter
  sucedido no servidor mas a resposta se perdeu). Se já `SIGNED`, **pula o join** e
  vai direto ao download. Isso torna C5 **idempotente na prática** mesmo sob
  resposta perdida (at-least-once → effectively-once).

### 2.4 O que acontece ao cancelar/falhar em CADA etapa (resumo operacional)

| Falha/cancelamento em… | Ação do I1 |
|:---|:---|
| `Authenticating` | Aborta. Revoke condicional (só token novo deste fluxo). Zera secrets. `→ Error`. |
| `PreparingTransaction` | Aborta. TCN ainda não existe (ou recém-criado → descarta). Revoke condicional. Zera. `→ Error`. |
| `Uploading` | Aborta. Descarta TCN (expira). Revoke condicional. Zera. `→ Error`. |
| `GettingHash` (incl. timeout de polling) | Aborta. Descarta TCN. Revoke condicional. Zera. `→ Error`. |
| `SigningHash` | Aborta. `raw_signature` (se parcial) zerada. Descarta TCN. Revoke condicional. Zera. `→ Error`. |
| `JoiningSignature` | **Tenta guard de idempotência** (§2.3). Se mesmo assim falha: aborta, descarta TCN, zera. `→ Error`. |
| `Downloading` | Remove arquivo parcial (atômico → normalmente nada a fazer). Descarta TCN. Zera. `→ Error`. Documento **está** assinado no CESS (pode-se reabrir o fluxo só do download enquanto o `lifetime` não expira — melhoria futura, não no 1.0). |

---

## 3. Contratos C++ (assinaturas; sem corpo)

> Todos os tipos abaixo são **propostas de contrato**. Não implementar agora.
> `SecureString` move-only obriga todos os agregados que o contêm a serem
> move-only (segue o padrão já estabelecido em `TransactionContext`,
> `PwdAuthorizeRequest`, etc.).

### 3.1 Autoridade canônica no Back (Q5(a)) — `src/core/models/flow_state_machine.h`

```cpp
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include "core/models/flow_state.h"

namespace bids::core {

// Autoridade ÚNICA de transição (Q5(a)). I1 e testes consomem ESTA função —
// remove a tabela paralela de domain_models_test.cpp (anti-drift / DRY).
// Pura, noexcept, sem alocação: chamável em caminho quente e em assert.
[[nodiscard]] bool can_transition(FlowState from, FlowState to) noexcept;

// Sucessor do happy-path a partir de `from` (sem ramo de erro). Útil para o
// orquestrador avançar sem hardcode da ordem. Idle→Authenticating é o início
// canônico; o atalho Idle→PreparingTransaction (sessão reusada) é decidido pelo
// I1, não aqui (depende de estado de sessão, que é do Mid).
[[nodiscard]] FlowState next_on_success(FlowState from) noexcept;

// Estado terminal? (Done ou Error).
[[nodiscard]] bool is_terminal(FlowState s) noexcept;

// Autoridade ÚNICA de elegibilidade a retry (Q5(a) — ACHADO-Q3-2). Só
// Transient e NetworkUnavailable; Permanent nunca (fail-secure). I1 e testes
// consomem ESTA — remove `elegivel_a_retry` local do teste.
[[nodiscard]] bool is_retryable(StepErrorKind kind) noexcept;

}  // namespace bids::core
```

### 3.2 Entrada do orquestrador — `src/app/sign_flow_request.h`

```cpp
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <filesystem>
#include <optional>
#include <string>
#include "core/interfaces/i_cess_gateway.h"   // DocumentType, SignatureSettings
#include "core/models/document.h"             // Document (path + type)
#include "shared/secure_string.h"

namespace bids::app {

// Credenciais de sessão para o fluxo. O I1 NÃO faz UI de login: recebe ou um
// token já válido (reaproveitado do keyring por G8 — ADR-008), ou os dados para
// autenticar (CPF+OTP / push). Modelado como variante explícita.
struct ReusableSession {                 // sessão já aberta (G8/keyring)
    bids::shared::SecureString access_token;
    std::string authorization;           // header VCSchema p/ o CESS (do A2)
    std::string provider;
    // (expires_at já foi checado por G8 antes de chegar aqui)
    ReusableSession() = default;
    ReusableSession(ReusableSession&&) noexcept = default;
    ReusableSession& operator=(ReusableSession&&) noexcept = default;
    ReusableSession(const ReusableSession&) = delete;
    ReusableSession& operator=(const ReusableSession&) = delete;
};

struct PasswordLogin {                   // autenticar agora (CPF+OTP)
    std::string client_id;
    bids::shared::SecureString client_secret;
    std::string cpf;
    bids::shared::SecureString otp;
    std::string provider;                // opcional (de user_discovery / A4)
    PasswordLogin() = default;
    PasswordLogin(PasswordLogin&&) noexcept = default;
    PasswordLogin& operator=(PasswordLogin&&) noexcept = default;
    PasswordLogin(const PasswordLogin&) = delete;
    PasswordLogin& operator=(const PasswordLogin&) = delete;
};

// Variante de credencial. (Push/QR já resolve em access_token na UI F7/G2 antes
// de chegar aqui → cai em ReusableSession. Logo o I1 só precisa destes dois.)
using SessionInput = std::variant<ReusableSession, PasswordLogin>;

struct SignFlowRequest {
    SessionInput session;                          // como obter/usar a sessão
    bids::core::Document document;                 // arquivo + DocumentType (G4)
    std::string certificate_alias;                 // escolhido em G5 (A5)
    std::optional<bids::core::SignatureSettings> signature_settings;  // G9 (só PDF)

    // Destino do save. Ver §10 / S5(d): a forma deste campo depende da decisão
    // do líder sobre a assinatura de download_document.
    //  - Se "manter interface": destination_path (caminho completo já montado).
    //  - Se "evoluir interface": destination_dir (base confiável) + o filename
    //    vem do CESS (original_file_name) e é validado na borda do Back.
    std::filesystem::path destination_dir;         // pasta escolhida pelo usuário (G7)
    std::optional<std::string> override_file_name; // se o usuário renomear no save

    SignFlowRequest() = default;
    SignFlowRequest(SignFlowRequest&&) noexcept = default;
    SignFlowRequest& operator=(SignFlowRequest&&) noexcept = default;
    SignFlowRequest(const SignFlowRequest&) = delete;
    SignFlowRequest& operator=(const SignFlowRequest&) = delete;
};

}  // namespace bids::app
```

### 3.3 Progresso e resultado — `src/app/sign_flow_events.h`

```cpp
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <functional>
#include <optional>
#include <string>
#include "core/models/flow_state.h"

namespace bids::app {

// Evento de progresso emitido a CADA mudança de estado e em marcos internos
// (ex.: tentativa de polling). NÃO contém segredo nem PII (ADR-006): a `message`
// já vem sanitizada. A Front liga isto ao Glib::Dispatcher (ADR-004) e traduz
// para set_status_text/set_progress/append_log da ProgressView. O Mid NÃO inclui
// gtkmm: este struct é POD-like e neutro.
struct ProgressEvent {
    bids::core::FlowState state{bids::core::FlowState::Idle};
    double fraction{0.0};          // 0.0–1.0 p/ a barra (etapa atual / total)
    std::string message;           // texto sem jargão p/ o usuário (sanitizado)
    int poll_attempt{0};           // >0 durante polling do prepared_hash (C3)
};

// Callback de progresso. Chamado NA WORKER THREAD — o handler DEVE só empacotar
// e sinalizar o Glib::Dispatcher; NUNCA tocar widget aqui (ADR-004).
using ProgressCallback = std::function<void(const ProgressEvent&)>;

// Resultado do fluxo bem-sucedido (sem segredo: o token foi para o keyring ou
// revogado; a raw_signature foi zerada).
struct SignFlowResult {
    std::filesystem::path saved_path;   // arquivo assinado no disco do usuário
    std::string checksum;               // checksum do CESS (prepared/result)
    std::string certificate_alias;      // alias efetivamente usado
    std::string tcn;                    // p/ correlação/diagnóstico (não-segredo)
};

}  // namespace bids::app
```

### 3.4 Interface do orquestrador — `src/app/i_sign_orchestrator.h` + `sign_orchestrator.h`

```cpp
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <expected>
#include <stop_token>
#include "app/sign_flow_request.h"
#include "app/sign_flow_events.h"
#include "core/models/flow_state.h"   // StepError

namespace bids::app {

// Porta do orquestrador (inversão de dependência: a UI depende DISTO, não da
// classe concreta — permite test double do orquestrador inteiro p/ a UI, e
// mantém ADR-001). Síncrono do ponto de vista da função: quem cria a thread é a
// UI (ver §7) OU um helper run_async (3.5). Aqui o contrato é "execute a SAGA".
class ISignOrchestrator {
public:
    virtual ~ISignOrchestrator() = default;

    // Executa a SAGA inteira de forma SÍNCRONA na thread chamadora. A UI chama
    // isto DENTRO de uma std::thread (ADR-004). `progress` é invocado na MESMA
    // thread a cada transição/poll. `stop` permite cancelamento cooperativo
    // (§4). Retorna o resultado ou o StepError da etapa que abortou — o estado
    // terminal (Done/Error) é refletido no último ProgressEvent emitido.
    [[nodiscard]] virtual std::expected<SignFlowResult, bids::core::StepError>
    run(SignFlowRequest request,
        const ProgressCallback& progress,
        std::stop_token stop) = 0;

protected:
    ISignOrchestrator() = default;
    ISignOrchestrator(const ISignOrchestrator&) = default;
    ISignOrchestrator(ISignOrchestrator&&) = default;
    ISignOrchestrator& operator=(const ISignOrchestrator&) = default;
    ISignOrchestrator& operator=(ISignOrchestrator&&) = default;
};

// Configuração de resiliência/timeout — defaults na §5/§10. Injetável p/ testes
// (um teste usa intervalos ~0 para não dormir).
struct OrchestratorConfig {
    int poll_max_attempts{10};
    std::chrono::milliseconds poll_initial_delay{500};
    std::chrono::milliseconds poll_max_delay{8000};
    std::chrono::milliseconds total_deadline{0};  // 0 = sem teto global (ver §10)
};

}  // namespace bids::app
```

```cpp
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include "app/i_sign_orchestrator.h"
#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_cess_gateway.h"
#include "core/interfaces/i_clock.h"           // p/ deadline/backoff testáveis
#include "core/interfaces/i_secret_store.h"    // revoke/keyring (compensação)

namespace bids::platform { class ILogger; }

namespace bids::app {

// Implementação concreta da SAGA. Recebe as PORTAS por referência (injeção de
// dependência — ADR-001): testável sem rede/relógio/keyring (F4b). NÃO inclui
// gtkmm. NÃO possui as portas (não-owning refs); o tempo de vida é garantido por
// quem a constrói (a UI/composição-raiz em main.cpp / MainWindow).
class SignOrchestrator final : public ISignOrchestrator {
public:
    SignOrchestrator(bids::core::IBirdIdGateway& bird,
                     bids::core::ICessGateway& cess,
                     bids::core::ISecretStore& secrets,
                     bids::core::IClock& clock,
                     bids::platform::ILogger& logger,
                     OrchestratorConfig config = {}) noexcept;

    [[nodiscard]] std::expected<SignFlowResult, bids::core::StepError>
    run(SignFlowRequest request,
        const ProgressCallback& progress,
        std::stop_token stop) override;

private:
    // Uma função privada por etapa — cada uma retorna std::expected<void,
    // StepError> (ADR-005) e escreve seu resultado no TransactionContext local.
    // (Assinaturas internas; documentadas p/ o backend-engineer fatiar em TDD.)
    //   authenticate(...)      -> etapa 2  (revoke condicional na compensação)
    //   create_transaction(...)-> etapa 4
    //   upload(...)            -> etapa 5
    //   poll_prepared_hash(...)-> etapa 6  (laço de polling — §5)
    //   sign_hash(...)         -> etapa 7
    //   join_with_idempotency(.)-> etapa 8 (guard §2.3)
    //   download(...)          -> etapa 9
    //   compensate(...)        -> rollback reverso conforme §2
    //   emit(state, frac, msg) -> chama progress + checa can_transition()
    //   throw_if_stopped(stop) -> ponto de checagem de cancelamento (§4)

    bids::core::IBirdIdGateway& bird_;
    bids::core::ICessGateway& cess_;
    bids::core::ISecretStore& secrets_;
    bids::core::IClock& clock_;
    bids::platform::ILogger& logger_;
    OrchestratorConfig config_;
};

}  // namespace bids::app
```

### 3.5 Helper de threading (opcional, fino) — `src/app/sign_flow_runner.h`

Para a UI não escrever boilerplate de thread, um RAII runner (ainda **sem**
gtkmm — só `std::thread` + `std::stop_source`). A UI fornece um callback de
conclusão que ela mesma marshalla via `Glib::Dispatcher`.

```cpp
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <stop_token>
#include <thread>
#include "app/i_sign_orchestrator.h"

namespace bids::app {

// Encapsula a worker thread + stop_source (ADR-004). RAII: o destrutor pede
// stop e faz join (cancel+join rápido). Move-only. NÃO inclui gtkmm: os
// callbacks são chamados na worker thread; a UI marshalla p/ o main thread.
class SignFlowRunner {
public:
    using DoneCallback =
        std::function<void(std::expected<SignFlowResult, bids::core::StepError>)>;

    explicit SignFlowRunner(ISignOrchestrator& orch) noexcept;
    ~SignFlowRunner();                       // request_stop() + join()
    SignFlowRunner(SignFlowRunner&&) noexcept;
    SignFlowRunner& operator=(SignFlowRunner&&) noexcept;
    SignFlowRunner(const SignFlowRunner&) = delete;
    SignFlowRunner& operator=(const SignFlowRunner&) = delete;

    // Dispara a SAGA numa thread nova. progress/done são chamados NA WORKER
    // THREAD (a UI marshalla). Idempotente-seguro: recusa se já há fluxo ativo.
    void start(SignFlowRequest request, ProgressCallback progress, DoneCallback done);

    // Cancelamento cooperativo (botão Cancelar da ProgressView — G6).
    void cancel() noexcept;                  // stop_source_.request_stop()
    [[nodiscard]] bool running() const noexcept;

private:
    ISignOrchestrator& orch_;
    std::stop_source stop_source_;
    std::thread worker_;
};

}  // namespace bids::app
```

### 3.6 Como a Front liga ao `Glib::Dispatcher` (fica na Front; aqui só o contrato)

A `ProgressView` (G6) já expõe `set_progress / set_status_text / append_log /
set_on_cancel`. O wiring (na Front, `src/ui/`, fora do escopo de I1) é:

1. UI cria `SignOrchestrator` (injeta gateways) e um `SignFlowRunner`.
2. UI cria um `Glib::Dispatcher` + um buffer thread-safe (mutex) de
   `ProgressEvent`.
3. `progress` callback (worker thread) → empilha o evento no buffer + `dispatcher.emit()`.
4. Slot do `Dispatcher` (main thread) → drena o buffer → chama os setters da `ProgressView`.
5. `ProgressView::set_on_cancel` → `runner.cancel()`.

Isto satisfaz ADR-004 (nunca tocar widget fora do main thread) **sem** o Mid
conhecer gtkmm.

---

## 4. Cancelamento cooperativo (ADR-004)

- **Mecanismo:** `std::stop_source` é dono da UI (no `SignFlowRunner`); o
  `std::stop_token` é passado a `run()` e propagado a **cada chamada de gateway**
  (os gateways já o repassam ao `CURLOPT_XFERINFOFUNCTION` via `IHttpClient` —
  F2/ADR-004). Logo uma transferência em curso aborta como `HttpErrorKind::Cancelled`.
- **Pontos de checagem (`throw_if_stopped` / early-return):** o I1 verifica
  `stop.stop_requested()` **entre etapas** (antes de cada `emit`/chamada) e
  **dentro do laço de polling** (entre tentativas) — granularidade fina sem
  poluir. Um cancelamento vira um `StepError{Transient, "operação cancelada", true}`
  na etapa corrente, dispara a **compensação** (§2) e termina em `Error` (ou um
  estado `Cancelled` se o líder preferir distinguir — ver nota abaixo).
- **RAII cancel+join:** o destrutor do `SignFlowRunner` chama
  `stop_source_.request_stop()` e `worker_.join()`. Como o token está ligado ao
  libcurl, o join é **rápido** (a transfer aborta em vez de esperar timeout). O
  `join` no destrutor garante que nenhum callback roda após a UI ser destruída
  (segurança de lifetime — evita use-after-free no Dispatcher).
- **Limpeza no cancelamento:** o caminho de cancelamento passa **pela mesma
  rotina de compensação + zeragem** do caminho de erro (§6). Não há atalho que
  pule a zeragem de secrets.

> **Nota de design (decisão técnica tomada):** **não** vou criar um `FlowState::Cancelled`
> separado. Cancelamento é modelado como um `StepError` que leva a `Error`, com
> `message` = "Operação cancelada pelo usuário". Justificativa: a UI distingue
> pelo texto/origem (o usuário clicou Cancelar), e adicionar um estado terminal
> novo dobraria a matriz de transição sem ganho real. Reversível (two-way door):
> se a UX pedir, adiciona-se depois.

---

## 5. Retry e polling

### 5.1 Política de retry (consome `is_retryable` do Back — §3.1)

- **Retry só em GET idempotente** (ADR-005). No fluxo, isso é **exclusivamente**
  `get_transaction` (C3/C6-download é GET mas escreve em disco — tratado à parte).
  `create_transaction`, `upload`, `sign_hash`, `join` são **POST não-idempotentes**
  → **sem retry automático** (um POST repetido poderia duplicar efeito). Exceção
  controlada: o **guard de idempotência de C5** (§2.3) permite *re-tentar* o join
  só após confirmar via GET que ainda não está `SIGNED`.
- **Classificação:** o `StepError.kind` (`Transient`/`Permanent`/`NetworkUnavailable`)
  vem da tradução que os gateways/`F2b` já fazem do `HttpError`/`ApiError`. O I1
  só consulta `bids::core::is_retryable(kind)` — **autoridade única** (Q5(a)).
- **Backoff:** o `IHttpClient` já tem `RetryPolicy` (backoff exponencial+jitter)
  para o nível de transporte (F2b). O I1 **não duplica** isso para chamadas
  simples; ele adiciona retry **só no polling** (abaixo), que é lógica de negócio
  (esperar o hash ficar pronto), não de transporte.

### 5.2 Polling do `prepared_hash` (C3 em modo async)

`create_transaction` usa `mode=async` (CLAUDE.md/C1) → o documento pode voltar
`PENDING` sem `prepared_hash`. O I1 faz polling:

- **Condição de parada por sucesso:** documento alvo com `status != PENDING` **e**
  `prepared_hash` não-vazio.
- **Condição de parada por erro:** `status` indica falha (ex.: erro de preparação),
  ou estourou o teto de tentativas / o deadline.
- **Cancelamento:** checado entre tentativas (§4).
- **Parâmetros (defaults propostos — ver §10, pergunta 3):**

| Parâmetro | Default proposto | Racional |
|:---|:---|:---|
| `poll_initial_delay` | 500 ms | hash costuma ficar pronto em segundos; pega cedo |
| backoff | exponencial × jitter | 0.5→1→2→4→8 s |
| `poll_max_delay` | 8 s | satura p/ não martelar o CESS |
| `poll_max_attempts` | 10 | ~30 s acumulados no pior caso |
| timeout total do polling | min(soma, deadline global) | limitado também pelo §10-2 |

Todos **configuráveis** via `OrchestratorConfig` (testes usam delays ~0).

---

## 6. Zeragem de secrets ao fim (ADR-006)

- **Quem é segredo no fluxo:** `client_secret` (entrada), `otp` (entrada),
  `access_token` (sessão), `raw_signature` (C4→C5). Todos já são `SecureString`
  nos contratos do Back.
- **Mecanismo:** o `TransactionContext` é **move-only** e seu destrutor zera os
  `raw_signatures` (já garantido pelo tipo). O I1 mantém o contexto e os
  `SecureString` de credencial em **escopo local** de `run()`: ao sair de `run()`
  (sucesso, erro **ou** exceção/cancelamento), os destrutores zeram tudo
  (`explicit_bzero` — S1/ADR-006). **Não** há cópia para membro de classe que
  sobreviva ao fluxo.
- **Caminho de erro/cancelamento:** como a zeragem é via destrutor (RAII), ela
  acontece **em qualquer caminho de saída**, incluindo `std::unexpected` e
  unwinding. Isso é a razão de modelar tudo como variável local + RAII, em vez de
  campos da classe.
- **Token de sessão:** se foi **reaproveitado** (ReusableSession), o I1 **não** o
  destrói no keyring (pertence ao usuário/G8); o `SecureString` em memória zera ao
  fim, mas a cópia persistida no keyring permanece (correto — ADR-008). Se foi
  **criado neste fluxo** e a sessão não será reusada → **revoke** (compensação da
  etapa 2) + apagar do keyring.
- **Garantia anti-log:** nenhum `SecureString` entra em `ProgressEvent.message`
  nem em log; o I1 só loga via `ILogger` (sink com `Redactor` — F5/ADR-006) e
  mensagens já sanitizadas. `tcn`/`certificate_alias` são não-segredos e podem ir
  para correlação.

---

## 7. Threading (ADR-004)

```mermaid
sequenceDiagram
    participant UI as Front (main thread)
    participant R as SignFlowRunner
    participant W as Worker thread
    participant O as SignOrchestrator (SAGA)
    participant D as Glib::Dispatcher (main thread)

    UI->>R: start(request, progress, done)
    R->>W: std::thread(run, stop_token)
    activate W
    W->>O: run(request, progress, stop)
    loop cada etapa (C1..C6)
        O->>O: throw_if_stopped(stop)
        O-->>W: progress(ProgressEvent)  [worker thread]
        W-->>D: buffer.push + dispatcher.emit()
        D-->>UI: slot drena buffer → ProgressView setters [main thread]
    end
    O-->>W: expected<Result, StepError>
    W-->>R: done(result)  [worker thread]
    R-->>D: dispatcher.emit() (conclusão)
    D-->>UI: atualiza tela de resultado (G7) [main thread]
    deactivate W
    Note over UI,R: Cancelar → R.cancel() → stop_source.request_stop()<br/>Destrutor de R → request_stop + join (rápido)
```

- **Worker thread:** executa `run()` inteira. A SAGA é **síncrona** dentro da
  thread — sem corrotinas, sem callbacks aninhados (legível, fácil de testar).
- **Marshalling:** todo `ProgressEvent` e o `done` cruzam para o main thread via
  `Glib::Dispatcher` (a Front faz; o Mid só chama o callback). **Zero** acesso a
  widget na worker thread.
- **Lifetime:** o `SignFlowRunner` (dono da thread e do `stop_source`) é membro da
  Front; seu destrutor (cancel+join) roda **antes** de a `ProgressView`/Dispatcher
  serem destruídos → sem callback órfão.
- **Reentrância:** `start()` recusa se já há fluxo ativo (um documento por vez no
  1.0; o lote I2 é pós-1.0).

---

## 8. Conformidade arquitetural (ADR-001)

| Regra | Como I1 cumpre |
|:---|:---|
| Mid sem gtkmm | `src/app/` só inclui `<std…>`, `core/…`, `shared/…`, `platform/ILogger` (interface). Nenhum `#include <gtkmm…>`. |
| Fluxo de dependência | Mid → Back (interfaces) + Shared. Mid **não** depende de Front. Mid depende de `platform::ILogger` (mecanismo) — aceitável, é a única dependência de plataforma e via interface. |
| Domínio no Back | `FlowState`, `StepError`, `TransactionContext`, `can_transition`, `is_retryable` ficam no Back. O Mid só **orquestra**. |
| Sem ciclo | `flow_state_machine.h` (Back) não inclui nada do Mid. `SecureString` no Shared. |
| Inversão de dependência | I1 recebe `IBirdIdGateway&`/`ICessGateway&`/`ISecretStore&`/`IClock&` — testável com os fakes de F4b. |

> **Ponto de atenção (débito a registrar):** o I1 depender de
> `bids::platform::ILogger` cria um *link* Mid→Foundation. É a **única** e é por
> **interface** (não por implementação). Alternativa pura seria mover a interface
> `ILogger` para o Shared/Back. **Recomendação:** aceitar como está no 1.0
> (pragmático; `ILogger` é efetivamente uma porta), e a auditoria AUD5/AUD-DEPS
> decide se vale mover a interface para o Back. Não é one-way door.

---

## 9. Decisões técnicas tomadas (resumo)

1. **Autoridade canônica de transição/retry no Back** (`flow_state_machine.h`) —
   resolve Q5(a); testes e I1 consomem a mesma fonte.
2. **Transição nova `Idle → PreparingTransaction`** para sessão reaproveitada
   (ADR-008/G8).
3. **Compensação SAGA passiva** para C1/C2/C5/C8 (deixar o TCN expirar; não há
   delete no contrato do CESS) + **revoke condicional** da auth + **guard de
   idempotência** no join (C5).
4. **Cancelamento como `StepError`→`Error`** (sem `FlowState::Cancelled` — two-way
   door).
5. **Retry só no polling de C3** (negócio) + transporte já coberto por F2b; POSTs
   sem retry automático.
6. **Zeragem por RAII em escopo local de `run()`** — cobre erro/cancelamento/unwinding.
7. **SAGA síncrona em worker thread** + `SignFlowRunner` RAII (cancel+join);
   marshalling de progresso fica na Front.
8. **`ISignOrchestrator` (porta)** para a UI poder usar test double do orquestrador
   inteiro.

---

## 10. Decisões de ALTO VALOR — RESOLVIDAS pelo líder supremo (petrus, 2026-06-14)

> **RESOLUÇÃO (petrus via AskUserQuestion, 2026-06-14):**
> - **10.1 (S5(d) CWE-22) → opção (C) Híbrido / "Evoluir a API + defesa no Back":** `download_document` passa a receber `(tcn, doc_id, base_dir_confiável, filename_não_confiável)`; contenção fail-secure no Back **e** o I1 valida/resolve a base 1× (defense-in-depth). Ajustar `ICessGateway` + `cess_gateway.cpp` (C6) + testes. É a fatia **F8**.
> - **10.2 (Timeout total) → 5 minutos** (`OrchestratorConfig.total_deadline = 5min`). Fatia **F11**.
> - **10.3 (Polling) → default técnico** (delegado ao arquiteto): backoff exponencial 0.5→8 s, teto ~10 tentativas (~30 s), limitado pelo deadline global.
>
> As subseções abaixo são o registro da análise que fundamentou cada decisão.

### 10.1 — S5(d): gap CWE-22 (symlink no diretório-pai) — **ONE-WAY DOOR**

O C6 protege path-traversal em 3 camadas, mas **não** cobre symlink no diretório
**pai** do destino sem uma base de confiança externa. O I1 monta o `dest_path`
(pasta do usuário + `original_file_name` vindo do CESS — input não-confiável).

| Opção | Prós | Contras |
|:---|:---|:---|
| **(A) Evoluir a interface** `download_document(tcn, doc_id, base_dir_confiável, filename_não_confiável)` | Contenção CWE-22 **na borda do Back**, fail-secure por construção; o filename do CESS é validado **dentro** da base canônica; lugar canônico da regra | Mexe em `ICessGateway` (contrato testado) + `cess_gateway.cpp` + testes C6. **One-way door** no contrato. |
| **(B) Manter + I1 sanitiza** | Não toca a interface | Garantia de segurança **dividida** em duas camadas (Mid resolve base + Back valida); regra dispersa; mais fácil esquecer |
| **(C) Híbrido (RECOMENDADO)** | Fecha na **fonte** (Back) **e** o I1 resolve/valida a base de confiança 1× (realpath da pasta do usuário, recusa se symlink); regra concentrada na borda; churn de contrato é **barato AGORA** porque o I1 ainda não existe e é o **único** caller | Combina o trabalho de (A); ainda assim pequeno |

**Recomendação do arquiteto: (C) Híbrido.** Motivo: a borda do Back é o lugar
correto para contenção CWE-22 (fail-secure por construção), e o custo de evoluir
o contrato é mínimo **neste momento exato** (I1 é o único consumidor e ainda não
foi escrito — depois fica caro). Espelha o princípio do projeto de validar na
borda (S5). Impacto: re-trabalho pequeno em C6 + seus testes (já existem,
ajustam-se), e a assinatura de `SignFlowRequest.destination_dir` (§3.2) já está
preparada para isso.

> **Bloqueia:** a forma final de `SignFlowRequest` (campo `destination_path` vs
> `destination_dir`) e a fatia de implementação **F8/F9** do plano (§11).

### 10.2 — Timeout TOTAL do fluxo (impacto de UX)

Tempo máximo que o usuário espera antes de o app desistir e oferecer "tentar de
novo".

| Opção | Descrição | Trade-off |
|:---|:---|:---|
| **Sem teto global** | Só timeouts por-etapa (F2) + teto de polling | Simples; usuário no controle (Cancelar). Risco: CESS que aceita conexão mas nunca responde no corpo prende até o read-timeout da etapa |
| **5 min** | Watchdog global (login fora — push/QR tem TTL próprio) | Folgado p/ 50 MiB mesmo remoto; desiste de travas em tempo razoável |
| **10 min** | Idem, margem extra p/ link lento | Mais tolerante; demora mais a desistir de um fluxo travado |

**Recomendação do arquiteto: 5 min (`total_deadline`).** Cobre upload de 50 MiB +
preparação + assinatura com folga em homologação remota; protege contra travas
patológicas; o usuário ainda pode cancelar antes. Já modelado como
`OrchestratorConfig.total_deadline` (§3.4), configurável.

### 10.3 — Parâmetros do polling do `prepared_hash` (pode ser decisão técnica)

| Opção | Descrição |
|:---|:---|
| **Backoff exp. ~30s** (RECOMENDADO) | 0.5/1/2/4/8 s (jitter), teto 10 tentativas ou deadline |
| **Fixo 2s / 60s** | Previsível; martela mais o CESS |
| **"Decida como técnico"** | Eu fixo os defaults da §5.2 e documento como decisão técnica |

**Recomendação:** se o líder marcar "decida como técnico", adoto o **backoff
exponencial ~30s** da §5.2 (já é o default proposto), limitado pelo deadline
global (10.2). Sem trade-off de produto relevante — o pior caso é limitado pelo
teto global de qualquer forma.

---

## 11. Plano de implementação em fatias testáveis (TDD) — para o backend-engineer

> Ordem topológica; cada fatia é red→green→refactor, **sem rede** (fakes F4b).
> Pré-condição global: §10.1 decidida (afeta F8/F9). F1–F7 **não** dependem dela.

| Fatia | O que | Teste primeiro (exemplos) | Depende de |
|:---|:---|:---|:---|
| **F1** | `flow_state_machine.h` no Back: `can_transition`, `next_on_success`, `is_terminal`, `is_retryable` (Q5(a)) | migrar `domain_models_test.cpp` p/ chamar as funções canônicas; happy-path legal, pulos ilegais, terminais, `Idle→PreparingTransaction` nova, retry só Transient/NetworkUnavailable | flow_state.h |
| **F2** | Contratos de entrada/eventos: `SignFlowRequest`, `ProgressEvent`, `SignFlowResult`, `OrchestratorConfig` (move-only, sem segredo em evento) | static_asserts de move-only/não-copiável; `ProgressEvent` sem `SecureString` | F1 |
| **F3** | `ISignOrchestrator` + esqueleto `SignOrchestrator` (ctor com injeção; `run` só faz Idle→Error com "não implementado") | constrói com fakes (F4b); `run` devolve StepError placeholder | F2, F4b |
| **F4** | Etapa **auth** (variante ReusableSession **e** PasswordLogin) + emit de progresso + checa `can_transition` | sessão reusada **não** chama pwd_authorize; PasswordLogin chama; falha → Error + (sem revoke se reusada) | F3, fake bird/secret |
| **F5** | Etapa **C1 create + C2 upload**; transições e abort | TCN preenchido no contexto; upload eot; falha de upload → compensação passiva (descarta TCN) | F4, fake cess |
| **F6** | Etapa **C3 polling** do prepared_hash com `IClock` fake (sem dormir) | PENDING→PENDING→pronto pega o hash; estoura max_attempts→Error; cancelamento entre tentativas | F5, fake clock |
| **F7** | Etapa **C4 sign + C5 join com guard de idempotência** (§2.3) | C4 preenche raw_signature (SecureString); C5 sucesso; **C5 falha transiente após C4 OK → re-tenta reusando raw_signature**; já-SIGNED → pula join | F6, fake bird/cess |
| **F8** | Etapa **C6 download** + **forma final do destino** | salva no destino; **conforme §10.1** (base confiável + filename validado); falha após abrir → remove parcial | F7, **§10.1 decidida** |
| **F9** | **Compensação reversa completa** + **revoke condicional** + **zeragem RAII** ponta-a-ponta | falha em cada etapa dispara compensação correta; token reusado não é revogado; secrets zerados em todo caminho de saída (incl. exceção) | F4–F8 |
| **F10** | **Cancelamento cooperativo** ponta-a-ponta + `SignFlowRunner` (cancel+join RAII) | stop_token sinalizado em cada etapa → Error + compensação + zeragem; destrutor do runner faz join | F9 |
| **F11** | **`total_deadline`** (watchdog global — §10.2) com IClock fake | deadline estourado → Error "tempo excedido" + compensação | F10, §10.2 decidida |

> **T0 (no TODO)** = a suíte de testes do I1/SAGA; estas fatias **são** o TDD que
> compõe T0 (cavalga shift-left, não é teste posterior). **S5** consome §10.1.
> **Q5(a)** é fechado por **F1**.

### 11.1 Riscos top-3 + mitigação

1. **Anomalia 201 do CESS / status PENDING ambíguo** (contrato a confirmar em
   homologação, T1). *Mitigação:* polling tolera 2xx (já no gateway); `status`
   numérico do corpo classificado defensivamente; T1 confirma.
2. **Resposta de join perdida (at-least-once)** → join "falha" mas servidor
   assinou. *Mitigação:* guard de idempotência via GET (§2.3) — effectively-once.
3. **Lifetime de lifetime/expiração do TCN** durante polling longo. *Mitigação:*
   deadline global (§10.2) < lifetime típico (24h) com folga enorme; nunca
   esbarra. Documentar em D1.

---

## 12. Anti-patterns evitados (registro de auditoria)

- **Distributed monolith / over-engineering:** I1 é um orquestrador **in-process**
  síncrono — sem broker, sem fila, sem estado externo. Adequado a um app desktop
  de 1 documento por vez. Não há "escala futura" hipotética sendo resolvida.
- **God object:** I1 só **orquestra**; toda I/O é nos gateways (Back/Foundation),
  toda regra de transição/retry no Back. O Mid é fino.
- **Fonte paralela de verdade (drift):** Q5(a) elimina a tabela duplicada
  teste↔produto.
- **Premature abstraction:** `ISignOrchestrator` existe por razão concreta
  (test double p/ a UI + ADR-001), não "por via das dúvidas".
- **Secret leak:** zeragem RAII em todo caminho de saída; nenhum segredo em
  evento/log.
