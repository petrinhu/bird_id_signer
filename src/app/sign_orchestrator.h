// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// F3/F4 — Orquestrador concreto da SAGA de assinatura (Mid / src/app/).
//
// Implementa ISignOrchestrator. Recebe as PORTAS por referência (injeção de
// dependência — ADR-001): testável sem rede/relógio/keyring (F4b). NÃO inclui
// gtkmm. NÃO possui as portas (não-owning refs); o tempo de vida é garantido por
// quem a constrói (a composição-raiz em main.cpp / MainWindow).
//
// A SAGA é síncrona dentro da thread chamadora (§7): sem corrotinas, sem
// callbacks aninhados — legível e fácil de testar. Cada etapa é uma função
// privada que retorna std::expected<void, StepError> (ADR-005) e escreve seu
// resultado no estado local de run(). Toda zeragem de segredo é por RAII em
// escopo local de run() (§6): cobre sucesso, erro, cancelamento e unwinding.
//
// Esta entrega (bloco F1–F4) implementa: o esqueleto (F3) + a etapa de
// autenticação (F4). As etapas C1–C6, polling, join, download, compensação
// completa, cancelamento ponta-a-ponta e deadline vêm nas fatias F5–F11.

#include <expected>
#include <stop_token>
#include <string>
#include <string_view>

#include "app/i_sign_orchestrator.h"
#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_cess_gateway.h"
#include "core/interfaces/i_clock.h"         // p/ deadline/backoff testáveis
#include "core/interfaces/i_secret_store.h"  // revoke/keyring (compensação)
#include "core/models/flow_state.h"
#include "shared/secure_string.h"

namespace bids::platform {
class ILogger;
}

namespace bids::app {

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
    // Estado da sessão resolvido pela etapa de auth (F4). Move-only: carrega o
    // access_token (SecureString — ADR-006). A flag controla o revoke
    // CONDICIONAL da compensação (§2.2): só se o token foi criado NESTE fluxo e
    // a sessão não for reaproveitada é que se revoga. Reaproveitado (G8) → NÃO
    // revoga (pertence ao usuário — ADR-008).
    struct SessionState {
        bids::shared::SecureString access_token;  // bearer da sessão (ADR-006)
        std::string authorization;  // header VCSchema p/ o CESS (de A2/A3)
        std::string provider;
        bool created_this_flow{false};  // true ⇒ candidato a revoke na compensação

        SessionState() = default;
        SessionState(SessionState&&) noexcept = default;
        SessionState& operator=(SessionState&&) noexcept = default;
        SessionState(const SessionState&) = delete;
        SessionState& operator=(const SessionState&) = delete;
    };

    // Etapa 2 da SAGA (F4): resolve a sessão. Reusa ReusableSession (sem chamar
    // pwd_authorize) OU autentica via PasswordLogin (pwd_authorize). Em sucesso,
    // emite Authenticating→PreparingTransaction (ou Idle→PreparingTransaction se
    // reusada) e devolve o SessionState. Em falha, devolve StepError (o chamador
    // transita p/ Error).
    [[nodiscard]] std::expected<SessionState, bids::core::StepError>
    authenticate(SignFlowRequest& request,
                 bids::core::FlowState& current,
                 const ProgressCallback& progress,
                 const std::stop_token& stop);

    // Emite um ProgressEvent para `target`, validando a transição contra a
    // autoridade canônica (can_transition — Q5(a)). Programação defensiva: uma
    // transição ilegal é bug de orquestração, não erro de negócio — registra no
    // log e NÃO emite (mantém `current` íntegro). Atualiza `current` ao emitir.
    void emit(bids::core::FlowState& current,
              bids::core::FlowState target,
              double fraction,
              std::string message,
              const ProgressCallback& progress,
              int poll_attempt = 0) const;

    // Ponto de checagem de cancelamento cooperativo (§4). true ⇒ stop pedido.
    [[nodiscard]] static bool is_cancelled(const std::stop_token& stop) noexcept;

    bids::core::IBirdIdGateway& bird_;
    // Injetados pelo contrato do construtor (§3.4) e consumidos nas fatias
    // seguintes do I1, ainda não escritas neste bloco (F1–F4):
    //   cess_    → C1–C6 (create/upload/get/join/download) — F5–F8.
    //   secrets_ → persistência do token + revoke condicional no keyring — F9.
    //   clock_   → backoff do polling (F6) + deadline global (F11).
    // [[maybe_unused]] declara essa intenção e mantém o build/linter limpos sem
    // referência morta artificial (preferível a // NOLINT — é semântico/portável).
    [[maybe_unused]] bids::core::ICessGateway& cess_;
    [[maybe_unused]] bids::core::ISecretStore& secrets_;
    [[maybe_unused]] bids::core::IClock& clock_;
    bids::platform::ILogger& logger_;
    OrchestratorConfig config_;
};

}  // namespace bids::app
