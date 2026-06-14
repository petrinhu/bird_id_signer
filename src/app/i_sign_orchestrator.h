// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// F3 — Porta do orquestrador I1 (Mid / src/app/, ADR-001/004/005).
//
// ISignOrchestrator é a porta da SAGA (inversão de dependência): a UI depende
// DISTO, não da classe concreta — permite test double do orquestrador inteiro
// p/ a UI e mantém ADR-001. Síncrono do ponto de vista da função: quem cria a
// worker thread é a UI (via SignFlowRunner, F10/§3.5). Aqui o contrato é só
// "execute a SAGA".
//
// ADR-001: este header só inclui <std...>, app/... e core/... — sem gtkmm.

#include <chrono>
#include <expected>
#include <stop_token>

#include "app/sign_flow_events.h"
#include "app/sign_flow_request.h"
#include "core/models/flow_state.h"  // StepError

namespace bids::app {

class ISignOrchestrator {
public:
    virtual ~ISignOrchestrator() = default;

    // Executa a SAGA inteira de forma SÍNCRONA na thread chamadora. A UI chama
    // isto DENTRO de uma std::thread (ADR-004). `progress` é invocado na MESMA
    // thread a cada transição/poll. `stop` permite cancelamento cooperativo (§4).
    // Retorna o resultado ou o StepError da etapa que abortou — o estado terminal
    // (Done/Error) é refletido no último ProgressEvent emitido.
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

// Configuração de resiliência/timeout (defaults da §5/§10, decisões do líder
// supremo 2026-06-14). Injetável p/ testes (um teste usa intervalos ~0 para não
// dormir).
struct OrchestratorConfig {
    int poll_max_attempts{10};                          // §10.3: ~30 s acumulados
    std::chrono::milliseconds poll_initial_delay{500};  // §10.3: backoff 0.5→8 s
    std::chrono::milliseconds poll_max_delay{8000};     // §10.3: satura o backoff
    std::chrono::milliseconds total_deadline{std::chrono::minutes{5}};  // §10.2: 5 min
};

}  // namespace bids::app
