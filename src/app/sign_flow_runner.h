// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// F10 — SignFlowRunner (Mid / src/app/, ADR-001/004).
//
// Encapsula a worker thread + stop_source que a Front usa para rodar a SAGA do
// I1 fora do main thread (ADR-004), SEM gtkmm. A SAGA (ISignOrchestrator::run) é
// síncrona dentro da thread; este runner só cuida do CICLO DE VIDA da thread e do
// cancelamento cooperativo.
//
// RAII: o destrutor pede stop (request_stop) e faz join — cancel+join rápido (o
// stop_token está ligado ao libcurl nos gateways, então uma transfer em curso
// aborta em vez de esperar timeout). O join no destrutor garante que NENHUM
// callback roda após a Front (dona do runner) ser destruída — evita
// use-after-free no Glib::Dispatcher (segurança de lifetime — §7).
//
// Move-only. NÃO inclui gtkmm: os callbacks (progress/done) são chamados NA
// WORKER THREAD; a Front marshalla para o main thread via Glib::Dispatcher (§3.6).
//
// Reentrância: start() recusa se já há um fluxo ativo (um documento por vez no
// 1.0; o lote I2 é pós-1.0).

#include <atomic>
#include <expected>
#include <functional>
#include <stop_token>
#include <thread>

#include "app/i_sign_orchestrator.h"
#include "app/sign_flow_events.h"
#include "app/sign_flow_request.h"
#include "core/models/flow_state.h"  // StepError

namespace bids::app {

class SignFlowRunner {
public:
    // Chamado NA WORKER THREAD com o resultado da SAGA (sucesso ou StepError). A
    // Front marshalla para o main thread (ADR-004).
    using DoneCallback =
        std::function<void(std::expected<SignFlowResult, bids::core::StepError>)>;

    explicit SignFlowRunner(ISignOrchestrator& orch) noexcept;
    ~SignFlowRunner();  // request_stop() + join() (cancel+join RAII)

    SignFlowRunner(SignFlowRunner&&) = delete;
    SignFlowRunner& operator=(SignFlowRunner&&) = delete;
    SignFlowRunner(const SignFlowRunner&) = delete;
    SignFlowRunner& operator=(const SignFlowRunner&) = delete;

    // Dispara a SAGA numa thread nova. progress/done são chamados NA WORKER
    // THREAD (a Front marshalla). Recusa (no-op) se já há um fluxo ativo —
    // um documento por vez no 1.0.
    void start(SignFlowRequest request, ProgressCallback progress,
               DoneCallback done);

    // Cancelamento cooperativo (botão Cancelar da ProgressView — G6). Sinaliza o
    // stop_token; a SAGA aborta no próximo ponto de checagem (§4). noexcept.
    void cancel() noexcept;

    // Há um fluxo em execução agora?
    [[nodiscard]] bool running() const noexcept;

private:
    // Encerra a thread atual: request_stop() + join() (se joinable). Idempotente.
    void stop_and_join() noexcept;

    ISignOrchestrator& orch_;
    std::stop_source stop_source_;
    std::thread worker_;
    std::atomic<bool> running_{false};
};

}  // namespace bids::app
