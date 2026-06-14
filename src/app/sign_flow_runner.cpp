// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F10 — SignFlowRunner: worker thread + stop_source RAII. Ver sign_flow_runner.h.

#include "app/sign_flow_runner.h"

#include <utility>

namespace bids::app {

SignFlowRunner::SignFlowRunner(ISignOrchestrator& orch) noexcept : orch_(orch) {}

SignFlowRunner::~SignFlowRunner() {
    // Cancel+join no destrutor (§7): nenhum callback roda após o runner sumir.
    stop_and_join();
}

bool SignFlowRunner::running() const noexcept {
    return running_.load(std::memory_order_acquire);
}

void SignFlowRunner::cancel() noexcept {
    // Sinaliza o cancelamento cooperativo; não espera (o join fica no destrutor /
    // próximo start). request_stop é seguro mesmo sem fluxo ativo (no-op).
    stop_source_.request_stop();
}

void SignFlowRunner::stop_and_join() noexcept {
    stop_source_.request_stop();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void SignFlowRunner::start(SignFlowRequest request, ProgressCallback progress,
                           DoneCallback done) {
    // Um documento por vez no 1.0: recusa se já há um fluxo ativo. Checa tanto a
    // flag (fluxo rodando) quanto uma thread ainda joinable que não foi colhida.
    if (running_.load(std::memory_order_acquire) || worker_.joinable()) {
        return;  // no-op: recusa o segundo start
    }

    // Renova o stop_source para esta execução (um start anterior pode tê-lo
    // sinalizado). Garante um token "fresco" não-cancelado.
    stop_source_ = std::stop_source{};
    running_.store(true, std::memory_order_release);

    auto token = stop_source_.get_token();
    worker_ = std::thread(
        [this, req = std::move(request), prog = std::move(progress),
         dn = std::move(done), token]() mutable {
            // run() é SÍNCRONA dentro desta thread (§7). progress é chamado por
            // ela na própria worker thread; o done abaixo, idem — a Front
            // marshalla ambos para o main thread (ADR-004).
            auto result = orch_.run(std::move(req), prog, token);
            // Marca não-rodando ANTES do done para que um running() observado de
            // dentro do done (ou logo após) reflita o término.
            running_.store(false, std::memory_order_release);
            if (dn) {
                dn(std::move(result));
            }
        });
}

}  // namespace bids::app
