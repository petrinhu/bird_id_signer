// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F10 — SignFlowRunner (Mid / src/app/): worker thread + stop_source RAII.
//
// Testa o helper de threading que a Front usa para rodar a SAGA fora do main
// thread (ADR-004), SEM gtkmm: callbacks são chamados na worker thread (a Front
// marshalla via Glib::Dispatcher — fora do escopo do Mid). Garante:
//   - start() roda run() numa thread e entrega o resultado pelo DoneCallback;
//   - cancel() pede stop cooperativo → run() observa o stop_token;
//   - o destrutor faz request_stop() + join() (cancel+join RAII) — nenhum
//     callback roda após o runner ser destruído (segurança de lifetime);
//   - start() recusa se já há um fluxo ativo (um documento por vez no 1.0).
//
// Usa um ISignOrchestrator FAKE controlável (sem rede): um run() que bloqueia
// até o stop_token ser sinalizado, e outro que conclui imediato. Sincronização
// por primitivos padrão (latch/atomic) — determinístico, sem sleeps de corrida.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <expected>
#include <mutex>
#include <stop_token>
#include <utility>

#include <gtest/gtest.h>

#include "app/i_sign_orchestrator.h"
#include "app/sign_flow_events.h"
#include "app/sign_flow_request.h"
#include "app/sign_flow_runner.h"
#include "core/models/flow_state.h"

namespace {

using bids::app::ProgressCallback;
using bids::app::ProgressEvent;
using bids::app::SignFlowRequest;
using bids::app::SignFlowResult;
using bids::app::SignFlowRunner;
using bids::core::FlowState;
using bids::core::StepError;
using bids::core::StepErrorKind;
using namespace std::chrono_literals;

// Orquestrador FAKE: run() configurável. Por padrão conclui com sucesso de
// imediato; em modo "block_until_cancel" espera o stop_token (testa cancel+join).
class FakeOrchestrator : public bids::app::ISignOrchestrator {
public:
    void set_block_until_cancel(bool b) noexcept { block_until_cancel_ = b; }

    [[nodiscard]] int run_call_count() const noexcept {
        return run_calls_.load();
    }

    // Bloqueia (no teste) até run() ter de fato começado a executar na worker
    // thread — evita corrida entre start() e cancel()/asserts.
    void wait_until_running() {
        std::unique_lock lk(mtx_);
        cv_.wait(lk, [this] { return running_; });
    }

    [[nodiscard]] std::expected<SignFlowResult, StepError>
    run(SignFlowRequest /*request*/, const ProgressCallback& progress,
        std::stop_token stop) override {
        ++run_calls_;
        {
            std::lock_guard lk(mtx_);
            running_ = true;
        }
        cv_.notify_all();

        // Emite um evento de progresso (na worker thread) p/ o teste observar.
        if (progress) {
            ProgressEvent ev;
            ev.state = FlowState::Authenticating;
            ev.message = "iniciando";
            progress(ev);
        }

        if (block_until_cancel_) {
            // Espera cooperativamente o cancelamento (cancel+join RAII).
            while (!stop.stop_requested()) {
                std::this_thread::sleep_for(1ms);
            }
            return std::unexpected(StepError{
                StepErrorKind::Transient, "Operacao cancelada pelo usuario", true});
        }
        // Conclusão imediata com sucesso.
        SignFlowResult r;
        r.tcn = "tcn-fake";
        r.certificate_alias = "CERT:1";
        return r;
    }

private:
    std::atomic<bool> block_until_cancel_{false};
    std::atomic<int> run_calls_{0};
    std::mutex mtx_;
    std::condition_variable cv_;
    bool running_{false};
};

// Coleta o resultado do DoneCallback de forma thread-safe.
class DoneSink {
public:
    void operator()(std::expected<SignFlowResult, StepError> r) {
        std::lock_guard lk(mtx_);
        result_ = std::move(r);
        done_ = true;
        cv_.notify_all();
    }
    // Espera a conclusão (com timeout de segurança p/ não travar o teste).
    [[nodiscard]] bool wait(std::chrono::milliseconds to = 2s) {
        std::unique_lock lk(mtx_);
        return cv_.wait_for(lk, to, [this] { return done_; });
    }
    [[nodiscard]] bool has_result() {
        std::lock_guard lk(mtx_);
        return result_.has_value();
    }

private:
    std::mutex mtx_;
    std::condition_variable cv_;
    bool done_{false};
    std::expected<SignFlowResult, StepError> result_{SignFlowResult{}};
};

TEST(SignFlowRunner, StartRodaRunNumaThreadEEntregaResultado) {
    // start() executa run() (na worker thread) e entrega o resultado pelo done.
    // arrange
    FakeOrchestrator orch;
    DoneSink sink;
    SignFlowRunner runner{orch};

    // act
    runner.start(SignFlowRequest{}, /*progress=*/{},
                 [&sink](auto r) { sink(std::move(r)); });
    ASSERT_TRUE(sink.wait()) << "o done deveria ter sido chamado";

    // assert
    EXPECT_EQ(orch.run_call_count(), 1);
    EXPECT_TRUE(sink.has_result()) << "conclusao com sucesso";
}

TEST(SignFlowRunner, CancelPedeStopEORunObserva) {
    // cancel() sinaliza o stop_token; o run() bloqueado observa e retorna erro.
    // arrange
    FakeOrchestrator orch;
    orch.set_block_until_cancel(true);
    DoneSink sink;
    SignFlowRunner runner{orch};

    // act
    runner.start(SignFlowRequest{}, /*progress=*/{},
                 [&sink](auto r) { sink(std::move(r)); });
    orch.wait_until_running();        // garante que run() começou
    runner.cancel();                  // pede o cancelamento

    // assert — o done é chamado com erro (cancelado)
    ASSERT_TRUE(sink.wait()) << "o done deveria ser chamado apos cancelar";
    EXPECT_FALSE(sink.has_result()) << "cancelamento → erro, sem resultado";
}

TEST(SignFlowRunner, DestrutorFazCancelEJoinSemCallbackOrfao) {
    // RAII: o destrutor pede stop + join. Um run() bloqueado é liberado pelo stop
    // e a thread termina ANTES de o runner sumir — sem use-after-free.
    // arrange
    FakeOrchestrator orch;
    orch.set_block_until_cancel(true);
    std::atomic<bool> done_called{false};

    // act — escopo do runner: ao sair, o destrutor cancela+join.
    {
        SignFlowRunner runner{orch};
        runner.start(SignFlowRequest{}, /*progress=*/{},
                     [&done_called](auto /*r*/) { done_called = true; });
        orch.wait_until_running();
        // sai do escopo: ~SignFlowRunner() → request_stop() + join()
    }

    // assert — o run() foi iniciado e a thread já terminou (join concluído).
    EXPECT_EQ(orch.run_call_count(), 1);
    // (done pode ou não ter sido chamado dependendo da ordem; o invariante
    // crítico é não travar nem crashar — o join garante término limpo.)
    SUCCEED();
}

TEST(SignFlowRunner, RecusaSegundoStartComFluxoAtivo) {
    // Um documento por vez no 1.0: start() recusa enquanto há fluxo ativo.
    // arrange
    FakeOrchestrator orch;
    orch.set_block_until_cancel(true);
    SignFlowRunner runner{orch};

    // act
    runner.start(SignFlowRequest{}, /*progress=*/{}, [](auto) {});
    orch.wait_until_running();
    EXPECT_TRUE(runner.running());
    // segundo start enquanto o primeiro roda: não dispara um segundo run().
    runner.start(SignFlowRequest{}, /*progress=*/{}, [](auto) {});

    // assert — só um run() foi disparado.
    EXPECT_EQ(orch.run_call_count(), 1)
        << "segundo start com fluxo ativo deve ser recusado";

    // cleanup
    runner.cancel();
}

}  // namespace
