// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F3/F4 — SignOrchestrator (Mid / src/app/): esqueleto + etapa de autenticação.
//
// Testa a SAGA do I1 SEM REDE (test doubles de F4b + FakeClock + FakeLogger).
// Esta entrega cobre as fatias F1–F4 do design doc i1-orquestrador.md:
//   - F3: construção com injeção de dependências; OrchestratorConfig (defaults
//         da §5/§10, decisões do líder 2026-06-14); run() executável.
//   - F4: etapa de autenticação (variantes ReusableSession E PasswordLogin):
//         * ReusableSession (G8/ADR-008) → NÃO chama pwd_authorize; pula direto
//           a PreparingTransaction (transição Idle→PreparingTransaction, §1.3);
//           NÃO revoga (token pertence ao usuário).
//         * PasswordLogin → emite Authenticating, chama pwd_authorize com o
//           request correto (cpf/scope/otp/secret), depois PreparingTransaction.
//         * falha de auth → FlowState::Error + StepError; sem revoke.
//         * cancelamento antes de autenticar → Error.
//
// As etapas pós-auth (C1+) ainda não existem nesta fatia: após a auth ter
// sucesso e transitar a PreparingTransaction, run() devolve um StepError
// "etapa nao implementada" (placeholder de F3) — o que permite observar que a
// AUTH ocorreu corretamente sem ter o fluxo inteiro pronto.

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <stop_token>
#include <string>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "app/i_sign_orchestrator.h"
#include "app/sign_flow_events.h"
#include "app/sign_flow_request.h"
#include "app/sign_orchestrator.h"
#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_cess_gateway.h"
#include "core/models/flow_state.h"
#include "platform/test_doubles/fake_bird_id_gateway.h"
#include "platform/test_doubles/fake_cess_gateway.h"
#include "platform/test_doubles/fake_clock.h"
#include "platform/test_doubles/fake_logger.h"
#include "platform/test_doubles/fake_secret_store.h"
#include "shared/secure_string.h"

namespace {

using bids::app::OrchestratorConfig;
using bids::app::PasswordLogin;
using bids::app::ProgressEvent;
using bids::app::ReusableSession;
using bids::app::SignFlowRequest;
using bids::app::SignOrchestrator;
using bids::core::ApiError;
using bids::core::DocumentType;
using bids::core::FlowState;
using bids::core::PwdAuthorizeResponse;
using bids::core::StepErrorKind;
using bids::platform::test_doubles::FakeBirdIdGateway;
using bids::platform::test_doubles::FakeCessGateway;
using bids::platform::test_doubles::FakeClock;
using bids::platform::test_doubles::FakeLogger;
using bids::platform::test_doubles::FakeSecretStore;
using bids::shared::SecureString;

using namespace std::chrono_literals;
using ::testing::Not;

// ---------------------------------------------------------------------------
// Fixture: monta o orquestrador com todos os fakes e coleta os ProgressEvent.
// ---------------------------------------------------------------------------
class SignOrchestratorTest : public ::testing::Test {
protected:
    FakeBirdIdGateway bird_;
    FakeCessGateway   cess_;
    FakeSecretStore   secrets_;
    FakeClock         clock_;
    FakeLogger        logger_;

    std::vector<ProgressEvent> events_;

    // Callback de progresso: coleta os eventos emitidos (na "worker thread", que
    // no teste é a própria thread chamadora).
    bids::app::ProgressCallback collector() {
        return [this](const ProgressEvent& e) { events_.push_back(e); };
    }

    // Estados emitidos, na ordem.
    [[nodiscard]] std::vector<FlowState> emitted_states() const {
        std::vector<FlowState> out;
        out.reserve(events_.size());
        for (const auto& e : events_) {
            out.push_back(e.state);
        }
        return out;
    }

    [[nodiscard]] bool emitted(FlowState s) const {
        for (const auto& e : events_) {
            if (e.state == s) return true;
        }
        return false;
    }

    [[nodiscard]] FlowState last_state() const {
        return events_.empty() ? FlowState::Idle : events_.back().state;
    }

    // Config com delays ~0 (não dormir em teste).
    static OrchestratorConfig fast_config() {
        OrchestratorConfig cfg;
        cfg.poll_initial_delay = 0ms;
        cfg.poll_max_delay = 0ms;
        cfg.poll_max_attempts = 3;
        cfg.total_deadline = 0ms;  // sem teto global no teste
        return cfg;
    }

    SignOrchestrator make() {
        return SignOrchestrator{bird_, cess_, secrets_, clock_, logger_, fast_config()};
    }

    // Helper: monta uma request com ReusableSession válida.
    static SignFlowRequest request_with_reusable_session() {
        ReusableSession sess;
        sess.access_token = SecureString{std::string_view{"token-de-sessao-valido"}};
        sess.authorization = "VCSchema c29tZS1zY2hlbWE=";
        sess.provider = "SOLUTIHOM";
        SignFlowRequest req;
        req.session = std::move(sess);
        req.document.path = std::filesystem::path{"/home/petrus/contrato.pdf"};
        req.document.type = DocumentType::PdfSignature;
        req.certificate_alias = "CERT:12345678900";
        req.destination_dir = std::filesystem::path{"/home/petrus/Assinados"};
        return req;
    }

    // Helper: monta uma request com PasswordLogin (CPF+OTP).
    static SignFlowRequest request_with_password_login() {
        PasswordLogin login;
        login.client_id = "app-id";
        login.client_secret = SecureString{std::string_view{"app-secret"}};
        login.cpf = "12345678901";
        login.otp = SecureString{std::string_view{"123456"}};
        login.provider = "SOLUTIHOM";
        SignFlowRequest req;
        req.session = std::move(login);
        req.document.path = std::filesystem::path{"/home/petrus/contrato.pdf"};
        req.document.type = DocumentType::PdfSignature;
        req.certificate_alias = "CERT:12345678900";
        req.destination_dir = std::filesystem::path{"/home/petrus/Assinados"};
        return req;
    }
};

// ===========================================================================
// F3 — OrchestratorConfig (defaults da §5/§10, decisões do líder 2026-06-14)
// ===========================================================================

TEST(OrchestratorConfig, DefaultsRefletemAsDecisoesDoLider) {
    OrchestratorConfig cfg;
    // §10.3 — polling backoff 0.5→8 s, ~10 tentativas
    EXPECT_EQ(cfg.poll_max_attempts, 10);
    EXPECT_EQ(cfg.poll_initial_delay, 500ms);
    EXPECT_EQ(cfg.poll_max_delay, 8000ms);
    // §10.2 — timeout total = 5 minutos (decisão do líder supremo)
    EXPECT_EQ(cfg.total_deadline, 5min);
}

TEST(OrchestratorConfig, EhConfiguravelParaTestesSemDormir) {
    OrchestratorConfig cfg;
    cfg.poll_initial_delay = 0ms;
    cfg.poll_max_attempts = 3;
    cfg.total_deadline = 0ms;
    EXPECT_EQ(cfg.poll_initial_delay, 0ms);
    EXPECT_EQ(cfg.poll_max_attempts, 3);
    EXPECT_EQ(cfg.total_deadline, 0ms);
}

// ===========================================================================
// F3 — construção e contrato de run()
// ===========================================================================

TEST_F(SignOrchestratorTest, ConstroiComInjecaoDeDependencias) {
    // Smoke: a construção com as 5 portas + config não lança nem aborta.
    SignOrchestrator orch = make();
    (void)orch;
    SUCCEED();
}

TEST_F(SignOrchestratorTest, RunComStopJaPedidoAbortaCedoSemTocarGateways) {
    // Cancelamento antes de qualquer etapa: nenhum gateway é chamado; termina
    // em Error (cancelamento modelado como StepError→Error, §4).
    // arrange
    bird_.set_pwd_authorize_response([] {
        PwdAuthorizeResponse r;
        r.access_token = SecureString{std::string_view{"tk"}};
        r.expires_in = 3600;
        return r;
    }());
    SignOrchestrator orch = make();
    std::stop_source src;
    src.request_stop();  // já cancelado

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert — abortou, não autenticou, terminou em Error
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(bird_.pwd_authorize_call_count(), 0);
    EXPECT_EQ(last_state(), FlowState::Error);
}

// ===========================================================================
// F4 — autenticação: ReusableSession (G8 / ADR-008)
// ===========================================================================

TEST_F(SignOrchestratorTest, ReusableSessionNaoChamaPwdAuthorize) {
    // ADR-008/G8: sessão válida do keyring é reusada → NÃO autentica de novo.
    // arrange
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert — zero chamadas a pwd_authorize
    EXPECT_EQ(bird_.pwd_authorize_call_count(), 0);
    (void)result;  // o fluxo pós-auth ainda é placeholder (F5+)
}

TEST_F(SignOrchestratorTest, ReusableSessionPulaParaPreparingTransactionSemAuthenticating) {
    // Transição NOVA (§1.3): Idle → PreparingTransaction, sem passar por
    // Authenticating (a sessão já estava aberta).
    // arrange
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    (void)orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    EXPECT_FALSE(emitted(FlowState::Authenticating))
        << "sessao reusada NAO deve emitir Authenticating";
    EXPECT_TRUE(emitted(FlowState::PreparingTransaction))
        << "sessao reusada deve abrir direto em PreparingTransaction";
}

TEST_F(SignOrchestratorTest, ReusableSessionNuncaEhRevogada) {
    // §2.2 / §6: token reaproveitado pertence ao usuário (G8) → NÃO revoga,
    // mesmo se o fluxo falhar adiante.
    // arrange
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    (void)orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    EXPECT_EQ(cess_.revoke_session_call_count(), 0)
        << "sessao reusada nunca deve ser revogada (ADR-008)";
}

// ===========================================================================
// F4 — autenticação: PasswordLogin (CPF+OTP via pwd_authorize)
// ===========================================================================

TEST_F(SignOrchestratorTest, PasswordLoginChamaPwdAuthorizeUmaVez) {
    // arrange
    bird_.set_pwd_authorize_response([] {
        PwdAuthorizeResponse r;
        r.access_token = SecureString{std::string_view{"token-novo-deste-fluxo"}};
        r.expires_in = 259200;
        r.provider = "SOLUTIHOM";
        r.authorization = "VCSchema c29tZS1zY2hlbWE=";
        return r;
    }());
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    (void)orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    EXPECT_EQ(bird_.pwd_authorize_call_count(), 1);
}

TEST_F(SignOrchestratorTest, PasswordLoginMontaRequestComCpfScopeSessionEOtp) {
    // O request enviado ao Bird-ID deve ter os campos corretos: CPF, scope
    // reutilizável (ADR-008), e os segredos presentes (otp + client_secret).
    // arrange
    bird_.set_pwd_authorize_response([] {
        PwdAuthorizeResponse r;
        r.access_token = SecureString{std::string_view{"tk"}};
        r.expires_in = 3600;
        return r;
    }());
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    (void)orch.run(request_with_password_login(), collector(), src.get_token());

    // assert — campos não-secretos capturados pelo fake
    const auto& cap = bird_.last_pwd_request();
    ASSERT_TRUE(cap.has_value());
    EXPECT_EQ(cap->cpf, "12345678901");
    EXPECT_EQ(cap->scope, "signature_session");  // ADR-008
    EXPECT_EQ(cap->client_id, "app-id");
    EXPECT_EQ(cap->provider, "SOLUTIHOM");
    EXPECT_TRUE(cap->had_otp) << "otp deve ter sido enviado";
    EXPECT_TRUE(cap->had_client_secret) << "client_secret deve ter sido enviado";
}

TEST_F(SignOrchestratorTest, PasswordLoginEmiteAuthenticatingDepoisPreparingTransaction) {
    // Happy path da auth por senha: Authenticating (durante pwd_authorize) e
    // depois PreparingTransaction (token OK → C1 a seguir).
    // arrange
    bird_.set_pwd_authorize_response([] {
        PwdAuthorizeResponse r;
        r.access_token = SecureString{std::string_view{"tk"}};
        r.expires_in = 3600;
        return r;
    }());
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    (void)orch.run(request_with_password_login(), collector(), src.get_token());

    // assert — ordem: Authenticating aparece ANTES de PreparingTransaction
    const auto states = emitted_states();
    auto it_auth = std::find(states.begin(), states.end(), FlowState::Authenticating);
    auto it_prep = std::find(states.begin(), states.end(), FlowState::PreparingTransaction);
    ASSERT_NE(it_auth, states.end()) << "deve emitir Authenticating";
    ASSERT_NE(it_prep, states.end()) << "deve emitir PreparingTransaction";
    EXPECT_LT(it_auth, it_prep) << "Authenticating deve vir antes de PreparingTransaction";
}

// ===========================================================================
// F4 — falha de autenticação
// ===========================================================================

TEST_F(SignOrchestratorTest, FalhaDeAuthTerminaEmErrorComStepError) {
    // Credencial inválida: pwd_authorize devolve ApiError 4xx → run() devolve
    // StepError; o último estado emitido é Error.
    // arrange
    bird_.set_pwd_authorize_error(
        ApiError{401, "credenciais invalidas", "unauthorized"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    // 401 é falha definitiva de negócio → Permanent (não retриável; fail-secure)
    EXPECT_EQ(result.error().kind, StepErrorKind::Permanent);
    EXPECT_FALSE(result.error().message.empty());
}

TEST_F(SignOrchestratorTest, FalhaDeAuthClassificaRedeIndisponivelComoNetworkUnavailable) {
    // status 0 = pré-transporte (DNS/conexão recusada) → NetworkUnavailable
    // (retриável — F2b/Q5(a)). O Bird-ID está fora ou sem rede.
    // arrange
    bird_.set_pwd_authorize_error(
        ApiError{0, "nao foi possivel conectar ao servidor", ""});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().kind, StepErrorKind::NetworkUnavailable);
    EXPECT_EQ(last_state(), FlowState::Error);
}

TEST_F(SignOrchestratorTest, FalhaDeAuthClassifica5xxComoTransient) {
    // 5xx = falha momentânea do servidor → Transient (retриável).
    // arrange
    bird_.set_pwd_authorize_error(
        ApiError{503, "servico indisponivel", "service unavailable"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().kind, StepErrorKind::Transient);
}

TEST_F(SignOrchestratorTest, FalhaDeAuthNaoRevogaNada) {
    // Auth falhou ⇒ não há token criado ⇒ nada a revogar.
    // arrange
    bird_.set_pwd_authorize_error(ApiError{401, "invalido", "unauthorized"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    (void)orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    EXPECT_EQ(cess_.revoke_session_call_count(), 0);
}

// ===========================================================================
// F4 — ADR-006: nenhum segredo vaza no log nem no evento de progresso
// ===========================================================================

TEST_F(SignOrchestratorTest, NaoVazaSegredoNoLogNemNoEventoDeProgresso) {
    // O orquestrador loga via ILogger e emite ProgressEvent; NENHUM deles pode
    // conter o access_token, o otp ou o client_secret (ADR-006). Defesa na
    // origem (o que o orquestrador PASSA), além do Redactor do sink real.
    // arrange
    bird_.set_pwd_authorize_response([] {
        PwdAuthorizeResponse r;
        r.access_token = SecureString{std::string_view{"SEGREDO-ACCESS-TOKEN-XYZ"}};
        r.expires_in = 3600;
        return r;
    }());
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    (void)orch.run(request_with_password_login(), collector(), src.get_token());

    // assert — log não contém os segredos da request nem da resposta
    const std::string log_text = logger_.all_text();
    EXPECT_THAT(log_text, Not(::testing::HasSubstr("SEGREDO-ACCESS-TOKEN-XYZ")));
    EXPECT_THAT(log_text, Not(::testing::HasSubstr("app-secret")));
    EXPECT_THAT(log_text, Not(::testing::HasSubstr("123456")));  // otp

    // e os ProgressEvent.message também não
    for (const auto& e : events_) {
        EXPECT_THAT(e.message, Not(::testing::HasSubstr("SEGREDO-ACCESS-TOKEN-XYZ")));
        EXPECT_THAT(e.message, Not(::testing::HasSubstr("app-secret")));
        EXPECT_THAT(e.message, Not(::testing::HasSubstr("123456")));
    }
}

}  // namespace
