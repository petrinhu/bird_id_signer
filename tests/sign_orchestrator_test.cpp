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
#include "platform/cess_gateway.h"  // S15: CessGateway REAL sobre FakeHttpClient
#include "platform/test_doubles/fake_bird_id_gateway.h"
#include "platform/test_doubles/fake_cess_gateway.h"
#include "platform/test_doubles/fake_clock.h"
#include "platform/test_doubles/fake_http_client.h"  // S15: prova a propagação ao HTTP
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

    // Diretório de destino REAL por teste (F8: o I1 resolve/valida a base 1x —
    // realpath; precisa existir de verdade). TearDown remove.
    std::filesystem::path dest_dir_;

    void SetUp() override {
        dest_dir_ = std::filesystem::temp_directory_path() /
                    ("bids_orch_test_" +
                     std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        std::filesystem::create_directories(dest_dir_);
    }
    void TearDown() override {
        std::error_code ec;
        std::filesystem::remove_all(dest_dir_, ec);  // best-effort
    }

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

    // Helper: monta uma request com ReusableSession válida. destination_dir é o
    // tmpdir REAL do teste (F8: o I1 valida a base por realpath).
    SignFlowRequest request_with_reusable_session() const {
        ReusableSession sess;
        sess.access_token = SecureString{std::string_view{"token-de-sessao-valido"}};
        sess.authorization = "VCSchema c29tZS1zY2hlbWE=";
        sess.provider = "SOLUTIHOM";
        SignFlowRequest req;
        req.session = std::move(sess);
        req.document.path = std::filesystem::path{"/home/petrus/contrato.pdf"};
        req.document.type = DocumentType::PdfSignature;
        req.certificate_alias = "CERT:12345678900";
        req.destination_dir = dest_dir_;
        return req;
    }

    // Helper: monta uma request com PasswordLogin (CPF+OTP).
    SignFlowRequest request_with_password_login() const {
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
        req.destination_dir = dest_dir_;
        return req;
    }

    // tcn de exemplo (UUID — não-segredo) reutilizado nas configs dos fakes.
    static constexpr std::string_view kTcn =
        "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74";

    // Configura uma resposta de pwd_authorize de sucesso (token novo do fluxo).
    void given_auth_ok() {
        bird_.set_pwd_authorize_response([] {
            PwdAuthorizeResponse r;
            r.access_token = SecureString{std::string_view{"tk-novo-deste-fluxo"}};
            r.expires_in = 259200;
            r.provider = "SOLUTIHOM";
            r.authorization = "VCSchema c29tZS1zY2hlbWE=";
            return r;
        }());
    }

    // C1: create_transaction devolve um TCN válido.
    void given_create_ok() {
        bids::core::CreateTransactionResponse r;
        r.tcn = std::string(kTcn);
        r.certificate_alias = "CERT:12345678900";
        cess_.set_create_transaction_response(std::move(r));
    }

    // C2: upload confirma end-of-transfer.
    void given_upload_ok() {
        bids::core::UploadResult r;
        r.eot = true;
        r.executed_mode = "batch";
        cess_.set_upload_document_response(std::move(r));
    }

    // Monta um TransactionStatus com 1 documento no `status` e `prepared_hash`
    // dados (C3/C5 partilham o tipo). doc_status="PENDING" sem hash simula a
    // preparação ainda em andamento; "SIGNED"/hash pronto = preparado.
    static bids::core::TransactionStatus
    make_status(std::string doc_status, std::string prepared_hash, int doc_id = 0) {
        bids::core::TransactionStatus st;
        st.tcn = std::string(kTcn);
        st.status = 200;
        st.eot = true;
        bids::core::CessDocument d;
        d.id = doc_id;
        d.original_file_name = "contrato.pdf";
        d.status = std::move(doc_status);
        d.prepared_hash = std::move(prepared_hash);
        d.prepared_checksum = "2bb5292b25e540903b088b1343b43de47952ba69";
        d.result = "http://cess.local/file-transfer/" + std::string(kTcn) + "/0";
        st.documents.push_back(std::move(d));
        return st;
    }

    // C3: get_transaction devolve o prepared_hash pronto de imediato.
    void given_get_prepared() {
        cess_.set_get_transaction_response(
            make_status("PENDING", "abcdef0123456789hash-preparado"));
    }

    // C4: sign_hash devolve a raw_signature (base64; aqui pseudo-valor).
    void given_sign_ok() {
        bird_.set_sign_hash_response([] {
            bids::core::SignHashResponse r;
            r.certificate_alias = "CERT:12345678900";
            r.raw_signature = SecureString{std::string_view{"BASE64-RAW-SIGNATURE"}};
            return r;
        }());
    }

    // C5: join_signature devolve o documento SIGNED.
    void given_join_signed() {
        cess_.set_join_signature_response(
            make_status("SIGNED", "abcdef0123456789hash-preparado"));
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

    // act — consome o std::expected [[nodiscard]] (o fluxo pós-auth ainda é
    // placeholder nesta fatia; o foco do teste é o efeito colateral observável).
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    EXPECT_FALSE(result.has_value()) << "C1+ ainda é placeholder nesta fatia";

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

    // act — consome o [[nodiscard]] (foco: ausência de revoke).
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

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

    // act — consome o [[nodiscard]] (foco: nº de chamadas a pwd_authorize).
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());
    (void)result.has_value();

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

    // act — consome o [[nodiscard]] (foco: request montado pelo caller).
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());
    (void)result.has_value();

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

    // act — consome o [[nodiscard]] (foco: ordem dos estados emitidos).
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());
    (void)result.has_value();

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

    // act — consome o [[nodiscard]] (foco: ausência de revoke após falha).
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());
    EXPECT_FALSE(result.has_value()) << "auth falhou: run() deve devolver erro";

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

    // act — consome o [[nodiscard]] (foco: ausência de segredo em log/evento).
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());
    (void)result.has_value();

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

// ===========================================================================
// F5 — C1 create_transaction + C2 upload_document
// ===========================================================================

TEST_F(SignOrchestratorTest, AposAuthChamaCreateTransactionUmaVez) {
    // Após a sessão resolvida (reusada), o I1 chama create_transaction (C1) no
    // CESS exatamente uma vez. (upload falha adiante nesta fixture mínima, mas o
    // create já deve ter ocorrido.)
    // arrange
    given_create_ok();
    given_upload_ok();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_EQ(cess_.create_transaction_call_count(), 1);
}

TEST_F(SignOrchestratorTest, CreateOkTransitaParaUploadingEChamaUpload) {
    // C1 OK → transita PreparingTransaction→Uploading e chama upload_document.
    // arrange
    given_create_ok();
    given_upload_ok();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_TRUE(emitted(FlowState::Uploading))
        << "C1 OK deve transitar para Uploading";
    EXPECT_EQ(cess_.upload_document_call_count(), 1);
}

TEST_F(SignOrchestratorTest, FalhaNoCreateTransitaParaErrorSemUpload) {
    // C1 falha (CESS 4xx) → Error, e o upload NÃO é tentado (aborta a SAGA).
    // arrange
    cess_.set_create_transaction_error(
        bids::core::CessError{400, "requisicao invalida", "bad request"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(cess_.upload_document_call_count(), 0)
        << "create falhou: upload nao deve ser tentado";
    EXPECT_EQ(result.error().kind, StepErrorKind::Permanent);  // 4xx fail-secure
}

TEST_F(SignOrchestratorTest, FalhaNoUploadTransitaParaError) {
    // C2 falha → Error. O TCN é descartado (compensação passiva — §2.2): não há
    // chamada de delete (não existe no contrato do CESS).
    // arrange
    given_create_ok();
    cess_.set_upload_document_error(
        bids::core::CessError{500, "erro interno", "boom"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(result.error().kind, StepErrorKind::Transient);  // 5xx transitório
}

TEST_F(SignOrchestratorTest, CreateUsaCertificateAliasETypeDoRequest) {
    // O create deve refletir o certificate_alias (G5) e o DocumentType (G4) do
    // request. O fake não captura o request inteiro, mas o create acontecendo com
    // sucesso (já asserido) + o alias propagado ao resultado é o observável aqui.
    // Garante também que o tcn fluiu para o contexto (verificado adiante no
    // resultado final em F8). Aqui asseguramos a sequência mínima C1→C2.
    // arrange
    given_create_ok();
    given_upload_ok();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert — chegou a chamar C1 e C2 na ordem (estado Uploading emitido).
    const auto states = emitted_states();
    auto it_prep = std::find(states.begin(), states.end(), FlowState::PreparingTransaction);
    auto it_up = std::find(states.begin(), states.end(), FlowState::Uploading);
    ASSERT_NE(it_prep, states.end());
    ASSERT_NE(it_up, states.end());
    EXPECT_LT(it_prep, it_up) << "PreparingTransaction deve vir antes de Uploading";
}

// ===========================================================================
// F6 — C3 get_transaction com POLLING do prepared_hash (IClock fake, sem dormir)
// ===========================================================================

TEST_F(SignOrchestratorTest, UploadOkTransitaParaGettingHashEChamaGetTransaction) {
    // C2 OK → transita Uploading→GettingHash e chama get_transaction (C3).
    // Hash pronto de imediato.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_TRUE(emitted(FlowState::GettingHash))
        << "C2 OK deve transitar para GettingHash";
    EXPECT_GE(cess_.get_transaction_call_count(), 1);
}

TEST_F(SignOrchestratorTest, HashProntoNaPrimeiraTentativaNaoFazPollingRepetido) {
    // prepared_hash não-vazio na 1ª resposta → uma única chamada a get_transaction.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();  // hash pronto já na primeira
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_EQ(cess_.get_transaction_call_count(), 1)
        << "hash pronto na 1a tentativa nao deve re-pollar";
}

TEST_F(SignOrchestratorTest, PendingPendingProntoPegaOHashEAvanca) {
    // Modo async: documento volta PENDING (sem hash) duas vezes e na 3a vem
    // pronto. O polling deve re-tentar e pegar o hash na 3a — SEM dormir de
    // verdade (poll_initial_delay=0ms no fast_config).
    // arrange
    given_create_ok();
    given_upload_ok();
    cess_.push_get_transaction_response(make_status("PENDING", ""));  // 1: sem hash
    cess_.push_get_transaction_response(make_status("PENDING", ""));  // 2: sem hash
    cess_.push_get_transaction_response(
        make_status("PENDING", "hash-pronto-agora"));                 // 3: pronto
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_EQ(cess_.get_transaction_call_count(), 3)
        << "deve pollar ate o hash ficar pronto (3 tentativas)";
    EXPECT_TRUE(emitted(FlowState::GettingHash));
}

TEST_F(SignOrchestratorTest, PollingEstouraMaxAttemptsSemHashTerminaEmError) {
    // Sempre PENDING sem hash → estoura poll_max_attempts (3 no fast_config) →
    // Error (timeout do polling). NÃO fica em laço infinito.
    // arrange
    given_create_ok();
    given_upload_ok();
    // fast_config tem poll_max_attempts=3; configura sempre PENDING (single).
    cess_.set_get_transaction_response(make_status("PENDING", ""));
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(cess_.get_transaction_call_count(), 3)
        << "deve parar exatamente em poll_max_attempts";
}

TEST_F(SignOrchestratorTest, PollingRetentaErroTransienteDoGet) {
    // get_transaction é GET idempotente → erro transitório (5xx) é retentável
    // (Q5(a)/is_retryable). 1º erro 503, 2º já vem pronto → sucesso. O polling
    // absorve o transiente sem abortar.
    // arrange
    given_create_ok();
    given_upload_ok();
    cess_.push_get_transaction_error(
        bids::core::CessError{503, "indisponivel", "retry"});       // 1: transiente
    cess_.push_get_transaction_response(make_status("PENDING", "hash-ok"));  // 2: pronto
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_EQ(cess_.get_transaction_call_count(), 2)
        << "erro transitorio no GET deve ser retentado (idempotente)";
}

TEST_F(SignOrchestratorTest, PollingNaoRetentaErroPermanenteDoGet) {
    // Erro permanente (4xx) no GET NÃO é retentável (fail-secure) → aborta na 1a.
    // arrange
    given_create_ok();
    given_upload_ok();
    cess_.set_get_transaction_error(
        bids::core::CessError{404, "transacao inexistente", "not found"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(result.error().kind, StepErrorKind::Permanent);
    EXPECT_EQ(cess_.get_transaction_call_count(), 1)
        << "erro permanente nao deve ser retentado";
}

TEST_F(SignOrchestratorTest, CancelamentoEntreTentativasDePollingAbortaParaError) {
    // Cancelamento DURANTE o polling (entre tentativas) → Error. O hook pede stop
    // logo na 1a tentativa (depois que o polling de fato começou); a checagem
    // entre tentativas (§4) deve abortar antes de uma 2a chamada de get_transaction.
    // arrange
    given_create_ok();
    given_upload_ok();
    cess_.set_get_transaction_response(make_status("PENDING", ""));  // sempre PENDING
    SignOrchestrator orch = make();
    std::stop_source src;
    cess_.set_get_transaction_hook([&src](int call) {
        if (call == 1) {
            src.request_stop();  // cancela após a 1a tentativa de polling
        }
    });

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(cess_.get_transaction_call_count(), 1)
        << "cancelamento entre tentativas deve impedir uma 2a chamada de polling";
}

// ===========================================================================
// F7 — C4 sign_hash (Bird-ID) + C5 join_signature com guard de idempotência
// ===========================================================================

TEST_F(SignOrchestratorTest, HashProntoTransitaParaSigningHashEChamaSignHash) {
    // C3 OK → SigningHash; chama sign_hash no Bird-ID uma vez.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_TRUE(emitted(FlowState::SigningHash));
    EXPECT_EQ(bird_.sign_hash_call_count(), 1);
}

TEST_F(SignOrchestratorTest, FalhaNoSignHashTransitaParaError) {
    // C4 falha (Bird-ID 4xx) → Error; o join NÃO é tentado.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    bird_.set_sign_hash_error(ApiError{400, "hash invalido", "bad request"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(cess_.join_signature_call_count(), 0)
        << "sign falhou: join nao deve ser tentado";
}

TEST_F(SignOrchestratorTest, SignOkTransitaParaJoiningSignatureEChamaJoin) {
    // C4 OK → JoiningSignature; chama join_signature uma vez (caminho feliz).
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_TRUE(emitted(FlowState::JoiningSignature));
    EXPECT_EQ(cess_.join_signature_call_count(), 1);
}

TEST_F(SignOrchestratorTest, JoinFalhaPermanenteTransitaParaError) {
    // C5 falha definitiva (4xx) → Error. NÃO há guard/retry para erro permanente
    // (fail-secure): aborta na 1a.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    cess_.set_join_signature_error(
        bids::core::CessError{400, "assinatura invalida", "bad request"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(result.error().kind, StepErrorKind::Permanent);
    EXPECT_EQ(cess_.join_signature_call_count(), 1)
        << "erro permanente no join nao deve ser retentado";
}

TEST_F(SignOrchestratorTest, GuardDeIdempotenciaPulaJoinSeJaSignedAposRespostaPerdida) {
    // §2.3 — at-least-once → effectively-once: o join "falhou" (resposta perdida,
    // erro transitório), mas o servidor JÁ assinou. O guard faz um GET; vê SIGNED;
    // PULA o re-join e segue. Resultado: o join é chamado UMA vez (a que "falhou");
    // o guard NÃO re-chama o join.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_sign_ok();
    // Primeiro GET (C3 polling) entrega o prepared_hash; o segundo GET (guard)
    // mostra o documento já SIGNED.
    cess_.push_get_transaction_response(make_status("PENDING", "hash-pronto"));  // C3
    cess_.push_get_transaction_response(make_status("SIGNED", "hash-pronto"));   // guard
    // O join falha de forma transiente (resposta perdida).
    cess_.set_join_signature_error(
        bids::core::CessError{503, "timeout no gateway", "retry"});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert — join chamado só 1x (a tentativa que "falhou"); o guard pulou o re-join
    EXPECT_EQ(cess_.join_signature_call_count(), 1)
        << "ja SIGNED no guard: NAO deve re-chamar o join (effectively-once)";
    // o guard consumiu 2 GETs: o C3 (hash) e o guard (SIGNED).
    EXPECT_EQ(cess_.get_transaction_call_count(), 2);
}

TEST_F(SignOrchestratorTest, JoinTransienteReusaRawSignatureSemReAssinar) {
    // §2.3 — C5 falha transiente após C4 OK, e o documento AINDA não está SIGNED no
    // guard → re-tenta o JOIN reusando a raw_signature em memória, SEM re-assinar
    // (sign_hash continua chamado 1x). 2a tentativa do join sucede.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_sign_ok();
    // C3 (hash) e guard (ainda NÃO SIGNED → re-tenta o join).
    cess_.push_get_transaction_response(make_status("PENDING", "hash-pronto"));  // C3
    cess_.push_get_transaction_response(make_status("PENDING", "hash-pronto"));  // guard
    // 1a tentativa do join falha (transiente); a 2a sucede (SIGNED).
    cess_.push_join_signature_error(
        bids::core::CessError{503, "indisponivel", "retry"});
    cess_.push_join_signature_response(make_status("SIGNED", "hash-pronto"));
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert — sign_hash NÃO foi re-chamado (reusa a raw_signature); join 2x.
    EXPECT_EQ(bird_.sign_hash_call_count(), 1)
        << "nao deve re-assinar (reusa a raw_signature em memoria)";
    EXPECT_EQ(cess_.join_signature_call_count(), 2)
        << "join transitorio deve ser retentado apos o guard (nao SIGNED)";
}

TEST_F(SignOrchestratorTest, NaoVazaRawSignatureNoLogNemNoEvento) {
    // ADR-006: a raw_signature (C4) é segredo; jamais pode aparecer em log nem em
    // ProgressEvent.message.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    bird_.set_sign_hash_response([] {
        bids::core::SignHashResponse r;
        r.certificate_alias = "CERT:12345678900";
        r.raw_signature = SecureString{std::string_view{"RAW-SIG-SEGREDISSIMO-999"}};
        return r;
    }());
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_THAT(logger_.all_text(), Not(::testing::HasSubstr("RAW-SIG-SEGREDISSIMO-999")));
    for (const auto& e : events_) {
        EXPECT_THAT(e.message, Not(::testing::HasSubstr("RAW-SIG-SEGREDISSIMO-999")));
    }
}

// ===========================================================================
// F8 — C6 download (API evoluída §10.1: base confiável + filename do CESS)
// ===========================================================================

TEST_F(SignOrchestratorTest, FluxoCompletoChegaADoneComResultado) {
    // Happy path COMPLETO: login(reusada)→C1→C2→C3→C4→C5→C6 → Done. O resultado
    // traz o caminho salvo, o tcn e o certificate_alias.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(last_state(), FlowState::Done);
    EXPECT_EQ(result->tcn, std::string(kTcn));
    EXPECT_EQ(result->certificate_alias, "CERT:12345678900");
    EXPECT_EQ(cess_.download_document_call_count(), 1);
    // saved_path = destino/filename (o filename vem do original_file_name do CESS).
    EXPECT_EQ(result->saved_path.parent_path(), dest_dir_);
    EXPECT_EQ(result->saved_path.filename().string(), "contrato.pdf");
}

// ===========================================================================
// S13 — propagação da sessão/auth ao CESS (set_session_auth ANTES de C1)
// ===========================================================================
//
// O bloqueador do fluxo CESS real: o I1 deve injetar a credencial da sessão no
// gateway (set_session_auth) ANTES de create_transaction — senão, em produção, as
// chamadas C1–C6 sairiam sem Authorization. Asserimos: chamado exatamente 1x, com
// o token+authorization da sessão, e ANTES do 1º create_transaction.

TEST_F(SignOrchestratorTest, PropagaSessaoAoCessAntesDoCreateTransaction) {
    // arrange — fluxo completo (reusada): a sessão carrega token+authorization.
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    // (1) chamado exatamente uma vez.
    EXPECT_EQ(cess_.set_session_auth_call_count(), 1)
        << "a credencial da sessao deve ser definida exatamente uma vez";
    // (2) com o authorization (VCSchema) e o token da sessao reusada (fixture).
    EXPECT_EQ(cess_.last_session_authorization(), "VCSchema c29tZS1zY2hlbWE=");
    EXPECT_EQ(cess_.last_session_token().view(), "token-de-sessao-valido");
    // (3) ANTES do 1o create_transaction (prova de ordenacao): no inicio do create,
    //     set_session_auth ja havia ocorrido (>= 1).
    EXPECT_GE(cess_.set_session_auth_calls_before_first_create(), 1)
        << "set_session_auth deve ocorrer ANTES de create_transaction (C1)";
}

TEST_F(SignOrchestratorTest, PropagaSessaoAoCessTambemNoLoginPorSenha) {
    // PasswordLogin: a credencial vinda do pwd_authorize (token+authorization) tem
    // de chegar ao CESS do mesmo jeito (antes de C1).
    // arrange
    given_auth_ok();  // pwd_authorize devolve token + authorization "VCSchema ..."
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(cess_.set_session_auth_call_count(), 1);
    EXPECT_EQ(cess_.last_session_authorization(), "VCSchema c29tZS1zY2hlbWE=");
    EXPECT_EQ(cess_.last_session_token().view(), "tk-novo-deste-fluxo");
    EXPECT_GE(cess_.set_session_auth_calls_before_first_create(), 1);
}

TEST_F(SignOrchestratorTest, SetSessionAuthNaoVazaSegredoNoLogNemNoEvento) {
    // ADR-006: a credencial (token e authorization VCSchema) JAMAIS pode aparecer
    // no log do orquestrador nem em ProgressEvent.message — set_session_auth a
    // entrega ao gateway, que a usa só no header (nunca loga).
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert — nem o token nem o authorization aparecem no log/eventos.
    const std::string log_text = logger_.all_text();
    EXPECT_THAT(log_text, Not(::testing::HasSubstr("token-de-sessao-valido")));
    EXPECT_THAT(log_text, Not(::testing::HasSubstr("VCSchema c29tZS1zY2hlbWE=")));
    for (const auto& e : events_) {
        EXPECT_THAT(e.message, Not(::testing::HasSubstr("token-de-sessao-valido")));
        EXPECT_THAT(e.message, Not(::testing::HasSubstr("VCSchema c29tZS1zY2hlbWE=")));
    }
}

TEST_F(SignOrchestratorTest, DownloadUsaBaseConfiavelEFilenameDoCess) {
    // §10.1: o I1 chama download com a base = destination_dir (confiável) e o
    // filename = original_file_name vindo do CESS (não-confiável). Verifica os
    // dois argumentos efetivamente passados ao gateway.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(cess_.last_download_base_dir(), dest_dir_.string());
    EXPECT_EQ(cess_.last_download_filename(), "contrato.pdf")
        << "filename deve vir do original_file_name do CESS";
}

TEST_F(SignOrchestratorTest, OverrideFileNameRenomeiaNoSave) {
    // Se o usuário renomeou no save (override_file_name — G7), o filename passado
    // ao download é o do override, não o do CESS.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;
    SignFlowRequest req = request_with_reusable_session();
    req.override_file_name = "documento_assinado.pdf";

    // act
    auto result = orch.run(std::move(req), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(cess_.last_download_filename(), "documento_assinado.pdf");
    EXPECT_EQ(result->saved_path.filename().string(), "documento_assinado.pdf");
}

TEST_F(SignOrchestratorTest, JoinOkTransitaParaDownloading) {
    // C5 OK → transita JoiningSignature→Downloading.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_TRUE(emitted(FlowState::Downloading));
}

TEST_F(SignOrchestratorTest, FalhaNoDownloadTransitaParaError) {
    // C6 falha (ex.: rede caiu no download) → Error.
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    cess_.set_download_document_error(
        bids::core::CessError{0, "rede indisponivel no download", ""});
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(result.error().kind, StepErrorKind::NetworkUnavailable);
}

TEST_F(SignOrchestratorTest, BaseDestinoInexistenteRecusaAntesDoDownload) {
    // F8 (defense-in-depth no Mid): se a destination_dir não existe / não resolve,
    // o I1 recusa ANTES de chamar o download (não baixa PII p/ destino impossível).
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;
    SignFlowRequest req = request_with_reusable_session();
    req.destination_dir = dest_dir_ / "subpasta" / "inexistente";

    // act
    auto result = orch.run(std::move(req), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(cess_.download_document_call_count(), 0)
        << "base invalida deve recusar antes de baixar PII";
}

// ===========================================================================
// F9 — compensação reversa (revoke condicional) + persistência keyring + zeragem
// ===========================================================================

TEST_F(SignOrchestratorTest, TokenCriadoNesteFluxoEhRevogadoEmFalha) {
    // §2.2 — revoke CONDICIONAL: token criado NESTE fluxo (PasswordLogin) + o
    // fluxo falha adiante (C1) → a compensação REVOGA a sessão (não será reusada).
    // arrange
    given_auth_ok();  // PasswordLogin → token novo deste fluxo
    cess_.set_create_transaction_error(
        bids::core::CessError{500, "indisponivel", "boom"});  // C1 falha
    cess_.set_revoke_session_ok();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(cess_.revoke_session_call_count(), 1)
        << "token novo + fluxo abortado deve ser revogado (compensacao)";
}

TEST_F(SignOrchestratorTest, TokenReusadoNaoEhRevogadoMesmoEmFalha) {
    // §2.2 — token reaproveitado (ReusableSession/G8) pertence ao usuário → NUNCA
    // revoga, mesmo se o fluxo falhar adiante.
    // arrange
    cess_.set_create_transaction_error(
        bids::core::CessError{500, "indisponivel", "boom"});  // C1 falha
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(cess_.revoke_session_call_count(), 0)
        << "token reusado nunca e revogado (ADR-008)";
}

TEST_F(SignOrchestratorTest, SucessoComTokenNovoNaoRevogaEPersisteNoKeyring) {
    // Sucesso + token criado neste fluxo (signature_session reutilizável — ADR-008)
    // → NÃO revoga (seria desperdício) E persiste no keyring (reaproveitável).
    // arrange
    given_auth_ok();
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(cess_.revoke_session_call_count(), 0)
        << "sucesso com token novo NAO revoga (sessao reutilizavel)";
    EXPECT_TRUE(secrets_.has_key("session_access_token"))
        << "token novo deve ser persistido no keyring no sucesso";
    EXPECT_TRUE(secrets_.has_key("session_expires_at"))
        << "expires_at deve acompanhar o token persistido";
}

TEST_F(SignOrchestratorTest, SucessoComTokenReusadoNaoRePersiste) {
    // Token reusado já está no keyring (G8) → o fluxo NÃO re-grava (evita escrita
    // redundante). O store permanece vazio (nada foi gravado por este fluxo).
    // arrange
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_FALSE(secrets_.has_key("session_access_token"))
        << "token reusado nao deve ser re-persistido por este fluxo";
}

TEST_F(SignOrchestratorTest, FalhaComTokenNovoNaoPersisteNoKeyring) {
    // Fluxo abortado → NÃO persiste a sessão (será revogada, não reaproveitada).
    // arrange
    given_auth_ok();
    cess_.set_create_transaction_error(
        bids::core::CessError{500, "indisponivel", "boom"});
    cess_.set_revoke_session_ok();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_FALSE(secrets_.has_key("session_access_token"))
        << "fluxo abortado nao persiste a sessao";
}

TEST_F(SignOrchestratorTest, ExpiresAtPersistidoEhAgoraMaisExpiresIn) {
    // O expires_at gravado = clock_.now() + expires_in (segundos). Verifica o
    // valor exato via FakeClock fixo.
    // arrange
    using namespace std::chrono;
    const auto fixed = system_clock::time_point{seconds{1'700'000'000}};
    clock_.set_now(fixed);
    bird_.set_pwd_authorize_response([] {
        PwdAuthorizeResponse r;
        r.access_token = SecureString{std::string_view{"tk"}};
        r.expires_in = 3600;  // 1h
        return r;
    }());
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    auto stored = secrets_.read("session_expires_at");
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(*stored, std::to_string(1'700'000'000 + 3600));
}

TEST_F(SignOrchestratorTest, FalhaNaPersistenciaNaoDerrubaOFluxoBemSucedido) {
    // Degradação (ADR-006): se o keyring recusar a escrita, o fluxo AINDA conclui
    // com sucesso (a assinatura já está pronta) — só não fica a sessão salva.
    // arrange
    given_auth_ok();
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    secrets_.set_fail_writes(true);  // simula keyring indisponível na escrita
    SignOrchestrator orch = make();
    std::stop_source src;

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert — sucesso apesar da falha de persistência
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(last_state(), FlowState::Done);
}

// ===========================================================================
// F10 — cancelamento cooperativo ponta-a-ponta (entre etapas) + compensação
// ===========================================================================

TEST_F(SignOrchestratorTest, CancelamentoEntreEtapasAbortaAntesDaProxima) {
    // A checagem de cancelamento entre etapas (§4): com stop pré-pedido, o fluxo
    // (sessão reusada) aborta na 1a checagem (após resolver a sessão) e NÃO chega
    // a chamar C1/C2.
    // arrange
    given_create_ok();
    given_upload_ok();
    SignOrchestrator orch = make();
    std::stop_source src;
    src.request_stop();  // cancelado de saída

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert — abortou cedo, terminou em Error; nada de create/upload.
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(cess_.create_transaction_call_count(), 0);
    EXPECT_EQ(cess_.upload_document_call_count(), 0);
}

TEST_F(SignOrchestratorTest, CancelamentoDuranteoPollingDisparaCompensacaoComTokenNovo) {
    // Cancelamento DURANTE o polling, com token criado neste fluxo → Error +
    // compensação (revoke do token novo). Exercita a checagem entre tentativas (§4)
    // E o caminho de compensação juntos (ponta-a-ponta).
    // arrange
    given_auth_ok();              // token novo deste fluxo
    given_create_ok();
    given_upload_ok();
    cess_.set_get_transaction_response(make_status("PENDING", ""));  // sempre PENDING
    cess_.set_revoke_session_ok();
    SignOrchestrator orch = make();
    std::stop_source src;
    cess_.set_get_transaction_hook([&src](int call) {
        if (call == 1) src.request_stop();  // cancela após a 1a tentativa
    });

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert — abortou no polling e revogou o token novo (compensação).
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(cess_.revoke_session_call_count(), 1)
        << "cancelamento com token novo deve revogar (compensacao §4)";
}

TEST_F(SignOrchestratorTest, NaoVazaSegredoEmCaminhoDeCancelamento) {
    // ADR-006/§6: a zeragem é por RAII em todo caminho de saída, inclusive
    // cancelamento. O token/raw_signature jamais aparecem em log/evento mesmo
    // quando o fluxo é cancelado no meio.
    // arrange
    bird_.set_pwd_authorize_response([] {
        PwdAuthorizeResponse r;
        r.access_token = SecureString{std::string_view{"SEGREDO-CANCEL-TOKEN"}};
        r.expires_in = 3600;
        return r;
    }());
    given_create_ok();
    given_upload_ok();
    cess_.set_get_transaction_response(make_status("PENDING", ""));
    cess_.set_revoke_session_ok();
    SignOrchestrator orch = make();
    std::stop_source src;
    cess_.set_get_transaction_hook([&src](int call) {
        if (call == 1) src.request_stop();
    });

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());
    (void)result.has_value();

    // assert
    EXPECT_THAT(logger_.all_text(), Not(::testing::HasSubstr("SEGREDO-CANCEL-TOKEN")));
    for (const auto& e : events_) {
        EXPECT_THAT(e.message, Not(::testing::HasSubstr("SEGREDO-CANCEL-TOKEN")));
    }
}

// ===========================================================================
// F11 — watchdog total_deadline (§10.2: 5 min) via IClock
// ===========================================================================

// Config com deadline ATIVO (curto) e sem espera de polling — p/ testar o
// watchdog avançando o FakeClock.
class SignOrchestratorDeadlineTest : public SignOrchestratorTest {
protected:
    SignOrchestrator make_with_deadline(std::chrono::milliseconds deadline) {
        OrchestratorConfig cfg;
        cfg.poll_initial_delay = 0ms;
        cfg.poll_max_delay = 0ms;
        cfg.poll_max_attempts = 50;       // alto: quem para é o deadline, não o teto
        cfg.total_deadline = deadline;    // watchdog ativo
        return SignOrchestrator{bird_, cess_, secrets_, clock_, logger_, cfg};
    }
};

TEST_F(SignOrchestratorDeadlineTest, DeadlineEstouradoDuranteoPollingTerminaEmError) {
    // O watchdog (IClock) estoura durante o polling: o hook avança o FakeClock
    // além do total_deadline na 1a tentativa. O polling detecta e aborta com
    // "tempo excedido" (sem dormir de verdade — tudo via IClock).
    // arrange
    using namespace std::chrono;
    clock_.set_now(system_clock::time_point{seconds{1000}});
    given_create_ok();
    given_upload_ok();
    cess_.set_get_transaction_response(make_status("PENDING", ""));  // nunca pronto
    SignOrchestrator orch = make_with_deadline(60s);  // 1 min de teto
    std::stop_source src;
    cess_.set_get_transaction_hook([this](int call) {
        if (call == 1) {
            clock_.advance(std::chrono::seconds{120});  // passa de 60s → estoura
        }
    });

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(result.error().kind, StepErrorKind::Transient);  // "tempo excedido"
    EXPECT_THAT(result.error().message, ::testing::HasSubstr("empo"))
        << "mensagem deve indicar tempo excedido";
}

TEST_F(SignOrchestratorDeadlineTest, DeadlineEstouradoEntreEtapasAbortaAntesDaProxima) {
    // Watchdog GLOBAL entre etapas: o hook avança o clock além do deadline ainda
    // no polling; mesmo que o hash ficasse pronto, a checagem de deadline entre
    // etapas (após o polling) aborta antes de C4 (sign_hash). sign_hash NÃO é
    // chamado.
    // arrange
    using namespace std::chrono;
    clock_.set_now(system_clock::time_point{seconds{1000}});
    given_create_ok();
    given_upload_ok();
    // hash fica pronto JÁ na 1a, mas o hook avança o clock além do deadline.
    cess_.set_get_transaction_response(make_status("PENDING", "hash-pronto"));
    given_sign_ok();
    SignOrchestrator orch = make_with_deadline(60s);
    std::stop_source src;
    cess_.set_get_transaction_hook([this](int call) {
        if (call == 1) clock_.advance(seconds{120});  // estoura o deadline
    });

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert — abortou por tempo; não assinou.
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    EXPECT_EQ(bird_.sign_hash_call_count(), 0)
        << "deadline estourado deve abortar antes de C4";
}

TEST_F(SignOrchestratorDeadlineTest, DeadlineEstouradoComTokenNovoDisparaCompensacao) {
    // O caminho de "tempo excedido" passa pela MESMA compensação (§4): token novo
    // é revogado.
    // arrange
    using namespace std::chrono;
    clock_.set_now(system_clock::time_point{seconds{1000}});
    given_auth_ok();              // token novo deste fluxo
    given_create_ok();
    given_upload_ok();
    cess_.set_get_transaction_response(make_status("PENDING", ""));
    cess_.set_revoke_session_ok();
    OrchestratorConfig cfg;
    cfg.poll_initial_delay = 0ms;
    cfg.poll_max_delay = 0ms;
    cfg.poll_max_attempts = 50;
    cfg.total_deadline = 60s;
    SignOrchestrator orch{bird_, cess_, secrets_, clock_, logger_, cfg};
    std::stop_source src;
    cess_.set_get_transaction_hook([this](int call) {
        if (call == 1) clock_.advance(seconds{120});
    });

    // act
    auto result = orch.run(request_with_password_login(), collector(), src.get_token());

    // assert
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(cess_.revoke_session_call_count(), 1)
        << "tempo excedido com token novo deve revogar (compensacao §4)";
}

TEST_F(SignOrchestratorDeadlineTest, DentroDoPrazoConcluiNormalmente) {
    // Contraprova: o tempo NÃO avança além do deadline → o fluxo conclui normal.
    // arrange
    using namespace std::chrono;
    clock_.set_now(system_clock::time_point{seconds{1000}});
    given_create_ok();
    given_upload_ok();
    given_get_prepared();
    given_sign_ok();
    given_join_signed();
    SignOrchestrator orch = make_with_deadline(60s);
    std::stop_source src;

    // act
    auto result = orch.run(request_with_reusable_session(), collector(), src.get_token());

    // assert
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(last_state(), FlowState::Done);
}

// ===========================================================================
// S15 — propagação do stop_token do run() até a camada HTTP (ponta-a-ponta)
// ===========================================================================
//
// Os testes acima usam o FakeCessGateway (que captura o stop_token mas não chega à
// camada HTTP). Para provar a propagação ponta-a-ponta do ADR-004 do MID até o
// transporte, este caso monta o CessGateway REAL sobre o FakeHttpClient e injeta
// ESSE gateway no orquestrador. O Bird-ID segue como fake (a auth via
// ReusableSession nem o toca antes de C4). Asserção central: o stop_token que o
// run() recebeu é o MESMO que chega ao IHttpClient na 1ª chamada CESS (create_
// transaction) — stop_possible() distingue "propagado" de "default {}";
// stop_requested() reflete o source do run().
//
// O fluxo é abortado já em C1 (FakeHttpClient devolve HTTP 4xx → StepError
// permanente): o teste foca a PROPAGAÇÃO, não o happy path (coberto à exaustão com
// os fakes). Como C1 é a 1ª chamada CESS, basta inspecionar a 1ª Call do HTTP.
TEST_F(SignOrchestratorTest, StopTokenDoRunChegaAcamadaHttpViaCessGatewayReal) {
    // arrange — CessGateway REAL sobre FakeHttpClient; Bird-ID fake (auth reusada).
    auto http = std::make_shared<bids::platform::test_doubles::FakeHttpClient>();
    bids::platform::CessGateway real_cess{http, /*logger=*/&logger_,
                                          "http://cess.local"};
    // 1ª (e única) resposta: 422 → C1 falha como permanente e o fluxo aborta cedo.
    http->push_response(bids::core::HttpResponse{422, R"({"message":"stop"})"});

    SignOrchestrator orch{bird_, real_cess, secrets_, clock_, logger_, fast_config()};
    std::stop_source src;  // o MESMO source que o run() vai segurar

    // act — sessão reusada não toca o Bird-ID; a 1ª chamada de rede é o C1 do CESS.
    auto result = orch.run(request_with_reusable_session(), collector(),
                           src.get_token());

    // assert — o fluxo abortou (C1 = 422) e a chamada HTTP carregou o token do run.
    ASSERT_FALSE(result.has_value()) << "C1 com 422 deve abortar o fluxo";
    ASSERT_GE(http->calls().size(), 1u)
        << "create_transaction (C1) deve ter emitido uma chamada HTTP";
    const auto& c1 = http->calls().front();
    EXPECT_EQ(c1.method, "POST_JSON");
    EXPECT_TRUE(c1.stop_possible())
        << "o stop_token do run() deve chegar à camada HTTP (ADR-004 ponta-a-ponta)";
    EXPECT_FALSE(c1.stop_requested()) << "o source não foi sinalizado neste caso";
}

TEST_F(SignOrchestratorTest, StopPedidoNoRunEhVistoSinalizadoNaCamadaHttp) {
    // Variante: o run() recebe um stop JÁ sinalizado. O orquestrador aborta ENTRE
    // etapas antes de C1 (checkpoint inicial), então nenhuma chamada HTTP sai — o
    // que JÁ prova que o cancelamento foi observado. Mas se, por liberdade de
    // implementação, alguma chamada saísse, ela teria de ver o stop sinalizado
    // (não o default {}). Cobrimos ambos os mundos: ou zero chamadas, ou chamada
    // com stop_requested()==true. Em nenhum caso uma chamada sai com o default.
    // arrange
    auto http = std::make_shared<bids::platform::test_doubles::FakeHttpClient>();
    bids::platform::CessGateway real_cess{http, /*logger=*/&logger_,
                                          "http://cess.local"};
    http->push_response(bids::core::HttpResponse{422, R"({"message":"stop"})"});
    SignOrchestrator orch{bird_, real_cess, secrets_, clock_, logger_, fast_config()};
    std::stop_source src;
    src.request_stop();  // cancelado ANTES do run

    // act
    auto result = orch.run(request_with_reusable_session(), collector(),
                           src.get_token());

    // assert — cancelou; se houve chamada HTTP, ela viu o stop (nunca o default).
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(last_state(), FlowState::Error);
    for (const auto& call : http->calls()) {
        EXPECT_TRUE(call.stop_possible())
            << "nenhuma chamada CESS deve sair com o default {} quando o run() tem "
               "um stop_source associado";
        EXPECT_TRUE(call.stop_requested())
            << "se uma chamada saiu, deve ver o cancelamento já pedido no run()";
    }
}

}  // namespace
