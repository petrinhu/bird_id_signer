// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F2 — Contratos de entrada/evento do orquestrador I1 (Mid / src/app/).
//
// Estes testes travam os INVARIANTES de tipo dos contratos do orquestrador
// (ADR-001 / ADR-006):
//   - SignFlowRequest e suas variantes de credencial (ReusableSession,
//     PasswordLogin) contêm SecureString ⇒ MOVE-ONLY (sem cópia de segredo).
//   - ProgressEvent NÃO contém SecureString (nenhum segredo cruza para a UI —
//     §3.3 / ADR-006): é copiável e trivial de empacotar no Glib::Dispatcher.
//   - SignFlowResult carrega só dados não-secretos (path, checksum, alias, tcn).
//
// (OrchestratorConfig e seus defaults da §5/§10 vivem em i_sign_orchestrator.h
// — F3 — e são testados em sign_orchestrator_test.cpp.)
//
// São asserções de contrato (compile-time + alguns runtime de default). Não há
// rede nem lógica de orquestração aqui (isso vem de F3+).

#include <filesystem>
#include <type_traits>
#include <variant>

#include <gtest/gtest.h>

#include "app/sign_flow_events.h"
#include "app/sign_flow_request.h"
#include "core/interfaces/i_cess_gateway.h"  // DocumentType, SignatureSettings
#include "core/models/flow_state.h"
#include "shared/secure_string.h"

namespace {

using bids::app::PasswordLogin;
using bids::app::ProgressCallback;
using bids::app::ProgressEvent;
using bids::app::ReusableSession;
using bids::app::SessionInput;
using bids::app::SignFlowRequest;
using bids::app::SignFlowResult;
using bids::core::DocumentType;
using bids::core::FlowState;
using bids::shared::SecureString;

// ===========================================================================
// ReusableSession / PasswordLogin — move-only (SecureString dentro, ADR-006)
// ===========================================================================

static_assert(!std::is_copy_constructible_v<ReusableSession>,
              "ReusableSession NAO pode ser copiavel (access_token secreto — ADR-006)");
static_assert(!std::is_copy_assignable_v<ReusableSession>,
              "ReusableSession NAO pode ser copy-assignable (ADR-006)");
static_assert(std::is_nothrow_move_constructible_v<ReusableSession>,
              "ReusableSession deve ser nothrow-move-constructible");

static_assert(!std::is_copy_constructible_v<PasswordLogin>,
              "PasswordLogin NAO pode ser copiavel (client_secret/otp secretos — ADR-006)");
static_assert(!std::is_copy_assignable_v<PasswordLogin>,
              "PasswordLogin NAO pode ser copy-assignable (ADR-006)");
static_assert(std::is_nothrow_move_constructible_v<PasswordLogin>,
              "PasswordLogin deve ser nothrow-move-constructible");

// SessionInput é a variante das duas credenciais — logo, também move-only.
static_assert(!std::is_copy_constructible_v<SessionInput>,
              "SessionInput (variant) NAO pode ser copiavel (contem segredos — ADR-006)");
static_assert(std::is_move_constructible_v<SessionInput>,
              "SessionInput deve ser move-constructible");

// ===========================================================================
// SignFlowRequest — move-only (agrega SessionInput com segredo)
// ===========================================================================

static_assert(!std::is_copy_constructible_v<SignFlowRequest>,
              "SignFlowRequest NAO pode ser copiavel (segredos dentro — ADR-006)");
static_assert(!std::is_copy_assignable_v<SignFlowRequest>,
              "SignFlowRequest NAO pode ser copy-assignable (ADR-006)");
static_assert(std::is_nothrow_move_constructible_v<SignFlowRequest>,
              "SignFlowRequest deve ser nothrow-move-constructible");
static_assert(std::is_nothrow_move_assignable_v<SignFlowRequest>,
              "SignFlowRequest deve ser nothrow-move-assignable");

TEST(SignFlowRequest, AceitaReusableSessionNaVarianteDeCredencial) {
    // Caminho G8/ADR-008: sessão já aberta reaproveitada do keyring.
    // arrange
    ReusableSession sess;
    sess.access_token = SecureString{std::string_view{"token-reusado"}};
    sess.authorization = "VCSchema c29tZS1zY2hlbWE=";
    sess.provider = "SOLUTIHOM";

    SignFlowRequest req;
    req.session = std::move(sess);
    req.document.path = std::filesystem::path{"/home/petrus/contrato.pdf"};
    req.document.type = DocumentType::PdfSignature;
    req.certificate_alias = "CERT:12345678900";
    req.destination_dir = std::filesystem::path{"/home/petrus/Assinados"};

    // assert — a variante guarda ReusableSession
    ASSERT_TRUE(std::holds_alternative<ReusableSession>(req.session));
    EXPECT_EQ(std::get<ReusableSession>(req.session).access_token.view(), "token-reusado");
    EXPECT_EQ(std::get<ReusableSession>(req.session).provider, "SOLUTIHOM");
    EXPECT_EQ(req.document.file_name(), "contrato.pdf");
    EXPECT_EQ(req.certificate_alias, "CERT:12345678900");
}

TEST(SignFlowRequest, AceitaPasswordLoginNaVarianteDeCredencial) {
    // Caminho de autenticar agora (CPF+OTP).
    // arrange
    PasswordLogin login;
    login.client_id = "app-id";
    login.client_secret = SecureString{std::string_view{"app-secret"}};
    login.cpf = "12345678901";
    login.otp = SecureString{std::string_view{"123456"}};
    login.provider = "SOLUTIHOM";

    SignFlowRequest req;
    req.session = std::move(login);
    req.document.path = std::filesystem::path{"foto.png"};
    req.document.type = DocumentType::CmsAttached;

    // assert
    ASSERT_TRUE(std::holds_alternative<PasswordLogin>(req.session));
    const auto& pl = std::get<PasswordLogin>(req.session);
    EXPECT_EQ(pl.cpf, "12345678901");
    EXPECT_EQ(pl.client_secret.view(), "app-secret");
    EXPECT_EQ(pl.otp.view(), "123456");
}

TEST(SignFlowRequest, MovePreservaConteudoNaoSecretoEDestino) {
    // Move-only: o move transfere a credencial e os campos de plano.
    // arrange
    ReusableSession sess;
    sess.access_token = SecureString{std::string_view{"tk"}};
    SignFlowRequest origem;
    origem.session = std::move(sess);
    origem.certificate_alias = "CERT-X";
    origem.destination_dir = std::filesystem::path{"/tmp/out"};
    origem.override_file_name = "renomeado.pdf";

    // act
    SignFlowRequest destino{std::move(origem)};

    // assert
    EXPECT_EQ(destino.certificate_alias, "CERT-X");
    EXPECT_EQ(destino.destination_dir, std::filesystem::path{"/tmp/out"});
    ASSERT_TRUE(destino.override_file_name.has_value());
    EXPECT_EQ(*destino.override_file_name, "renomeado.pdf");
}

// ===========================================================================
// ProgressEvent — SEM segredo, copiável (cruza p/ a UI via Dispatcher, ADR-006)
// ===========================================================================
//
// É o invariante de segurança mais importante deste contrato: o evento que a UI
// recebe NUNCA pode conter SecureString (segredo). Verificado em compile time.

static_assert(std::is_copy_constructible_v<ProgressEvent>,
              "ProgressEvent deve ser copiavel (empacotado p/ o Dispatcher)");
static_assert(std::is_copy_assignable_v<ProgressEvent>,
              "ProgressEvent deve ser copy-assignable");
// Nenhum SecureString deve estar embutido: o std::string `message` é texto JÁ
// sanitizado (ADR-006). Garantia estrutural: o tipo é copiável (SecureString
// não é) — se alguém adicionar um SecureString, o static_assert acima quebra.

TEST(ProgressEvent, DefaultEhIdleSemProgressoSemPolling) {
    // arrange / act
    ProgressEvent ev;

    // assert — estado inicial coerente
    EXPECT_EQ(ev.state, FlowState::Idle);
    EXPECT_DOUBLE_EQ(ev.fraction, 0.0);
    EXPECT_TRUE(ev.message.empty());
    EXPECT_EQ(ev.poll_attempt, 0);
}

TEST(ProgressEvent, PreservaCamposPreenchidos) {
    // arrange / act
    ProgressEvent ev{FlowState::GettingHash, 0.5, "preparando documento", 3};

    // assert
    EXPECT_EQ(ev.state, FlowState::GettingHash);
    EXPECT_DOUBLE_EQ(ev.fraction, 0.5);
    EXPECT_EQ(ev.message, "preparando documento");
    EXPECT_EQ(ev.poll_attempt, 3);
}

TEST(ProgressEvent, CallbackEhInvocavelComEvento) {
    // ProgressCallback = std::function<void(const ProgressEvent&)>.
    // arrange
    FlowState observado = FlowState::Idle;
    ProgressCallback cb = [&observado](const ProgressEvent& e) { observado = e.state; };

    // act
    cb(ProgressEvent{FlowState::SigningHash, 0.7, "assinando", 0});

    // assert
    EXPECT_EQ(observado, FlowState::SigningHash);
}

// ===========================================================================
// SignFlowResult — só dados não-secretos
// ===========================================================================

static_assert(std::is_copy_constructible_v<SignFlowResult>,
              "SignFlowResult deve ser copiavel (sem segredo: token foi p/ keyring/revogado)");

TEST(SignFlowResult, CarregaPathChecksumAliasETcn) {
    // arrange / act
    SignFlowResult res;
    res.saved_path = std::filesystem::path{"/home/petrus/Assinados/contrato-assinado.pdf"};
    res.checksum = "2bb5292b25e540903b088b1343b43de47952ba69";
    res.certificate_alias = "CERT:12345678900";
    res.tcn = "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74";

    // assert
    EXPECT_EQ(res.saved_path.filename(), "contrato-assinado.pdf");
    EXPECT_EQ(res.checksum, "2bb5292b25e540903b088b1343b43de47952ba69");
    EXPECT_EQ(res.certificate_alias, "CERT:12345678900");
    EXPECT_EQ(res.tcn, "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74");
}

}  // namespace
