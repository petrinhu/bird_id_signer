// SPDX-License-Identifier: AGPL-3.0-or-later
//
// G7 — Logica pura do disparo do fluxo de assinatura pela UI (Front), extraida
// para src/ui/sign_flow_ui_logic.h (header-only, namespace bids::ui), testavel
// sem GTK nem rede. TDD red-green-refactor: estes testes travam o contrato do
// wiring SignView->I1 e da tela de resultado (G7) ANTES da casca gtkmm.
//
// Cobre:
//   - document_type_from_extension: tipo automatico por extensao (ADR-013).
//   - validate_request_input: validacao minima (arquivo/cert/destino).
//   - build_sign_flow_request: montagem do SignFlowRequest (move-only) com a
//     sessao reutilizavel (ReusableSession) e o token movido sem copia (ADR-006).
//   - summarize_result: resumo do sucesso para a ResultView.
//   - describe_step_error: titulo/detalhe/retry por StepErrorKind (sanitizado).
//
// Pseudo-dados (CPF/alias/tcn ficticios) cobertos pela Allowlist de tests/*_test.cpp.

#include "ui/sign_flow_ui_logic.h"

#include <filesystem>
#include <string>
#include <variant>

#include <gtest/gtest.h>

#include "app/sign_flow_events.h"
#include "app/sign_flow_request.h"
#include "core/interfaces/i_cess_gateway.h"
#include "core/models/flow_state.h"
#include "shared/secure_string.h"

namespace {

using bids::app::ReusableSession;
using bids::app::SignFlowRequest;
using bids::app::SignFlowResult;
using bids::core::DocumentType;
using bids::core::SignatureSettings;
using bids::core::StepError;
using bids::core::StepErrorKind;
using bids::shared::SecureString;
using bids::ui::build_sign_flow_request;
using bids::ui::describe_step_error;
using bids::ui::document_type_from_extension;
using bids::ui::SignFlowUiInput;
using bids::ui::summarize_result;
using bids::ui::validate_request_input;

// Monta um input minimo valido (arquivo PDF + cert + destino). O token usa um
// pseudo-valor; nenhum segredo real.
SignFlowUiInput make_valid_input(const std::string& file = "/tmp/contrato.pdf") {
    SignFlowUiInput in;
    in.file_path = file;
    in.certificate_alias = "CERT-TESTE:00000000000";
    in.destination_dir = "/tmp/saida";
    in.access_token = SecureString{"pseudo-token-abc"};
    in.authorization = "VCSchema cGZlc3R1ZG8=";
    in.provider = "SOLUTIHOM";
    return in;
}

// ===========================================================================
// document_type_from_extension — tipo automatico (ADR-013)
// ===========================================================================

TEST(DocumentTypeFromExtension, PdfMinusculo_EhPdfSignature) {
    EXPECT_EQ(document_type_from_extension("/home/u/doc.pdf"),
              DocumentType::PdfSignature);
}

TEST(DocumentTypeFromExtension, PdfMaiusculo_EhPdfSignature_CaseInsensitive) {
    EXPECT_EQ(document_type_from_extension("/home/u/DOC.PDF"),
              DocumentType::PdfSignature);
    EXPECT_EQ(document_type_from_extension("/home/u/Relatorio.Pdf"),
              DocumentType::PdfSignature);
}

TEST(DocumentTypeFromExtension, NaoPdf_EhCmsAttached) {
    // ADR-013: qualquer outra extensao cai em CMS-attached (assinatura anexada).
    EXPECT_EQ(document_type_from_extension("/home/u/foto.png"),
              DocumentType::CmsAttached);
    EXPECT_EQ(document_type_from_extension("/home/u/planilha.xlsx"),
              DocumentType::CmsAttached);
    EXPECT_EQ(document_type_from_extension("/home/u/pacote.zip"),
              DocumentType::CmsAttached);
}

TEST(DocumentTypeFromExtension, SemExtensao_EhCmsAttached) {
    EXPECT_EQ(document_type_from_extension("/home/u/README"),
              DocumentType::CmsAttached);
}

TEST(DocumentTypeFromExtension, ExtensaoQueContemPdfMasNaoEhPdf_EhCmsAttached) {
    // ".pdfx" nao e ".pdf" — defesa do contorno (nao casa por prefixo).
    EXPECT_EQ(document_type_from_extension("/home/u/arquivo.pdfx"),
              DocumentType::CmsAttached);
}

// ===========================================================================
// validate_request_input — validacao minima antes de disparar
// ===========================================================================

TEST(ValidateRequestInput, InputCompleto_EhValido) {
    const auto v = validate_request_input(make_valid_input());
    EXPECT_TRUE(v.ok);
    EXPECT_TRUE(v.message.empty());
}

TEST(ValidateRequestInput, SemArquivo_Invalido_MensagemAcionavel) {
    SignFlowUiInput in = make_valid_input();
    in.file_path.clear();
    const auto v = validate_request_input(in);
    EXPECT_FALSE(v.ok);
    EXPECT_FALSE(v.message.empty());
}

TEST(ValidateRequestInput, SemCertificado_Invalido) {
    SignFlowUiInput in = make_valid_input();
    in.certificate_alias.clear();
    const auto v = validate_request_input(in);
    EXPECT_FALSE(v.ok);
    EXPECT_FALSE(v.message.empty());
}

TEST(ValidateRequestInput, SemDestino_Invalido) {
    SignFlowUiInput in = make_valid_input();
    in.destination_dir.clear();
    const auto v = validate_request_input(in);
    EXPECT_FALSE(v.ok);
    EXPECT_FALSE(v.message.empty());
}

// ===========================================================================
// build_sign_flow_request — montagem do request (move-only, ADR-006/008)
// ===========================================================================

TEST(BuildSignFlowRequest, PdfAnexaSettingsEUsaPdfSignature) {
    SignFlowUiInput in = make_valid_input("/tmp/contrato.pdf");
    in.settings.reason = "Aprovacao";  // pseudo-dado
    in.settings.sign_page = 2;

    SignFlowRequest req = build_sign_flow_request(std::move(in));

    EXPECT_EQ(req.document.type, DocumentType::PdfSignature);
    EXPECT_EQ(req.document.path, std::filesystem::path{"/tmp/contrato.pdf"});
    EXPECT_EQ(req.certificate_alias, "CERT-TESTE:00000000000");
    EXPECT_EQ(req.destination_dir, std::filesystem::path{"/tmp/saida"});
    ASSERT_TRUE(req.signature_settings.has_value());
    EXPECT_EQ(req.signature_settings->reason, "Aprovacao");
    EXPECT_EQ(req.signature_settings->sign_page, 2);
}

TEST(BuildSignFlowRequest, NaoPdfNaoAnexaSettings) {
    // ADR-013: para nao-PDF nao emitimos geometria de assinatura visivel.
    SignFlowUiInput in = make_valid_input("/tmp/imagem.png");
    in.settings.reason = "deveria ser ignorado";

    SignFlowRequest req = build_sign_flow_request(std::move(in));

    EXPECT_EQ(req.document.type, DocumentType::CmsAttached);
    EXPECT_FALSE(req.signature_settings.has_value())
        << "nao-PDF nao deve carregar signature_settings";
}

TEST(BuildSignFlowRequest, SessaoVaiComoReusableSessionComTokenEAuthorization) {
    SignFlowUiInput in = make_valid_input();
    SignFlowRequest req = build_sign_flow_request(std::move(in));

    ASSERT_TRUE(std::holds_alternative<ReusableSession>(req.session))
        << "fluxo desktop reusa a sessao (ADR-008)";
    const auto& s = std::get<ReusableSession>(req.session);
    EXPECT_EQ(s.authorization, "VCSchema cGZlc3R1ZG8=");
    EXPECT_EQ(s.provider, "SOLUTIHOM");
    // O token foi MOVIDO para dentro da sessao (sem copia de segredo).
    EXPECT_EQ(s.access_token.view(), "pseudo-token-abc");
}

TEST(BuildSignFlowRequest, TokenEMovido_NaoCopiado_OrigemFicaVazia) {
    // ADR-006: o SecureString do input e movido; a origem nao retem o segredo.
    SignFlowUiInput in = make_valid_input();
    SignFlowRequest req = build_sign_flow_request(std::move(in));
    const auto& s = std::get<ReusableSession>(req.session);
    EXPECT_FALSE(s.access_token.empty());
    // `in` foi consumido por move (std::move acima); seu token deve ter sido
    // esvaziado pela move-assign do SecureString.
    EXPECT_TRUE(in.access_token.empty())  // NOLINT(bugprone-use-after-move)
        << "o token deve ter sido movido para o request, nao copiado";
}

TEST(BuildSignFlowRequest, AuthorizationVazioAindaMontaORequest) {
    // ACHADO documentado: enquanto a persistencia nao guarda o authorization, ele
    // chega vazio. O request ainda e montado (o CESS e quem recusara, se for o caso).
    SignFlowUiInput in = make_valid_input();
    in.authorization.clear();
    SignFlowRequest req = build_sign_flow_request(std::move(in));
    const auto& s = std::get<ReusableSession>(req.session);
    EXPECT_TRUE(s.authorization.empty());
}

// ===========================================================================
// summarize_result — resumo do sucesso (ResultView / G7)
// ===========================================================================

TEST(SummarizeResult, ExtraiPathNomeAliasChecksumTcn) {
    SignFlowResult r;
    r.saved_path = "/home/u/saida/contrato-assinado.pdf";
    r.certificate_alias = "CERT-TESTE:00000000000";
    r.checksum = "2bb5292b25e5";
    r.tcn = "3d7a7ab3-4a3f";

    const auto s = summarize_result(r);
    EXPECT_EQ(s.saved_path, "/home/u/saida/contrato-assinado.pdf");
    EXPECT_EQ(s.file_name, "contrato-assinado.pdf");
    EXPECT_EQ(s.certificate_alias, "CERT-TESTE:00000000000");
    EXPECT_EQ(s.checksum, "2bb5292b25e5");
    EXPECT_EQ(s.tcn, "3d7a7ab3-4a3f");
}

TEST(SummarizeResult, CamposVaziosViramTraco) {
    SignFlowResult r;
    r.saved_path = "/home/u/saida/doc.pdf";
    // checksum/tcn/alias vazios
    const auto s = summarize_result(r);
    EXPECT_EQ(s.checksum, "-");
    EXPECT_EQ(s.tcn, "-");
    EXPECT_EQ(s.certificate_alias, "-");
    EXPECT_EQ(s.file_name, "doc.pdf");
}

TEST(SummarizeResult, PathSemNomeUsaRotuloGenerico) {
    SignFlowResult r;
    r.saved_path = "/home/u/saida/";  // termina em separador -> filename vazio
    const auto s = summarize_result(r);
    EXPECT_FALSE(s.file_name.empty());
}

// ===========================================================================
// describe_step_error — apresentacao do erro (ResultView / G7)
// ===========================================================================

TEST(DescribeStepError, NetworkUnavailable_OfereceRetry) {
    StepError e{StepErrorKind::NetworkUnavailable,
                "Nao foi possivel conectar ao servico.", true};
    const auto p = describe_step_error(e);
    EXPECT_FALSE(p.title.empty());
    EXPECT_EQ(p.detail, "Nao foi possivel conectar ao servico.");
    EXPECT_TRUE(p.offer_retry);
}

TEST(DescribeStepError, Transient_OfereceRetry) {
    StepError e{StepErrorKind::Transient, "Tente novamente.", true};
    const auto p = describe_step_error(e);
    EXPECT_TRUE(p.offer_retry);
    EXPECT_EQ(p.detail, "Tente novamente.");
}

TEST(DescribeStepError, Permanent_NaoOfereceRetryCego) {
    StepError e{StepErrorKind::Permanent, "Dado invalido.", false};
    const auto p = describe_step_error(e);
    EXPECT_FALSE(p.offer_retry)
        << "erro permanente nao deve sugerir repetir igual";
    EXPECT_EQ(p.detail, "Dado invalido.");
}

TEST(DescribeStepError, MensagemVazia_UsaFallbackNaoVazio) {
    StepError e{StepErrorKind::Transient, "", true};
    const auto p = describe_step_error(e);
    EXPECT_FALSE(p.detail.empty()) << "nunca exibir detalhe vazio";
}

}  // namespace
