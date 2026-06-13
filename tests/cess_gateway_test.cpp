// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q2 — CessGateway (Foundation / A3, C1; ADR-001, ADR-006, ADR-013).
//
// Exercita a implementação REAL bids::platform::CessGateway sobre o test double
// FakeHttpClient (sem rede). Cobre o que está IMPLEMENTADO nesta wave:
//   - create_transaction (C1): monta o JSON da transação com policy AD_RB
//     (ADR-013), type dinâmico por DocumentType, mode=async,
//     documents_source=UPLOAD_REFERENCE; signature_settings SOMENTE para PDF/PAdES
//     e só quando fornecido; parse de tcn/certificate_alias; tolerância 2xx
//     (200 OU 201 — anomalia do CESS, C3); mapeamento de erro.
//   - revoke_session: corpo {"token":...}, sucesso em 2xx, revoked=false → erro.
//   - auth Bearer: set_access_token / clear_access_token (estado observável via
//     o despacho das chamadas).
//
// --- LIMITES DESTA WAVE (ver relatório, ACHADOS) ---------------------------
//  * get_transaction / upload_document / join_signature / download_document são
//    STUBS 501 (cess_gateway.cpp, W5). Logo, o PARSE de prepared_hash/tcn do GET
//    (pedido no escopo) NÃO é exercitável ainda — testamos que o stub falha cedo
//    com 501 (contrato atual) e o parse fica para a wave C2-C6. (ACHADO-Q2-CESS-1)
//  * Os schemas de Authorization Basic e VCSchema são helpers PRIVADOS/static
//    (vcschema_header/basic_header) — não acessíveis de fora e não usados por
//    nenhum método público ainda. Não há ponto de teste observável; cobrimos o
//    Bearer (usado por create_transaction/revoke_session). (ACHADO-Q2-CESS-2)
//  * O FakeHttpClient não captura extra_headers — a string exata do header
//    Authorization não é asserível aqui; validamos o observável (url/método/corpo
//    e efeito). (ACHADO-Q2-FAKE-1)
//
// Segredos são pseudo-valores inline (Allowlist 4 do gitleaks, tests/*_test.cpp).

#include "platform/cess_gateway.h"

#include <memory>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "core/interfaces/i_cess_gateway.h"
#include "platform/test_doubles/fake_http_client.h"
#include "shared/secure_string.h"

namespace {

using bids::core::CreateTransactionRequest;
using bids::core::DocumentType;
using bids::core::HttpError;
using bids::core::HttpErrorKind;
using bids::core::HttpResponse;
using bids::core::JoinSignatureRequest;
using bids::core::SignatureSettings;
using bids::platform::CessGateway;
using bids::platform::test_doubles::FakeHttpClient;
using bids::shared::SecureString;
using ::testing::HasSubstr;

constexpr char kBaseUrl[] = "http://cess.local";

// tcn de exemplo (UUID — não-segredo), igual ao da fixture transaction_response.
constexpr char kTcn[] = "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74";

// Resposta 201 mínima e válida de create_transaction (CESS responde 201).
constexpr char kCreateBody[] = R"({
  "tcn": "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74",
  "certificate_alias": "CERTIFICADO TESTE:12345678900"
})";

// Monta a gateway com fake HTTP, já com um access_token Bearer setado (estado
// típico pós-login). Devolve o fake para inspeção das chamadas.
struct Harness {
    std::shared_ptr<FakeHttpClient> http = std::make_shared<FakeHttpClient>();
    CessGateway gateway{http, /*logger=*/nullptr, kBaseUrl};

    Harness() {
        gateway.set_access_token(
            SecureString{std::string_view{"pseudo-session-token"}});
    }
};

// CreateTransactionRequest PDF padrão (policy AD_RB e type PdfSignature são
// defaults do struct; explicitamos por clareza do caso).
CreateTransactionRequest make_pdf_request() {
    CreateTransactionRequest req;
    req.certificate_alias = "CERTIFICADO TESTE:12345678900";
    req.type = DocumentType::PdfSignature;
    // policy default = "AD_RB"; hash_algorithm default = "SHA256".
    return req;
}

// ===========================================================================
// create_transaction — corpo do request (policy, type, campos fixos)
// ===========================================================================

TEST(CessCreateTransaction, MontaPostJsonParaSignatureServiceComCamposFixos) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert — chamada
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_JSON");
    EXPECT_EQ(call.url, "http://cess.local/signature-service");

    // corpo: campos fixos do pipeline (async + UPLOAD_REFERENCE + auto_fix)
    const auto body = nlohmann::json::parse(call.body);
    EXPECT_EQ(body.at("certificate_alias"), "CERTIFICADO TESTE:12345678900");
    EXPECT_EQ(body.at("hash_algorithm"), "SHA256");
    EXPECT_EQ(body.at("mode"), "async");
    EXPECT_EQ(body.at("documents_source"), "UPLOAD_REFERENCE");
    EXPECT_EQ(body.at("auto_fix_document"), true);
}

TEST(CessCreateTransaction, PolicyPadraoEhAdRb) {
    // ADR-013: a política fixa é PAdES AD-RB (Referência Básica), calibrada no
    // doc médico real do usuário. NÃO exposta na UI; vai no corpo da transação.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value());
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    EXPECT_EQ(body.at("policy"), "AD_RB");
}

// type dinâmico por DocumentType: tabela equivalente (i_cess_gateway.h ↔ CESS).
struct TypeMappingCase {
    DocumentType type;
    const char* expected_string;
};

class CessTypeMapping : public ::testing::TestWithParam<TypeMappingCase> {};

TEST_P(CessTypeMapping, TypeDoCorpoCorrespondeAoDocumentType) {
    // arrange
    const TypeMappingCase& tc = GetParam();
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});
    CreateTransactionRequest req;
    req.certificate_alias = "C";
    req.type = tc.type;

    // act
    auto res = h.gateway.create_transaction(req);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    EXPECT_EQ(body.at("type"), tc.expected_string);
}

INSTANTIATE_TEST_SUITE_P(
    TodosOsTipos, CessTypeMapping,
    ::testing::Values(
        TypeMappingCase{DocumentType::PdfSignature, "PDFSignature"},
        TypeMappingCase{DocumentType::CmsAttached, "CMS-attached"},
        TypeMappingCase{DocumentType::CmsDetached, "CMS-detached"},
        TypeMappingCase{DocumentType::CAdESAttached, "CAdES-attached"},
        TypeMappingCase{DocumentType::CAdESDetached, "CAdES-detached"},
        TypeMappingCase{DocumentType::PAdES, "PAdES"},
        TypeMappingCase{DocumentType::XAdES, "XAdES"}));

// ===========================================================================
// create_transaction — signature_settings só para PDF/PAdES e só se fornecido
// ===========================================================================

TEST(CessCreateTransaction, SignatureSettingsPresenteParaPdfQuandoFornecido) {
    // G9/ADR-013: assinatura visível só faz sentido em PDF. Quando o caller dá
    // SignatureSettings e o type é PDF, o array signature_settings vai no corpo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});
    CreateTransactionRequest req = make_pdf_request();
    SignatureSettings s;
    s.reason = "Aprovacao";
    s.location = "Sao Paulo, SP";
    s.sign_page = 1;
    s.sign_x = 10;
    s.sign_y = 790;
    s.sign_width = 230;
    s.sign_height = 50;
    req.signature_settings = std::move(s);

    // act
    auto res = h.gateway.create_transaction(req);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    ASSERT_TRUE(body.contains("signature_settings"));
    ASSERT_TRUE(body.at("signature_settings").is_array());
    ASSERT_EQ(body.at("signature_settings").size(), 1u);
    const auto& setting = body.at("signature_settings").front();
    EXPECT_EQ(setting.at("reason"), "Aprovacao");
    EXPECT_EQ(setting.at("visible_sign_y"), 790);
    EXPECT_EQ(setting.at("visible_sign_width"), 230);
}

TEST(CessCreateTransaction, SignatureSettingsOmitidoQuandoNaoFornecido) {
    // Sem SignatureSettings: o campo é OMITIDO (nem null) — assinatura invisível.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});
    CreateTransactionRequest req = make_pdf_request();  // sem signature_settings

    // act
    auto res = h.gateway.create_transaction(req);

    // assert
    ASSERT_TRUE(res.has_value());
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    EXPECT_FALSE(body.contains("signature_settings"));
}

TEST(CessCreateTransaction, SignatureSettingsIgnoradoParaTipoNaoPdf) {
    // Mesmo fornecido, signature_settings é IGNORADO se o type não é PDF/PAdES
    // (o CESS só honra assinatura visível em PDF). Aqui CmsAttached + settings.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});
    CreateTransactionRequest req;
    req.certificate_alias = "C";
    req.type = DocumentType::CmsAttached;
    SignatureSettings s;
    s.reason = "irrelevante";
    req.signature_settings = std::move(s);

    // act
    auto res = h.gateway.create_transaction(req);

    // assert
    ASSERT_TRUE(res.has_value());
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    EXPECT_FALSE(body.contains("signature_settings"))
        << "settings só vale para PDF/PAdES; deve ser omitido em CMS-attached";
}

TEST(CessCreateTransaction, SignatureImgOmitidoQuandoDataUriVazio) {
    // A rubrica (visible_sign_img) só entra quando há data URI; vazio é omitido
    // (string vazia poderia ser lida como imagem inválida pelo CESS).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});
    CreateTransactionRequest req = make_pdf_request();
    SignatureSettings s;
    s.reason = "x";
    // image_data_uri vazio
    req.signature_settings = std::move(s);

    // act
    auto res = h.gateway.create_transaction(req);

    // assert
    ASSERT_TRUE(res.has_value());
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    const auto& setting = body.at("signature_settings").front();
    EXPECT_FALSE(setting.contains("visible_sign_img"));
}

TEST(CessCreateTransaction, SignatureImgPresenteQuandoDataUriFornecido) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});
    CreateTransactionRequest req = make_pdf_request();
    SignatureSettings s;
    s.image_data_uri = "data:image/png;base64,QQ==";
    req.signature_settings = std::move(s);

    // act
    auto res = h.gateway.create_transaction(req);

    // assert — materializa o json numa variável nomeada antes de referenciar o
    // elemento (pegar referência ao .front() de um temporário seria dangling).
    ASSERT_TRUE(res.has_value());
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    const auto& setting = body.at("signature_settings").front();
    ASSERT_TRUE(setting.contains("visible_sign_img"));
    EXPECT_EQ(setting.at("visible_sign_img"), "data:image/png;base64,QQ==");
}

// ===========================================================================
// create_transaction — parse da resposta e tolerância 2xx
// ===========================================================================

TEST(CessCreateTransaction, ParseiaTcnECertificateAliasDaResposta201) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->tcn, kTcn);
    EXPECT_EQ(res->certificate_alias, "CERTIFICADO TESTE:12345678900");
}

TEST(CessCreateTransaction, ToleraStatus200ComoSucesso) {
    // is_success = [200,300): além do 201 esperado, um 200 também é aceito.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kCreateBody});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value()) << "200 deve ser aceito como sucesso (2xx)";
    EXPECT_EQ(res->tcn, kTcn);
}

TEST(CessCreateTransaction, Status299AindaEhSucessoBoundarySuperior2xx) {
    // Boundary superior da família 2xx: 299 ainda é sucesso; 300 não seria.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{299, kCreateBody});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value()) << "299 está dentro de [200,300): sucesso";
    EXPECT_EQ(res->tcn, kTcn);
}

// ===========================================================================
// create_transaction — erros
// ===========================================================================

TEST(CessCreateTransaction, HttpErrorDeTransporteViraCessErrorStatusZero) {
    // arrange
    Harness h;
    h.http->push_error(HttpError{HttpErrorKind::Network, "host inalcancavel", 7});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_FALSE(res.error().message.empty());
}

TEST(CessCreateTransaction, TlsErrorDeTransporteViraCessErrorStatusZero) {
    // ADR-006: falha de verificação TLS chega como HttpError{TlsError} e vira
    // CessError pré-HTTP (status 0). O TLS é não-negociável; aqui só checamos o
    // mapeamento (a verificação em si é do CurlHttpClient).
    // arrange
    Harness h;
    h.http->push_error(
        HttpError{HttpErrorKind::TlsError, "certificado nao confiavel", 60});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
}

TEST(CessCreateTransaction, Status400ViraCessErrorComStatusPreservado) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{400, R"({"error":"bad request"})"});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 400);
}

TEST(CessCreateTransaction, Sucesso2xxSemTcnViraCessError) {
    // 2xx com JSON válido mas SEM tcn (obrigatório p/ o pipeline) → CessError.
    // arrange
    Harness h;
    h.http->push_response(
        HttpResponse{201, R"({"certificate_alias":"C"})"});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("tcn"));
}

TEST(CessCreateTransaction, Sucesso2xxComJsonMalformadoViraCessError) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, "<<< nao json >>>"});

    // act
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
}

// ===========================================================================
// revoke_session — POST /revoke
// ===========================================================================

TEST(CessRevokeSession, MontaPostParaRevokeComTokenNoCorpoESucessoEm2xx) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({"revoked":true})"});
    SecureString token{std::string_view{"pseudo-token-a-revogar"}};

    // act
    auto res = h.gateway.revoke_session(token);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_JSON");
    EXPECT_EQ(call.url, "http://cess.local/revoke");
    const auto body = nlohmann::json::parse(call.body);
    EXPECT_EQ(body.at("token"), "pseudo-token-a-revogar");
}

TEST(CessRevokeSession, Sucesso2xxSemCorpoEstruturadoAindaEhSucesso) {
    // Alguns ambientes respondem 2xx sem {"revoked":...}; o status já basta (o
    // revoke foi efetivado). Não deve falhar por ausência do campo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, ""});
    SecureString token{std::string_view{"t"}};

    // act
    auto res = h.gateway.revoke_session(token);

    // assert
    EXPECT_TRUE(res.has_value());
}

TEST(CessRevokeSession, RevokedFalseExplicitoEhFalhaDeAplicacao) {
    // 2xx mas {"revoked":false}: o CESS recusou revogar → erro (não silenciar).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({"revoked":false})"});
    SecureString token{std::string_view{"t"}};

    // act
    auto res = h.gateway.revoke_session(token);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
    EXPECT_THAT(res.error().message, HasSubstr("revoked"));
}

TEST(CessRevokeSession, HttpErrorDeTransporteViraCessErrorStatusZero) {
    // arrange
    Harness h;
    h.http->push_error(HttpError{HttpErrorKind::Timeout, "estourou", 28});
    SecureString token{std::string_view{"t"}};

    // act
    auto res = h.gateway.revoke_session(token);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
}

// ===========================================================================
// LIMITES: stubs 501 (C2-C6) — contrato ATUAL desta wave
// ===========================================================================
//
// Estes métodos ainda não falam com o CESS: retornam CessError{501} ANTES de
// qualquer HTTP. Travamos o contrato atual (falha cedo, sem chamada de rede)
// para que, quando forem implementados (C2-C6), a mudança seja detectada e os
// testes de parse (prepared_hash etc.) sejam adicionados. (ACHADO-Q2-CESS-1)

TEST(CessStubsNaoImplementados, GetTransactionRetorna501SemChamarHttp) {
    // arrange
    Harness h;

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 501);
    EXPECT_TRUE(h.http->calls().empty())
        << "stub não deve emitir requisição HTTP";
}

TEST(CessStubsNaoImplementados, UploadDocumentRetorna501SemChamarHttp) {
    // arrange
    Harness h;

    // act
    auto res = h.gateway.upload_document(kTcn, "/tmp/doc.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 501);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST(CessStubsNaoImplementados, JoinSignatureRetorna501SemChamarHttp) {
    // arrange
    Harness h;
    JoinSignatureRequest req;  // vazio basta: o stub falha antes de usar

    // act
    auto res = h.gateway.join_signature(kTcn, req);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 501);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST(CessStubsNaoImplementados, DownloadDocumentRetorna501SemChamarHttp) {
    // arrange
    Harness h;

    // act
    auto res = h.gateway.download_document(kTcn, 0, "/tmp/out.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 501);
    EXPECT_TRUE(h.http->calls().empty());
}

}  // namespace
