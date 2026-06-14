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
//   - upload_document (C2): POST multipart /file-transfer/<tcn>/eot/<sig_id>,
//     campo "document"; parse de eot/executed_mode; tolerância 2xx (200 E 201);
//     validação de arquivo na borda (existe/regular/legível) e teto de tamanho
//     (defense-in-depth anti-DoS — recusa SEM chamar HTTP); mapeamento de erro.
//   - revoke_session: corpo {"token":...}, sucesso em 2xx, revoked=false → erro.
//   - auth Bearer: set_access_token / clear_access_token (estado observável via
//     o despacho das chamadas).
//
// --- LIMITES DESTA WAVE (ver relatório, ACHADOS) ---------------------------
//  * get_transaction / join_signature / download_document seguem STUBS 501
//    (cess_gateway.cpp). O parse de prepared_hash/tcn do GET fica para C3.
//    (ACHADO-Q2-CESS-1)
//  * Os schemas de Authorization Basic e VCSchema são helpers PRIVADOS/static
//    (vcschema_header/basic_header) — não acessíveis de fora e não usados por
//    nenhum método público ainda. Não há ponto de teste observável; cobrimos o
//    Bearer (usado por create_transaction/upload_document/revoke_session).
//    (ACHADO-Q2-CESS-2)
//  * O FakeHttpClient não captura extra_headers — a string exata do header
//    Authorization não é asserível aqui; validamos o observável (url/método/corpo
//    /field/file_path e efeito). (ACHADO-Q2-FAKE-1)
//
// Segredos são pseudo-valores inline (Allowlist 4 do gitleaks, tests/*_test.cpp).

#include "platform/cess_gateway.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "core/interfaces/i_cess_gateway.h"
#include "platform/logger.h"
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
using bids::platform::ILogger;
using bids::platform::LogLevel;
using bids::platform::test_doubles::FakeHttpClient;
using bids::shared::SecureString;
using ::testing::HasSubstr;

constexpr char kBaseUrl[] = "http://cess.local";

// Logger de captura (test double de ILogger). Acumula as mensagens JÁ
// sanitizadas (o gateway chama Redactor::sanitize antes de passar ao logger) p/
// asserir que metadados de contrato — como o status HTTP exato (C3) — aparecem
// no log. Não persiste nada; só guarda em memória.
class CapturingLogger : public ILogger {
public:
    void log(LogLevel /*level*/, std::string_view msg) override {
        messages_.emplace_back(msg);
    }

    // true se ALGUMA mensagem logada contém `needle` como substring.
    [[nodiscard]] bool contains(std::string_view needle) const {
        for (const auto& m : messages_) {
            if (m.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

private:
    std::vector<std::string> messages_;
};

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
// upload_document — POST /file-transfer/<tcn>/eot/<sig_id>  (C2)
// ===========================================================================
//
// O upload lida com um arquivo REAL no disco (o CESS faz streaming via
// curl_mime a partir do path). A borda do gateway valida o arquivo (existe /
// regular / legível) e aplica um TETO de tamanho (defense-in-depth anti-DoS)
// ANTES de chamar HTTP. Testes usam arquivos temporários determinísticos.

namespace fs = std::filesystem;

// Cria um arquivo temporário com `n` bytes 'A'. Devolve o caminho. Os arquivos
// vivem no diretório temp do sistema sob um subdir único por teste e são
// removidos pelo destrutor do fixture.
class CessUpload : public ::testing::Test {
protected:
    void SetUp() override {
        dir_ = fs::temp_directory_path() /
               ("bids_upload_test_" +
                std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        fs::create_directories(dir_);
    }
    void TearDown() override {
        std::error_code ec;
        fs::remove_all(dir_, ec);  // best-effort; não falha o teste
    }

    [[nodiscard]] fs::path make_file(const std::string& name,
                                     std::size_t n_bytes) {
        const fs::path p = dir_ / name;
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        const std::string chunk(n_bytes, 'A');
        out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        out.close();
        return p;
    }

    fs::path dir_;
};

TEST_F(CessUpload, MontaPostMultipartParaFileTransferComCampoDocument) {
    // URL = /file-transfer/<tcn>/eot/<sig_id>; campo do form = "document".
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201, R"({"tcn":"t","eot":true,"executed_mode":"batch"})"});
    const fs::path file = make_file("contrato.pdf", 1024);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string(), "default");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_MULTIPART");
    EXPECT_EQ(call.url,
              "http://cess.local/file-transfer/" + std::string(kTcn) +
                  "/eot/default");
    EXPECT_EQ(call.field, "document");
    EXPECT_EQ(call.body, file.string());  // file_path despachado ao transporte
}

TEST_F(CessUpload, SigIdCustomizadoVaiNaUrl) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201, R"({"tcn":"t","eot":true,"executed_mode":"batch"})"});
    const fs::path file = make_file("doc.bin", 16);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string(), "outro-setting");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(h.http->calls().front().url,
              "http://cess.local/file-transfer/" + std::string(kTcn) +
                  "/eot/outro-setting");
}

TEST_F(CessUpload, SigIdDefaultQuandoOmitido) {
    // O default "default" do parâmetro deve compor a URL sem o caller informar.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201, R"({"tcn":"t","eot":true,"executed_mode":"batch"})"});
    const fs::path file = make_file("doc.bin", 8);

    // act — sig_id omitido
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(h.http->calls().front().url,
              "http://cess.local/file-transfer/" + std::string(kTcn) +
                  "/eot/default");
}

TEST_F(CessUpload, Sucesso201ParseiaEotTrueEExecutedMode) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201, R"({"tcn":"t","eot":true,"executed_mode":"batch"})"});
    const fs::path file = make_file("doc.pdf", 256);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(res->eot);
    EXPECT_EQ(res->executed_mode, "batch");
}

TEST_F(CessUpload, EotFalseEhParseadoComoFalse) {
    // <eot>="continue" no upload → o CESS responde eot:false (mais batches por
    // vir). O parse deve refletir isso fielmente.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201, R"({"tcn":"t","eot":false,"executed_mode":"batch"})"});
    const fs::path file = make_file("doc.pdf", 64);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(res->eot);
}

TEST_F(CessUpload, ToleraStatus200ComoSucesso) {
    // Tolerância 2xx: além do 201 do CESS, um 200 também é sucesso (a porta não
    // compara status == 201). (nota de contrato do header)
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200, R"({"tcn":"t","eot":true,"executed_mode":"batch"})"});
    const fs::path file = make_file("doc.pdf", 32);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_TRUE(res.has_value()) << "200 deve ser aceito como sucesso (2xx)";
    EXPECT_TRUE(res->eot);
}

TEST_F(CessUpload, ExecutedModeAusenteEmSucessoNaoFalha) {
    // executed_mode é metadado informativo (não-essencial p/ o pipeline). Um 2xx
    // com eot mas sem executed_mode não deve falhar — campo opcional, vira "".
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, R"({"tcn":"t","eot":true})"});
    const fs::path file = make_file("doc.pdf", 32);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(res->eot);
    EXPECT_TRUE(res->executed_mode.empty());
}

TEST_F(CessUpload, Status413ViraCessErrorComStatusPreservado) {
    // Servidor recusa por tamanho (Payload Too Large) — erro de aplicação com o
    // status preservado para diagnóstico. Aqui o arquivo está abaixo do teto
    // local; quem recusa é o CESS.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{413, R"({"error":"too large"})"});
    const fs::path file = make_file("doc.pdf", 128);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 413);
}

TEST_F(CessUpload, Status500ViraCessErrorComStatusPreservado) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{500, R"({"error":"boom"})"});
    const fs::path file = make_file("doc.pdf", 128);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 500);
}

TEST_F(CessUpload, HttpErrorDeTransporteViraCessErrorStatusZero) {
    // Rede indisponível durante o upload → CessError pré-HTTP (status 0).
    // arrange
    Harness h;
    h.http->push_error(
        HttpError{HttpErrorKind::Network, "host inalcancavel", 7});
    const fs::path file = make_file("doc.pdf", 128);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_FALSE(res.error().message.empty());
}

TEST_F(CessUpload, Sucesso2xxComJsonMalformadoViraCessError) {
    // Parse defensivo (fail-secure): 2xx com corpo que não é JSON → erro cedo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, "<<< nao json >>>"});
    const fs::path file = make_file("doc.pdf", 64);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
}

TEST_F(CessUpload, Sucesso2xxSemCampoEotObrigatorioViraCessError) {
    // eot é o sinal de confirmação do transfer — campo obrigatório. 2xx com JSON
    // válido mas sem eot é contrato quebrado → falha cedo (fail-secure).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, R"({"tcn":"t"})"});
    const fs::path file = make_file("doc.pdf", 64);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("eot"));
}

TEST_F(CessUpload, EotComTipoErradoViraCessError) {
    // eot presente mas não-booleano (ex.: string) — campo malformado é sinal de
    // contrato quebrado, não silenciamos (get_bool falha). (fail-secure)
    // arrange
    Harness h;
    h.http->push_response(
        HttpResponse{201, R"({"tcn":"t","eot":"sim","executed_mode":"batch"})"});
    const fs::path file = make_file("doc.pdf", 64);

    // act
    auto res = h.gateway.upload_document(kTcn, file.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
}

TEST_F(CessUpload, ArquivoInexistenteRecusaSemChamarHttp) {
    // Validação na borda: arquivo que não existe → erro claro, SEM gastar
    // conexão (fail-fast). status 0 (pré-HTTP, falha local).
    // arrange
    Harness h;
    const fs::path missing = dir_ / "nao_existe.pdf";

    // act
    auto res = h.gateway.upload_document(kTcn, missing.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "arquivo inexistente não deve emitir requisição HTTP";
}

TEST_F(CessUpload, DiretorioNoLugarDeArquivoRecusaSemChamarHttp) {
    // Um diretório não é arquivo regular → recusa na borda, sem HTTP.
    // arrange
    Harness h;

    // act — passa o próprio diretório do fixture
    auto res = h.gateway.upload_document(kTcn, dir_.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST_F(CessUpload, CaminhoVazioRecusaSemChamarHttp) {
    // arrange
    Harness h;

    // act
    auto res = h.gateway.upload_document(kTcn, "");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST_F(CessUpload, ArquivoVazioRecusaSemChamarHttp) {
    // Arquivo de 0 bytes não tem o que assinar → recusa na borda, sem HTTP.
    // arrange
    Harness h;
    const fs::path empty = make_file("vazio.pdf", 0);

    // act
    auto res = h.gateway.upload_document(kTcn, empty.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST_F(CessUpload, ExcedeTetoDeTamanhoRecusaSemChamarHttp) {
    // Defense-in-depth (anti-DoS / S5): arquivo acima do teto configurado é
    // recusado ANTES de qualquer HTTP. Usa um teto minúsculo para não precisar
    // criar um arquivo grande em disco.
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, /*logger=*/nullptr, kBaseUrl, /*max_upload_bytes=*/100};
    gw.set_access_token(SecureString{std::string_view{"pseudo-session-token"}});
    const fs::path big = make_file("grande.bin", 200);  // > teto de 100

    // act
    auto res = gw.upload_document(kTcn, big.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(http->calls().empty())
        << "acima do teto não deve emitir requisição HTTP";
}

TEST_F(CessUpload, NoTetoExatoEhAceito) {
    // Boundary: arquivo com tamanho == teto é aceito (limite inclusivo); só
    // estritamente acima é recusado.
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, /*logger=*/nullptr, kBaseUrl, /*max_upload_bytes=*/100};
    gw.set_access_token(SecureString{std::string_view{"pseudo-session-token"}});
    http->push_response(HttpResponse{
        201, R"({"tcn":"t","eot":true,"executed_mode":"batch"})"});
    const fs::path at_limit = make_file("exato.bin", 100);  // == teto

    // act
    auto res = gw.upload_document(kTcn, at_limit.string());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(http->calls().size(), 1u);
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
// get_transaction — GET /signature-service/<tcn>  (C3)
// ===========================================================================
//
// Lê UMA vez o estado da transação e extrai o prepared_hash de cada documento
// (o hex que vai ao Bird-ID em C4). É leitura única: NÃO faz polling/retry — em
// async um documento pode vir PENDING sem prepared_hash; o polling até o hash
// ficar pronto é do orquestrador (I1, wave futura). Aqui só reflete fielmente o
// que foi lido. Tolera TODA a família 2xx (o CESS responde 201 nesse GET —
// anomalia de contrato) e loga o status HTTP exato (via Redactor/logger) para
// confirmar o comportamento em homologação. Há DOIS "status": o HTTP (2xx) e o
// campo "status" DENTRO do corpo (vai p/ TransactionStatus.status). Não confundir.

// Corpo de sucesso "rico": múltiplos documentos, um com prepared_hash pronto e
// outro PENDING (sem hash). Espelha o contrato do CESS (ver CLAUDE.md §3).
constexpr char kGetBodyDoisDocs[] = R"({
  "tcn": "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74",
  "certificate_alias": "CERTIFICADO TESTE:12345678900",
  "type": "PDFSignature",
  "hash_algorithm": "SHA256",
  "status": 200,
  "eot": true,
  "documents": [
    {
      "id": 0,
      "original_file_name": "contrato.pdf",
      "status": "SIGNED",
      "lifetime": 86372,
      "result": "http://cess.local/file-transfer/3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74/0",
      "checksum": "2bb5292b25e540903b088b1343b43de47952ba69",
      "prepared_hash": "aabbccdd11223344556677889900aabb",
      "prepared_result": "http://cess.local/prepared/0",
      "prepared_checksum": "sha256:doc0"
    },
    {
      "id": 1,
      "original_file_name": "anexo.pdf",
      "status": "PENDING"
    }
  ]
})";

TEST(CessGetTransaction, MontaGetParaSignatureServiceComTcnNaUrl) {
    // URL = /signature-service/<tcn>; método GET (idempotente — leitura).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kGetBodyDoisDocs});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "GET");
    EXPECT_EQ(call.url,
              "http://cess.local/signature-service/" + std::string(kTcn));
}

TEST(CessGetTransaction, ParseiaTcnStatusDoCorpoEEotDaResposta) {
    // O campo "status" do CORPO (200) vira TransactionStatus.status — distinto do
    // status HTTP (201). eot e tcn idem.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kGetBodyDoisDocs});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->tcn, kTcn);
    EXPECT_EQ(res->status, 200);  // do CORPO, não o HTTP 201
    EXPECT_TRUE(res->eot);
}

TEST(CessGetTransaction, ExtraiPreparedHashDoDocumentoPronto) {
    // O prepared_hash é o objetivo de C3: o hex que vai ao Bird-ID (C4).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kGetBodyDoisDocs});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(res->documents.size(), 2u);
    const auto& doc0 = res->documents.front();
    EXPECT_EQ(doc0.id, 0);
    EXPECT_EQ(doc0.original_file_name, "contrato.pdf");
    EXPECT_EQ(doc0.status, "SIGNED");
    EXPECT_EQ(doc0.prepared_hash, "aabbccdd11223344556677889900aabb");
    EXPECT_EQ(doc0.prepared_checksum, "sha256:doc0");
    EXPECT_EQ(doc0.result,
              "http://cess.local/file-transfer/"
              "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74/0");
}

TEST(CessGetTransaction, MultiplosDocumentosSaoTodosParseados) {
    // O array documents[] pode ter N itens; todos devem aparecer no resultado,
    // na ordem.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kGetBodyDoisDocs});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(res->documents.size(), 2u);
    EXPECT_EQ(res->documents[0].id, 0);
    EXPECT_EQ(res->documents[1].id, 1);
    EXPECT_EQ(res->documents[1].original_file_name, "anexo.pdf");
}

TEST(CessGetTransaction, DocumentoPendingSemPreparedHashTemCampoVazioNaoErro) {
    // async: um documento PENDING legitimamente NÃO tem prepared_hash ainda. Isso
    // é estado válido (o orquestrador fará polling depois), NÃO erro: o campo
    // vira string vazia. O mesmo p/ prepared_checksum/result/original ausentes.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kGetBodyDoisDocs});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(res->documents.size(), 2u);
    const auto& doc1 = res->documents.back();
    EXPECT_EQ(doc1.id, 1);
    EXPECT_EQ(doc1.status, "PENDING");
    EXPECT_TRUE(doc1.prepared_hash.empty())
        << "PENDING sem prepared_hash é estado válido, não erro";
    EXPECT_TRUE(doc1.prepared_checksum.empty());
    EXPECT_TRUE(doc1.result.empty());
}

TEST(CessGetTransaction, ToleraStatus200ComoSucesso) {
    // Tolerância 2xx: além do 201 do CESS, um 200 também é sucesso (a porta não
    // compara status == 201). (nota de contrato do header)
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kGetBodyDoisDocs});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << "200 deve ser aceito como sucesso (2xx)";
    EXPECT_EQ(res->documents.front().prepared_hash,
              "aabbccdd11223344556677889900aabb");
}

TEST(CessGetTransaction, ToleraStatus201ComoSucesso) {
    // O caso REAL documentado do CESS: este GET responde 201. Deve ser sucesso.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kGetBodyDoisDocs});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << "201 é o status real do CESS neste GET";
    EXPECT_EQ(res->status, 200);
}

TEST(CessGetTransaction, LogaOStatusHttpExatoRecebido) {
    // Contrato C3: logar o status HTTP EXATO ajuda a confirmar a anomalia (201)
    // em homologação. Usamos um logger de captura para asserir que o número cru
    // aparece no log (sanitizado). Aqui um 201 deve aparecer textual no log.
    // arrange
    CapturingLogger log;
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, &log, kBaseUrl};
    gw.set_access_token(SecureString{std::string_view{"pseudo-session-token"}});
    http->push_response(HttpResponse{201, kGetBodyDoisDocs});

    // act
    auto res = gw.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(log.contains("201"))
        << "o status HTTP exato (201) deve ser logado p/ confirmar a anomalia";
}

TEST(CessGetTransaction, Status404ViraCessErrorComStatusPreservado) {
    // tcn inexistente → 4xx. Erro de aplicação com o status preservado p/
    // diagnóstico.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{404, R"({"error":"not found"})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 404);
}

TEST(CessGetTransaction, Status500ViraCessErrorComStatusPreservado) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{500, R"({"error":"boom"})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 500);
}

TEST(CessGetTransaction, HttpErrorDeTransporteViraCessErrorStatusZero) {
    // Rede indisponível durante a leitura → CessError pré-HTTP (status 0).
    // arrange
    Harness h;
    h.http->push_error(
        HttpError{HttpErrorKind::Network, "host inalcancavel", 7});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_FALSE(res.error().message.empty());
}

TEST(CessGetTransaction, TimeoutDeTransporteViraCessErrorStatusZero) {
    // ADR-004: timeout de read chega como HttpError{Timeout} e vira CessError
    // pré-HTTP (status 0).
    // arrange
    Harness h;
    h.http->push_error(HttpError{HttpErrorKind::Timeout, "estourou", 28});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
}

TEST(CessGetTransaction, Sucesso2xxComJsonMalformadoViraCessError) {
    // Parse defensivo (fail-secure): 2xx com corpo que não é JSON → erro cedo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, "<<< nao json >>>"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
}

TEST(CessGetTransaction, Sucesso2xxSemTcnObrigatorioViraCessError) {
    // tcn é obrigatório (identifica a transação que o pipeline está seguindo).
    // 2xx com JSON válido mas sem tcn é contrato quebrado → falha cedo.
    // arrange
    Harness h;
    h.http->push_response(
        HttpResponse{201, R"({"status":200,"eot":true,"documents":[]})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("tcn"));
}

TEST(CessGetTransaction, Sucesso2xxSemDocumentsObrigatorioViraCessError) {
    // documents[] é o coração da resposta (carrega o prepared_hash). 2xx sem o
    // array é contrato quebrado → falha cedo (fail-secure).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201, R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("documents"));
}

TEST(CessGetTransaction, DocumentsComTipoErradoViraCessError) {
    // documents presente mas NÃO-array (ex.: objeto) — contrato quebrado, não
    // silenciamos. (fail-secure)
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201,
        R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200,)"
        R"("documents":{"id":0}})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("documents"));
}

TEST(CessGetTransaction, DocumentsVazioEhSucessoComListaVazia) {
    // Um array documents[] vazio é tecnicamente válido (transação sem documentos
    // ainda) — sucesso com lista vazia, NÃO erro. O orquestrador decide o que
    // fazer com isso.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201,
        R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200,)"
        R"("eot":false,"documents":[]})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(res->documents.empty());
    EXPECT_FALSE(res->eot);
}

TEST(CessGetTransaction, DocumentoSemIdObrigatorioViraCessError) {
    // id é obrigatório por documento (o orquestrador correlaciona/baixa por id em
    // C4/C6). Um documento sem id é contrato quebrado → falha cedo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201,
        R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200,)"
        R"("documents":[{"status":"PENDING"}]})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("id"));
}

TEST(CessGetTransaction, DocumentoSemStatusObrigatorioViraCessError) {
    // status por documento (SIGNED/PENDING) é obrigatório: é como o orquestrador
    // decide se o prepared_hash já está pronto. Ausência → falha cedo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201,
        R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200,)"
        R"("documents":[{"id":0}]})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("status"));
}

TEST(CessGetTransaction, DocumentoNaoObjetoNoArrayViraCessError) {
    // Um elemento do array que não é objeto (ex.: número solto) é contrato
    // quebrado → falha cedo (fail-secure).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201,
        R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200,)"
        R"("documents":[123]})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
}

TEST(CessGetTransaction, PreparedHashComTipoErradoViraCessError) {
    // prepared_hash é opcional (PENDING não tem), MAS se presente com tipo errado
    // (ex.: número) é sinal de contrato quebrado → erro (get_opt_string falha).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201,
        R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200,)"
        R"("documents":[{"id":0,"status":"SIGNED","prepared_hash":123}]})"});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
}

// Cópia INLINE fiel de tests/fixtures/get_transaction_prepared.json. O projeto
// não wira um path de fixtures no build (ACHADO-Q3-3 — ver json_serialization
// _test.cpp); inline mantém o teste hermético e alinhado a esse padrão. Documento
// PENDING que JÁ tem prepared_hash preenchido (o CESS pode preparar o hash antes
// de marcar "SIGNED") — exatamente o caso que o orquestrador (I1) usa p/ saber
// que o hash está pronto mesmo antes do status final.
constexpr char kGetBodyFixture[] = R"({
  "tcn": "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74",
  "status": 200,
  "eot": true,
  "documents": [{
    "id": 0,
    "original_file_name": "test.pdf",
    "status": "PENDING",
    "prepared_hash": "aabbccdd11223344556677889900aabb",
    "prepared_checksum": "sha256:fixture",
    "result": "",
    "lifetime": 86400
  }]
})";

TEST(CessGetTransaction, ParseiaCorpoEspelhandoAFixtureDePreparedHash) {
    // Sanidade com o conteúdo da fixture get_transaction_prepared.json: documento
    // PENDING que JÁ tem prepared_hash preenchido. Garante que extraímos o hash
    // mesmo quando o status do documento ainda não é "SIGNED".
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kGetBodyFixture});

    // act
    auto res = h.gateway.get_transaction(kTcn);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->tcn, kTcn);
    EXPECT_EQ(res->status, 200);
    ASSERT_EQ(res->documents.size(), 1u);
    const auto& doc = res->documents.front();
    EXPECT_EQ(doc.id, 0);
    EXPECT_EQ(doc.original_file_name, "test.pdf");
    EXPECT_EQ(doc.status, "PENDING");
    EXPECT_EQ(doc.prepared_hash, "aabbccdd11223344556677889900aabb");
    EXPECT_EQ(doc.prepared_checksum, "sha256:fixture");
    EXPECT_TRUE(doc.result.empty());
}

// ===========================================================================
// join_signature — POST /join-signature/<tcn>  (C5)
// ===========================================================================
//
// Junta a(s) assinatura(s) (raw_signature base64 vinda do Bird-ID em C4) ao
// documento preparado no CESS. Corpo:
//   { "documents":   [{ "id": <id>, "raw_signature": "<base64>" }],
//     "certificates": ["<PEM URL-encoded>"] }
// A resposta tem a MESMA estrutura do GET de C3 (TransactionStatus): documentos
// agora com status "SIGNED" e a URL de download em documents[].result. Por isso
// o parser de resposta é COMPARTILHADO com get_transaction (helper interno) — um
// só ponto de parse defensivo, sem duplicação (DRY).
//
// SEGURANÇA (ADR-006): raw_signature e o PEM dos certificados são SEGREDO/PII e
// vão no CORPO da requisição. NUNCA são logados — os testes abaixo travam isso
// via CapturingLogger. O log carrega só metadados de contrato (tcn / contagem).
// Tolera TODA a família 2xx (o CESS responde 201; ver nota de contrato).

// Resposta de sucesso do join: estrutura de TransactionStatus com o documento
// já "SIGNED" e a URL de download em "result". Espelha o contrato (CLAUDE.md §4).
constexpr char kJoinBodyAssinado[] = R"({
  "tcn": "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74",
  "certificate_alias": "CERTIFICADO TESTE:12345678900",
  "type": "PDFSignature",
  "hash_algorithm": "SHA256",
  "status": 200,
  "eot": true,
  "documents": [
    {
      "id": 0,
      "original_file_name": "contrato.pdf",
      "status": "SIGNED",
      "lifetime": 86372,
      "result": "http://cess.local/file-transfer/3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74/0",
      "checksum": "2bb5292b25e540903b088b1343b43de47952ba69"
    }
  ]
})";

// Pseudo-segredos para o join (Allowlist 4 do gitleaks em tests/*_test.cpp). O
// PEM tem delimitadores BEGIN/END reais para exercitar a redação de bloco PEM.
constexpr char kRawSignatureBase64[] = "cHNldWRvUmF3U2lnbmF0dXJlQmFzZTY0";
constexpr char kFakePemCertificate[] =
    "-----BEGIN CERTIFICATE-----\n"
    "cHNldWRvLWNlcnRpZmljYWRvLWRhLWNhZGVpYS1Vcmwtq6VuY29kZWQ=\n"
    "-----END CERTIFICATE-----";

// Monta um JoinSignatureRequest (move-only) com UM par doc/assinatura e um PEM.
JoinSignatureRequest make_join_request_um_doc() {
    JoinSignatureRequest req;
    bids::core::SignaturePart part{0};
    part.raw_signature = SecureString{std::string_view{kRawSignatureBase64}};
    req.parts.push_back(std::move(part));
    req.certificates.emplace_back(kFakePemCertificate);
    return req;
}

TEST(CessJoinSignature, MontaPostParaJoinSignatureComTcnNaUrl) {
    // URL = /join-signature/<tcn>; método POST_JSON.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kJoinBodyAssinado});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_JSON");
    EXPECT_EQ(call.url, "http://cess.local/join-signature/" + std::string(kTcn));
}

TEST(CessJoinSignature, CorpoContemDocumentsComIdERawSignature) {
    // O corpo carrega documents[].id e documents[].raw_signature (a base64 que
    // saiu do SecureString só aqui, na montagem do JSON — ADR-006).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kJoinBodyAssinado});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    ASSERT_TRUE(body.contains("documents"));
    ASSERT_TRUE(body.at("documents").is_array());
    ASSERT_EQ(body.at("documents").size(), 1u);
    const auto& doc = body.at("documents").front();
    EXPECT_EQ(doc.at("id"), 0);
    EXPECT_EQ(doc.at("raw_signature"), kRawSignatureBase64);
}

TEST(CessJoinSignature, CorpoContemCertificatesArray) {
    // certificates[] carrega o(s) PEM(s) da cadeia.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kJoinBodyAssinado});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    ASSERT_TRUE(body.contains("certificates"));
    ASSERT_TRUE(body.at("certificates").is_array());
    ASSERT_EQ(body.at("certificates").size(), 1u);
    EXPECT_EQ(body.at("certificates").front(), kFakePemCertificate);
}

TEST(CessJoinSignature, ParseiaRespostaAssinadaComStatusSignedEResultUrl) {
    // A resposta tem a estrutura de TransactionStatus (igual a C3): o documento
    // vem "SIGNED" e a URL de download em result. É o objetivo de C5.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kJoinBodyAssinado});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->tcn, kTcn);
    EXPECT_EQ(res->status, 200);  // do CORPO (não o HTTP 201)
    EXPECT_TRUE(res->eot);
    ASSERT_EQ(res->documents.size(), 1u);
    const auto& doc0 = res->documents.front();
    EXPECT_EQ(doc0.id, 0);
    EXPECT_EQ(doc0.status, "SIGNED");
    EXPECT_EQ(doc0.original_file_name, "contrato.pdf");
    EXPECT_EQ(doc0.result,
              "http://cess.local/file-transfer/"
              "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74/0");
}

TEST(CessJoinSignature, ToleraStatus200ComoSucesso) {
    // Tolerância 2xx: além do 201 do CESS, um 200 também é sucesso.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kJoinBodyAssinado});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_TRUE(res.has_value()) << "200 deve ser aceito como sucesso (2xx)";
    EXPECT_EQ(res->documents.front().status, "SIGNED");
}

TEST(CessJoinSignature, ToleraStatus201ComoSucesso) {
    // O caso REAL documentado do CESS para POST: responde 201.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kJoinBodyAssinado});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_TRUE(res.has_value()) << "201 é status válido do CESS neste POST";
    EXPECT_EQ(res->status, 200);
}

TEST(CessJoinSignature, MultiplosPartsVaoTodosNoCorpoNaOrdem) {
    // O join pode juntar N assinaturas (uma por documento). Todos os parts vão
    // no array documents[], na ordem, cada um com seu id e raw_signature.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kJoinBodyAssinado});
    JoinSignatureRequest req;
    for (int i = 0; i < 3; ++i) {
        bids::core::SignaturePart part{i};
        part.raw_signature =
            SecureString{std::string_view{"sig-base64-doc" + std::to_string(i)}};
        req.parts.push_back(std::move(part));
    }
    req.certificates.emplace_back(kFakePemCertificate);

    // act
    auto res = h.gateway.join_signature(kTcn, req);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    ASSERT_EQ(body.at("documents").size(), 3u);
    for (int i = 0; i < 3; ++i) {
        const auto& doc = body.at("documents").at(static_cast<std::size_t>(i));
        EXPECT_EQ(doc.at("id"), i);
        EXPECT_EQ(doc.at("raw_signature"), "sig-base64-doc" + std::to_string(i));
    }
}

TEST(CessJoinSignature, MultiplosCertificatesVaoTodosNoCorpo) {
    // certificates[] pode ter mais de um PEM (cadeia completa).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kJoinBodyAssinado});
    JoinSignatureRequest req = make_join_request_um_doc();
    req.certificates.emplace_back(
        "-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----");

    // act
    auto res = h.gateway.join_signature(kTcn, req);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    ASSERT_EQ(body.at("certificates").size(), 2u);
    EXPECT_EQ(body.at("certificates").at(0), kFakePemCertificate);
}

TEST(CessJoinSignature, Status400ViraCessErrorComStatusPreservado) {
    // CESS recusa a junção (ex.: assinatura inválida) → erro de aplicação com o
    // status preservado.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{400, R"({"error":"invalid signature"})"});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 400);
}

TEST(CessJoinSignature, Status500ViraCessErrorComStatusPreservado) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{500, R"({"error":"boom"})"});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 500);
}

TEST(CessJoinSignature, HttpErrorDeTransporteViraCessErrorStatusZero) {
    // Rede indisponível durante a junção → CessError pré-HTTP (status 0).
    // arrange
    Harness h;
    h.http->push_error(
        HttpError{HttpErrorKind::Network, "host inalcancavel", 7});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_FALSE(res.error().message.empty());
}

TEST(CessJoinSignature, TimeoutDeTransporteViraCessErrorStatusZero) {
    // ADR-004: timeout de read chega como HttpError{Timeout} → CessError status 0.
    // arrange
    Harness h;
    h.http->push_error(HttpError{HttpErrorKind::Timeout, "estourou", 28});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
}

TEST(CessJoinSignature, Sucesso2xxComJsonMalformadoViraCessError) {
    // Parse defensivo (fail-secure): 2xx com corpo que não é JSON → erro cedo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, "<<< nao json >>>"});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
}

TEST(CessJoinSignature, Sucesso2xxSemTcnObrigatorioViraCessError) {
    // O parser compartilhado com C3 exige tcn (fail-secure). 2xx sem tcn → erro.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201, R"({"status":200,"eot":true,"documents":[]})"});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("tcn"));
}

TEST(CessJoinSignature, Sucesso2xxSemDocumentsObrigatorioViraCessError) {
    // documents[] é obrigatório no parser compartilhado (fail-secure).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201, R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200})"});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("documents"));
}

TEST(CessJoinSignature, DocumentoSemIdObrigatorioViraCessError) {
    // O mesmo parse defensivo por documento de C3: id obrigatório.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201,
        R"({"tcn":"3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74","status":200,)"
        R"("documents":[{"status":"SIGNED"}]})"});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    EXPECT_THAT(res.error().message, HasSubstr("id"));
}

TEST(CessJoinSignature, RawSignatureNaoVazaNoLog) {
    // ADR-006 (crítico): a raw_signature (segredo) vai no CORPO da requisição,
    // mas JAMAIS pode aparecer no log. Usamos um CapturingLogger e um pseudo-valor
    // base64 que NÃO casa nenhum padrão genérico do Redactor (não-hex40, não-JWT)
    // — assim, se ele NÃO aparece no log, é porque a impl não o loga (e não porque
    // o redactor o mascarou por acaso).
    // arrange
    CapturingLogger log;
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, &log, kBaseUrl};
    gw.set_access_token(SecureString{std::string_view{"pseudo-session-token"}});
    http->push_response(HttpResponse{201, kJoinBodyAssinado});

    // act
    auto res = gw.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(log.contains(kRawSignatureBase64))
        << "raw_signature JAMAIS pode aparecer no log (ADR-006)";
}

TEST(CessJoinSignature, PemDoCertificadoNaoVazaNoLog) {
    // ADR-006: o PEM dos certificados é PII e também não pode vazar no log. O
    // corpo do bloco PEM (a parte base64 entre BEGIN/END) não deve aparecer.
    // arrange
    CapturingLogger log;
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, &log, kBaseUrl};
    gw.set_access_token(SecureString{std::string_view{"pseudo-session-token"}});
    http->push_response(HttpResponse{201, kJoinBodyAssinado});

    // act
    auto res = gw.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(log.contains("cHNldWRvLWNlcnRpZmljYWRv"))
        << "o conteúdo do PEM JAMAIS pode aparecer no log (ADR-006)";
}

TEST(CessJoinSignature, BodyDeErroSanitizadoNaoVazaRawSignatureNemPem) {
    // Mesmo no caminho de ERRO (status >= 400), o body que o CESS devolver é
    // sanitizado, e a impl não ecoa o request. Garante que o segredo enviado não
    // reaparece via CessError.body/message (defense-in-depth).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        400,
        R"({"error":"invalid signature","echo":"cHNldWRvUmF3U2lnbmF0dXJl"})"});

    // act
    auto res = h.gateway.join_signature(kTcn, make_join_request_um_doc());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 400);
    // o raw_signature que NÓS enviamos não deve estar na mensagem/erro
    EXPECT_EQ(res.error().message.find(kRawSignatureBase64), std::string::npos);
    EXPECT_EQ(res.error().body.find(kRawSignatureBase64), std::string::npos);
}

// ===========================================================================
// LIMITES: stub 501 (C6 download) — contrato ATUAL desta wave
// ===========================================================================
//
// download_document ainda não fala com o CESS: retorna CessError{501} ANTES de
// qualquer HTTP. Travamos o contrato atual (falha cedo, sem rede) para que,
// quando for implementado (C6), a mudança seja detectada. (ACHADO-Q2-CESS-1)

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
