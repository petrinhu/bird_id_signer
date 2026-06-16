// SPDX-License-Identifier: AGPL-3.0-or-later
//
// CessGateway (Foundation / A3; ADR-001, ADR-006, ADR-013).
//
// Exercita a implementação REAL bids::platform::CessGateway sobre o test double
// FakeHttpClient (sem rede). Cobre o pipeline CESS COMPLETO:
//   - create_transaction (C1): monta o JSON da transação com policy AD_RB
//     (ADR-013), type dinâmico por DocumentType, mode=async,
//     documents_source=UPLOAD_REFERENCE; signature_settings SOMENTE para PDF/PAdES
//     e só quando fornecido; parse de tcn/certificate_alias; tolerância 2xx
//     (200 OU 201 — anomalia do CESS); mapeamento de erro.
//   - upload_document (C2): POST multipart /file-transfer/<tcn>/eot/<sig_id>,
//     campo "document"; parse de eot/executed_mode; tolerância 2xx (200 E 201);
//     validação de arquivo na borda (existe/regular/legível) e teto de tamanho
//     (defense-in-depth anti-DoS — recusa SEM chamar HTTP); mapeamento de erro.
//   - get_transaction (C3): GET /signature-service/<tcn>; extrai prepared_hash;
//     tolera 2xx (loga o status exato); parse defensivo compartilhado.
//   - join_signature (C5): POST /join-signature/<tcn>; raw_signature/PEM no corpo
//     NUNCA no log (ADR-006); resposta SIGNED com result; tolera 2xx.
//   - download_document (C6): GET /file-transfer/<tcn>/<doc_id>; grava os bytes
//     (binário com '\0') em disco com escrita ATÔMICA (temp+rename, 0600);
//     anti path-traversal (CWE-22/S5): basename puro + sem ".." + anti-symlink +
//     contenção canônica — caminho inseguro recusa SEM HTTP e SEM gravar;
//     conteúdo/path NUNCA no log (PII médica — ADR-006).
//   - revoke_session: corpo {"token":...}, sucesso em 2xx, revoked=false → erro.
//   - auth Bearer: set_access_token / clear_access_token (estado observável via
//     o despacho das chamadas).
//
// --- NOTAS (ver relatório, ACHADOS) ----------------------------------------
//  * O FakeHttpClient captura extra_headers (Call::headers, S13) e o stop_token
//    (Call::stop, Q5b) de cada chamada — então a string exata do header
//    Authorization É asserível (ver CessSessionAuth) e a propagação do
//    stop_token também (ver CessStopTokenPropagation, abaixo).
//  * S15 (completa o ADR-004): a interface ICessGateway recebe std::stop_token
//    como ÚLTIMO parâmetro (defaulted) em cada método de rede; o CessGateway o
//    repassa ao IHttpClient (http_->post_json/get/post_multipart). Logo o
//    cancelamento cooperativo do orquestrador chega à transferência HTTP em curso
//    DENTRO de uma etapa (não só ENTRE etapas). Os testes CessStopTokenPropagation
//    abaixo asseveram a propagação POSITIVA (antes travavam o estado "não repassa").
//
// Segredos são pseudo-valores inline (Allowlist 4 do gitleaks, tests/*_test.cpp).

#include "platform/cess_gateway.h"

#include <unistd.h>  // geteuid (skip do teste de permissão quando root)

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>  // std::istreambuf_iterator (leitura binária nos testes C6)
#include <memory>
#include <optional>
#include <stop_token>  // propagação do stop_token ponta-a-ponta (S15/ADR-004)
#include <string>
#include <string_view>
#include <system_error>  // std::error_code (limpeza de arquivos nos testes S15)
#include <vector>

#include <nlohmann/json.hpp>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "core/interfaces/i_cess_gateway.h"
#include "fixture_loader.h"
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
using bids::core::ValidationType;
using bids::platform::CessGateway;
using bids::platform::ILogger;
using bids::platform::LogLevel;
using bids::platform::test_doubles::FakeHttpClient;
using bids::shared::SecureString;
using ::testing::HasSubstr;
using ::testing::Not;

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

TEST(CessCreateTransaction, RespostaGiganteAcimaDoTetoViraCessErroSemParsear) {
    // S5(b): defense-in-depth anti-DoS — um corpo 2xx absurdamente grande (servidor
    // comprometido) e recusado por TAMANHO antes do parse, virando CessError em vez
    // de estourar memoria. Inflamos acima do teto de resposta JSON (8 MiB).
    // arrange
    Harness h;
    std::string gigante = R"({"tcn":"t","certificate_alias":")";
    gigante.append(static_cast<std::size_t>(9) * 1024 * 1024, 'A');  // 9 MiB > 8
    gigante += R"("})";
    h.http->push_response(HttpResponse{201, gigante});

    // act — nao pode crashar nem travar; deve retornar erro.
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 201);
    // A mensagem nao vaza o conteudo inflado (ADR-006): so fala de tamanho.
    EXPECT_THAT(res.error().message, Not(HasSubstr("AAAA")));
    // O corpo de diagnostico foi CAPADO (nao carrega os 9 MiB): marcador de corte.
    EXPECT_THAT(res.error().body, HasSubstr("truncado"));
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

TEST(CessGetTransaction, ParseiaCorpoEspelhandoAFixtureDePreparedHash) {
    // Sanidade com o conteúdo REAL da fixture get_transaction_prepared.json (Q5c /
    // ACHADO-Q3-3 resolvido: carregada via fixture_loader, não mais cópia inline):
    // documento PENDING que JÁ tem prepared_hash preenchido (o CESS pode preparar o
    // hash antes de marcar "SIGNED") — exatamente o caso que o orquestrador (I1) usa
    // p/ saber que o hash está pronto mesmo antes do status final. Garante que
    // extraímos o hash quando o status do documento ainda não é "SIGNED".
    // arrange
    Harness h;
    h.http->push_response(
        HttpResponse{201, bids::test::load_fixture("get_transaction_prepared.json")});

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
// download_document — GET /file-transfer/<tcn>/<doc_id>  (C6)
// ===========================================================================
//
// Baixa o documento ASSINADO (bytes binários: PDF/p7s) e grava em disco. O body
// da HttpResponse carrega os bytes crus (std::string aceita '\0'). Retorna void:
// o efeito é o arquivo gravado.
//
// SEGURANÇA — anti path-traversal (CWE-22, ligado a S5; ver relatório/DECISÃO):
// dest_path é POTENCIALMENTE PERIGOSO — no fluxo real (I1) seu último componente
// deriva do original_file_name vindo do CESS (fonte NÃO-confiável). Modelo de
// defesa adotado (o que TODO.md/S5 prescrevem — "basename + realpath contido"):
//   (1) basename puro: o último componente do dest_path NÃO pode ser ".."/"."/
//       vazio nem conter separador de caminho (barra "../../etc/passwd" embutido
//       no nome ANTES de qualquer toque no FS);
//   (2) contenção canônica: weakly_canonical(dest_path) deve permanecer DENTRO do
//       diretório-pai canônico real (captura symlink do pai que aponte p/ fora).
// Caminho inseguro ⇒ CessError (status 0, falha local) SEM HTTP e SEM gravar.
//
// ESCRITA ATÔMICA: grava em arquivo temporário no MESMO diretório + rename
// (POSIX rename é atômico no mesmo filesystem) — nunca deixa arquivo parcial em
// falha de I/O. Permissões 0600 (é PII médica: doc assinado com CPF/nome).
//
// ADR-006: NUNCA logamos conteúdo nem o path completo (pode conter PII de nome de
// paciente). Logamos só metadados de contrato: tcn / doc_id / tamanho.

// Fixture: tmpdir único por teste (espelha CessUpload). Helpers p/ ler os bytes
// gravados (comparação byte-a-byte, inclusive binário com '\0') e contar entradas
// do diretório (detectar lixo de temporário não-renomeado).
class CessDownload : public ::testing::Test {
protected:
    void SetUp() override {
        dir_ = fs::temp_directory_path() /
               ("bids_download_test_" +
                std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        fs::create_directories(dir_);
    }
    void TearDown() override {
        std::error_code ec;
        fs::remove_all(dir_, ec);  // best-effort; não falha o teste
    }

    // Lê TODOS os bytes de `p` (binário). Devolve nullopt se não der p/ abrir.
    [[nodiscard]] static std::optional<std::string> read_bytes(const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        if (!in) {
            return std::nullopt;
        }
        std::string out((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return out;
    }

    // Conta entradas (arquivos/links/dirs) imediatamente dentro de `d`.
    [[nodiscard]] static std::size_t count_entries(const fs::path& d) {
        std::error_code ec;
        std::size_t n = 0;
        for (auto it = fs::directory_iterator(d, ec);
             !ec && it != fs::directory_iterator(); it.increment(ec)) {
            ++n;
        }
        return n;
    }

    fs::path dir_;
};

TEST_F(CessDownload, MontaGetParaFileTransferComTcnEDocIdNaUrl) {
    // URL = /file-transfer/<tcn>/<doc_id>; método GET (idempotente — leitura).
    // F8 (§10.1): a API recebe base_dir confiável + filename não-confiável.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, "conteudo-assinado"});

    // act
    auto res = h.gateway.download_document(kTcn, 7, dir_.string(), "assinado.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "GET");
    EXPECT_EQ(call.url,
              "http://cess.local/file-transfer/" + std::string(kTcn) + "/7");
}

TEST_F(CessDownload, GravaOsBytesDoBodyExatamenteNoDestino) {
    // O body é gravado byte-a-byte em base_dir/filename; o conteúdo lido de volta
    // deve ser idêntico ao body recebido.
    // arrange
    Harness h;
    const std::string payload = "%PDF-1.7\nconteudo do documento assinado\n%%EOF";
    h.http->push_response(HttpResponse{200, payload});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "doc.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto written = read_bytes(dir_ / "doc.pdf");
    ASSERT_TRUE(written.has_value()) << "o arquivo deveria existir";
    EXPECT_EQ(*written, payload);
}

TEST_F(CessDownload, GravaConteudoBinarioComBytesNulosFielmente) {
    // O body pode ser binário (PDF/p7s) com '\0' no meio. std::string preserva os
    // bytes nulos e a gravação deve ser fiel byte-a-byte (sem truncar no '\0').
    // arrange
    Harness h;
    std::string payload;
    payload.push_back('\x00');
    payload.push_back('\x01');
    payload.append("PDF");
    payload.push_back('\x00');
    payload.push_back('\xFF');
    payload.append("\x00tail", 5);  // inclui o '\0' literal
    h.http->push_response(HttpResponse{200, payload});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "bin.p7s");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto written = read_bytes(dir_ / "bin.p7s");
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written->size(), payload.size());
    EXPECT_EQ(*written, payload) << "bytes binários (incl. '\\0') devem ser fiéis";
}

TEST_F(CessDownload, BodyVazioGravaArquivoVazioComSucesso) {
    // Um 2xx com body vazio grava um arquivo de 0 bytes (estado válido — quem
    // interpreta semântica de vazio é o orquestrador). Não é erro de transporte.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, ""});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "vazio.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto written = read_bytes(dir_ / "vazio.pdf");
    ASSERT_TRUE(written.has_value());
    EXPECT_TRUE(written->empty());
}

TEST_F(CessDownload, ToleraStatus200ComoSucesso) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, "x"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "s200.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << "200 deve ser aceito como sucesso (2xx)";
}

TEST_F(CessDownload, ToleraStatus201ComoSucesso) {
    // Tolerância 2xx (nota de contrato): o CESS pode responder 201. A escrita deve
    // ocorrer normalmente.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, "conteudo"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "s201.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << "201 deve ser aceito como sucesso (2xx)";
    const auto written = read_bytes(dir_ / "s201.pdf");
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(*written, "conteudo");
}

TEST_F(CessDownload, Status404ViraCessErrorComStatusPreservadoSemGravar) {
    // doc_id/tcn inexpirado/expirado → 4xx. Erro de aplicação com status
    // preservado; NENHUM arquivo deve ser criado.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{404, R"({"error":"not found"})"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "nao_criar.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 404);
    EXPECT_FALSE(fs::exists(dir_ / "nao_criar.pdf"))
        << "erro de status não deve gravar arquivo";
    EXPECT_EQ(count_entries(dir_), 0u) << "nem mesmo um temporário pode sobrar";
}

TEST_F(CessDownload, Status500ViraCessErrorComStatusPreservadoSemGravar) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{500, R"({"error":"boom"})"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "nao_criar.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 500);
    EXPECT_FALSE(fs::exists(dir_ / "nao_criar.pdf"));
    EXPECT_EQ(count_entries(dir_), 0u);
}

TEST_F(CessDownload, HttpErrorDeTransporteViraCessErrorStatusZeroSemGravar) {
    // Rede indisponível durante o download → CessError pré-aplicação (status 0).
    // Nada gravado.
    // arrange
    Harness h;
    h.http->push_error(
        HttpError{HttpErrorKind::Network, "host inalcancavel", 7});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "nao_criar.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_FALSE(res.error().message.empty());
    EXPECT_FALSE(fs::exists(dir_ / "nao_criar.pdf"));
    EXPECT_EQ(count_entries(dir_), 0u);
}

TEST_F(CessDownload, TimeoutDeTransporteViraCessErrorStatusZero) {
    // ADR-004: timeout de read chega como HttpError{Timeout} → CessError status 0.
    // arrange
    Harness h;
    h.http->push_error(HttpError{HttpErrorKind::Timeout, "estourou", 28});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "nao_criar.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_FALSE(fs::exists(dir_ / "nao_criar.pdf"));
}

// --- Anti path-traversal (CWE-22) — recusa SEM HTTP e SEM gravar ------------
// F8 (§10.1): a API recebe base_dir CONFIÁVEL (o I1 resolve/valida 1x) +
// filename NÃO-confiável (original_file_name do CESS). A contenção fail-secure
// no Back ancora o filename DENTRO da base_dir; o filename é validado como
// basename puro (sem "/", "..", vazio) e a composição não pode escapar da base.

TEST_F(CessDownload, FilenameVazioRecusaSemChamarHttp) {
    // filename vazio não aponta para um arquivo → recusa na borda, status 0.
    // arrange
    Harness h;

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "filename vazio não deve emitir HTTP";
}

TEST_F(CessDownload, BaseDirVaziaRecusaSemChamarHttp) {
    // base_dir vazia não tem onde ancorar → recusa na borda, status 0.
    // arrange
    Harness h;

    // act
    auto res = h.gateway.download_document(kTcn, 0, "", "doc.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "base_dir vazia não deve emitir HTTP";
}

TEST_F(CessDownload, FilenameIgualADotDotRecusaSemChamarHttp) {
    // CWE-22 clássico: o original_file_name é "..". Não é um basename válido →
    // recusa na borda, sem HTTP, sem gravar.
    // arrange
    Harness h;

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "..");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST_F(CessDownload, FilenameComSubidaRelativaRecusaSemChamarHttp) {
    // O ataque canônico: original_file_name = "../../../../etc/passwd". O filename
    // contém separador e subida — recusado como basename inválido ANTES de tocar o
    // FS (sem HTTP, sem gravar). A base_dir confiável NÃO é usada como veículo.
    // arrange
    Harness h;

    // act
    auto res =
        h.gateway.download_document(kTcn, 0, dir_.string(), "../../../etc/passwd");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "filename com '..'/separador não deve emitir HTTP";
}

TEST_F(CessDownload, FilenameComSeparadorRecusaSemChamarHttp) {
    // filename com '/' embutido (ex.: "sub/doc.pdf") não é um basename puro →
    // recusa na borda. Um nome legítimo de arquivo nunca tem separador.
    // arrange
    Harness h;

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "sub/doc.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST_F(CessDownload, FilenameComBarraInvertidaRecusaSemChamarHttp) {
    // Defense-in-depth: '\' também é separador em alguns contextos → recusa.
    // arrange
    Harness h;

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "sub\\doc.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST_F(CessDownload, FilenameQueResolveParaSymlinkQueEscapaRecusaSemGravarForaDaBase) {
    // Vetor REAL plausível: o original_file_name coincide com o nome de um symlink
    // pré-existente DENTRO da base_dir, apontando p/ fora (ex.: nome_evil ->
    // /tmp/alvo). O destino canônico (base_dir/nome_evil) resolve o symlink p/ fora
    // da base → a contenção canônica recusa. SEM gravar fora.
    // arrange
    Harness h;
    std::error_code ec;
    const fs::path target_outside = fs::temp_directory_path() /
        ("bids_symlink_target_" +
         std::to_string(reinterpret_cast<std::uintptr_t>(this)));
    const fs::path evil_name = dir_ / "nome_evil";
    fs::create_symlink(target_outside, evil_name, ec);
    if (ec) {
        GTEST_SKIP() << "sem suporte a symlink neste ambiente: " << ec.message();
    }

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "nome_evil");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "symlink que escapa da base não deve emitir HTTP";
    EXPECT_FALSE(fs::exists(target_outside))
        << "nada pode ser gravado no alvo do symlink (fora da base)";
    fs::remove(target_outside, ec);  // limpeza best-effort
}

TEST_F(CessDownload, BaseDirComSymlinkInternoQueApontaForaRecusa) {
    // F8 — a defesa fail-secure no Back resolve a base_dir canonicamente. Se a
    // base_dir É um symlink que aponta p/ fora (a base "confiável" foi montada
    // sobre um link comprometido), a contenção ainda barra: o destino canônico
    // resolveria para fora do que a base aparenta. Defense-in-depth.
    // arrange
    Harness h;
    std::error_code ec;
    const fs::path real_outside = fs::temp_directory_path() /
        ("bids_base_target_" +
         std::to_string(reinterpret_cast<std::uintptr_t>(this)));
    fs::create_directories(real_outside, ec);
    const fs::path base_link = dir_ / "base_link";
    fs::create_directory_symlink(real_outside, base_link, ec);
    if (ec) {
        GTEST_SKIP() << "sem suporte a symlink neste ambiente: " << ec.message();
    }
    h.http->push_response(HttpResponse{200, "conteudo"});

    // act — a base_dir é um symlink para fora; o filename é benigno.
    auto res = h.gateway.download_document(kTcn, 0, base_link.string(), "doc.pdf");

    // assert — aceito (a base canônica é um diretório real) OU recusado, mas
    // NUNCA grava fora do alvo real da base. Documentamos o observável seguro:
    // se aceitou, gravou DENTRO do alvo real (não escapou); se recusou, nada.
    if (res.has_value()) {
        EXPECT_TRUE(fs::exists(real_outside / "doc.pdf"))
            << "se aceitou, deve ter gravado dentro do alvo REAL da base";
    } else {
        EXPECT_EQ(res.error().status_code, 0);
        EXPECT_FALSE(fs::exists(real_outside / "doc.pdf"));
    }
    fs::remove_all(real_outside, ec);  // limpeza best-effort
}

TEST_F(CessDownload, DestinoLegitimoEmSubdiretorioBaseExistenteEhAceito) {
    // Contraprova: base_dir é um subdiretório REAL e o filename é um basename puro
    // → aceito e gravado.
    // arrange
    Harness h;
    std::error_code ec;
    fs::create_directories(dir_ / "saida", ec);
    h.http->push_response(HttpResponse{200, "ok-conteudo"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, (dir_ / "saida").string(),
                                           "doc.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto written = read_bytes(dir_ / "saida" / "doc.pdf");
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(*written, "ok-conteudo");
}

// --- Falha de escrita em disco / escrita atômica ----------------------------

TEST_F(CessDownload, BaseDirInexistenteRecusaSemChamarHttp) {
    // A base_dir não existe → recusa na BORDA (fail-fast), ANTES do HTTP: não
    // baixamos PII médica p/ um destino impossível. status 0, nada criado, e
    // NENHUMA requisição emitida.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, "conteudo"});
    const fs::path base = dir_ / "nao" / "existe";

    // act
    auto res = h.gateway.download_document(kTcn, 0, base.string(), "doc.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "base inexistente deve recusar sem baixar PII (fail-fast)";
    EXPECT_FALSE(fs::exists(base / "doc.pdf"));
    EXPECT_FALSE(fs::exists(dir_ / "nao"));
}

TEST_F(CessDownload, BaseDirQueEhArquivoRegularRecusaSemChamarHttp) {
    // base_dir aponta para um ARQUIVO (não diretório) → não dá p/ ancorar nem
    // gravar dentro. Recusa na borda, antes do HTTP.
    // arrange
    Harness h;
    const fs::path as_file = dir_ / "isto_e_arquivo";
    {
        std::ofstream f(as_file, std::ios::binary);
        f << "x";
    }
    h.http->push_response(HttpResponse{200, "conteudo"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, as_file.string(), "doc.pdf");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "base que é arquivo deve recusar sem baixar PII (fail-fast)";
}

TEST_F(CessDownload, DestinoExistenteComoDiretorioRecusaSemGravar) {
    // base_dir/filename já existe como DIRETÓRIO → não dá p/ gravar arquivo ali.
    // Recusa na BORDA (destino existe e não é regular), antes do HTTP; o diretório
    // permanece intacto e nada de PII é baixado.
    // arrange
    Harness h;
    std::error_code ec;
    fs::create_directories(dir_ / "ja_e_diretorio", ec);
    h.http->push_response(HttpResponse{200, "conteudo"});

    // act
    auto res =
        h.gateway.download_document(kTcn, 0, dir_.string(), "ja_e_diretorio");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "destino que é diretório deve recusar sem baixar PII (fail-fast)";
    EXPECT_TRUE(fs::is_directory(dir_ / "ja_e_diretorio"))
        << "o diretório não pode ser corrompido";
}

TEST_F(CessDownload, SemPermissaoDeEscritaNoDiretorioViraCessErrorSemArquivoParcial) {
    // Escrita atômica sob falha: base_dir sem permissão de escrita (0500) →
    // a criação do temporário falha; NENHUM arquivo (final ou parcial) deve restar
    // no diretório. root ignora permissões POSIX → skip nesse caso.
    // arrange
    if (::geteuid() == 0) {
        GTEST_SKIP() << "rodando como root: permissões de diretório são ignoradas";
    }
    Harness h;
    std::error_code ec;
    const fs::path ro_dir = dir_ / "somente_leitura";
    fs::create_directories(ro_dir, ec);
    fs::permissions(ro_dir, fs::perms::owner_read | fs::perms::owner_exec,
                    fs::perm_options::replace, ec);
    ASSERT_FALSE(ec) << "não consegui ajustar permissões: " << ec.message();
    h.http->push_response(HttpResponse{200, "conteudo que nao deve persistir"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, ro_dir.string(), "doc.pdf");

    // restaura permissões ANTES de qualquer assert (p/ o TearDown limpar)
    fs::permissions(ro_dir, fs::perms::owner_all, fs::perm_options::replace, ec);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_FALSE(fs::exists(ro_dir / "doc.pdf")) << "nenhum arquivo final pode restar";
    EXPECT_EQ(count_entries(ro_dir), 0u)
        << "nenhum arquivo parcial/temporário pode restar (escrita atômica)";
}

TEST_F(CessDownload, SobrescreveArquivoExistenteNoDestino) {
    // Re-download para o mesmo destino sobrescreve o conteúdo anterior de forma
    // atômica (rename por cima). Garante que o resultado final é o novo conteúdo,
    // sem mistura com o antigo.
    // arrange
    Harness h;
    const fs::path out = dir_ / "doc.pdf";
    {
        std::ofstream pre(out, std::ios::binary | std::ios::trunc);
        const std::string old = "conteudo-antigo-mais-longo-que-o-novo";
        pre.write(old.data(), static_cast<std::streamsize>(old.size()));
    }
    h.http->push_response(HttpResponse{200, "novo"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "doc.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto written = read_bytes(out);
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(*written, "novo") << "o destino deve conter exatamente o novo body";
    EXPECT_EQ(count_entries(dir_), 1u) << "sem temporário órfão após sobrescrever";
}

TEST_F(CessDownload, DocIdNegativoComUrlAindaAssimMontaCaminho) {
    // doc_id é int do contrato; o CESS usa ids >= 0, mas a porta não valida o
    // sinal (não é responsabilidade dela) — apenas o compõe na URL. Documenta o
    // comportamento observável (sem crash, sem tratamento especial).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, "x"});

    // act
    auto res = h.gateway.download_document(kTcn, -1, dir_.string(), "neg.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(h.http->calls().front().url,
              "http://cess.local/file-transfer/" + std::string(kTcn) + "/-1");
}

TEST_F(CessDownload, ArquivoGravadoTemPermissao0600) {
    // ADR-006: o documento assinado é PII médica (CPF/nome). O arquivo gravado
    // deve ter permissões restritas (0600 — só o dono lê/escreve), independente
    // do umask (fixamos via fchmod). owner_exec/grupo/outros devem ser zero.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, "conteudo-pii"});

    // act
    auto res = h.gateway.download_document(kTcn, 0, dir_.string(), "perm.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    std::error_code ec;
    const fs::perms p = fs::status(dir_ / "perm.pdf", ec).permissions();
    ASSERT_FALSE(ec);
    EXPECT_EQ(p & fs::perms::owner_read, fs::perms::owner_read);
    EXPECT_EQ(p & fs::perms::owner_write, fs::perms::owner_write);
    EXPECT_EQ(p & fs::perms::owner_exec, fs::perms::none);
    EXPECT_EQ(p & fs::perms::group_all, fs::perms::none)
        << "grupo não pode ter permissão (PII médica — ADR-006)";
    EXPECT_EQ(p & fs::perms::others_all, fs::perms::none)
        << "outros não podem ter permissão (PII médica — ADR-006)";
}

TEST_F(CessDownload, FilenameNaoVazaNoLog) {
    // ADR-006: o filename pode revelar PII (nome do paciente no nome do arquivo) →
    // JAMAIS pode aparecer no log. Só metadados de contrato (tcn/doc_id/bytes).
    // arrange
    CapturingLogger log;
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, &log, kBaseUrl};
    gw.set_access_token(SecureString{std::string_view{"pseudo-session-token"}});
    http->push_response(HttpResponse{200, "conteudo"});
    const std::string pii_name = "PACIENTE-FULANO-DE-TAL.pdf";

    // act
    auto res = gw.download_document(kTcn, 0, dir_.string(), pii_name);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(log.contains(pii_name))
        << "o nome do arquivo (PII) JAMAIS pode aparecer no log (ADR-006)";
}

TEST_F(CessDownload, ConteudoDoDocumentoNaoVazaNoLog) {
    // ADR-006: o conteúdo do documento (PII médica) JAMAIS pode aparecer no log.
    // Usamos um marcador improvável no body e um CapturingLogger; o marcador não
    // pode constar de nenhuma mensagem logada.
    // arrange
    CapturingLogger log;
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, &log, kBaseUrl};
    gw.set_access_token(SecureString{std::string_view{"pseudo-session-token"}});
    const std::string marker = "PACIENTE-FULANO-CONTEUDO-SENSIVEL-12345";
    http->push_response(HttpResponse{200, "%PDF " + marker + " fim"});

    // act
    auto res = gw.download_document(kTcn, 0, dir_.string(), "doc.pdf");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(log.contains(marker))
        << "o conteúdo do documento JAMAIS pode aparecer no log (ADR-006)";
}

// ===========================================================================
// set_session_auth — escolha do header de Authorization (C1–C6)  (S13)
// ===========================================================================
//
// S13: o orquestrador chama set_session_auth(token, authorization) ANTES de C1.
// O gateway monta o header de Authorization em auth_header(): usa o authorization
// PRONTO (VCSchema, de A2/pwd_authorize) quando NÃO-vazio; senão cai no Bearer
// <token>. Aqui asserimos o header EXATO efetivamente despachado ao transporte —
// agora possível porque o FakeHttpClient passou a capturar os extra_headers
// (Call::headers). Pseudo-tokens inline (Allowlist de tests/*_test.cpp).
//
// SEGURANÇA (ADR-006): o authorization embute base64(username|token) → é segredo.
// O gateway não o loga; estes testes inspecionam o header DESPACHADO (o que vai à
// rede), não o log — é exatamente onde a credencial precisa aparecer.

TEST(CessSessionAuth, AuthorizationNaoVazioVaiNoHeaderTalQual) {
    // set_session_auth com authorization não-vazio → o header é "Authorization:
    // <authorization>" (VCSchema PRONTO), NÃO o Bearer.
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, /*logger=*/nullptr, kBaseUrl};
    gw.set_session_auth(SecureString{std::string_view{"pseudo-token-bearer"}},
                        "VCSchema U09NRS1TQ0hFTUE=");
    http->push_response(HttpResponse{201, kCreateBody});

    // act — qualquer chamada CESS serve; usamos create_transaction (C1).
    auto res = gw.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(http->calls().size(), 1u);
    const auto& call = http->calls().front();
    EXPECT_TRUE(call.has_header_containing("Authorization: VCSchema U09NRS1TQ0hFTUE="))
        << "authorization PRONTO deve ir no header tal qual (VCSchema)";
    // E NÃO deve usar o Bearer quando há authorization explícito.
    EXPECT_FALSE(call.has_header_containing("Authorization: Bearer"))
        << "com authorization VCSchema, o Bearer NAO deve ser usado";
}

TEST(CessSessionAuth, AuthorizationVazioCaiNoBearerComToken) {
    // set_session_auth com authorization VAZIO → fallback "Authorization: Bearer
    // <token>" (o caminho QR, p.ex., não tem VCSchema).
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, /*logger=*/nullptr, kBaseUrl};
    gw.set_session_auth(SecureString{std::string_view{"pseudo-bearer-xyz"}},
                        /*authorization=*/"");
    http->push_response(HttpResponse{201, kCreateBody});

    // act
    auto res = gw.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto& call = http->calls().front();
    EXPECT_TRUE(call.has_header_containing("Authorization: Bearer pseudo-bearer-xyz"))
        << "authorization vazio deve cair no Bearer <token>";
}

TEST(CessSessionAuth, SetAccessTokenSozinhoAindaUsaBearer) {
    // Compatibilidade: set_access_token (sem set_session_auth) mantém o Bearer mode
    // — não regredimos o caminho legado.
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, /*logger=*/nullptr, kBaseUrl};
    gw.set_access_token(SecureString{std::string_view{"token-legado"}});
    http->push_response(HttpResponse{201, kCreateBody});

    // act
    auto res = gw.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto& call = http->calls().front();
    EXPECT_TRUE(call.has_header_containing("Authorization: Bearer token-legado"));
}

TEST(CessSessionAuth, ClearAccessTokenLimpaTambemOAuthorization) {
    // clear_access_token (logout) deve zerar o authorization também (senão sobraria
    // uma credencial VCSchema pronta órfã, sem o token correspondente). Após clear
    // + novo set_access_token, o header volta a ser o Bearer do NOVO token.
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, /*logger=*/nullptr, kBaseUrl};
    gw.set_session_auth(SecureString{std::string_view{"tk-antigo"}},
                        "VCSchema VkVMSE8=");
    gw.clear_access_token();
    gw.set_access_token(SecureString{std::string_view{"tk-novo"}});
    http->push_response(HttpResponse{201, kCreateBody});

    // act
    auto res = gw.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto& call = http->calls().front();
    EXPECT_FALSE(call.has_header_containing("VCSchema"))
        << "clear_access_token deve ter apagado o authorization VCSchema";
    EXPECT_TRUE(call.has_header_containing("Authorization: Bearer tk-novo"));
}

TEST(CessSessionAuth, HeaderEscolhidoSeAplicaATodosOsMetodosCess) {
    // O auth_header() é compartilhado por C1–C6: uma vez setado o authorization,
    // ele aparece no GET (C3), no upload (C2), no join (C5) e no download (C6) —
    // não só no create. Verificamos um GET (get_transaction) e um POST (join).
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, /*logger=*/nullptr, kBaseUrl};
    gw.set_session_auth(SecureString{std::string_view{"tk"}},
                        "VCSchema QUJD");
    http->push_response(HttpResponse{201, kGetBodyDoisDocs});  // p/ get_transaction

    // act — C3
    auto g = gw.get_transaction(kTcn);

    // assert — C3 levou o header VCSchema
    ASSERT_TRUE(g.has_value()) << g.error().message;
    EXPECT_TRUE(http->calls().back().has_header_containing(
        "Authorization: VCSchema QUJD"))
        << "o GET (C3) também deve carregar o header da sessão";

    // act — C5 (join) reusa a mesma credencial
    JoinSignatureRequest jreq;
    bids::core::SignaturePart part{0};
    part.raw_signature = SecureString{std::string_view{"BASE64SIG"}};
    jreq.parts.push_back(std::move(part));
    http->push_response(HttpResponse{201, kGetBodyDoisDocs});
    auto j = gw.join_signature(kTcn, jreq);

    // assert — C5 levou o mesmo header
    ASSERT_TRUE(j.has_value()) << j.error().message;
    EXPECT_TRUE(http->calls().back().has_header_containing(
        "Authorization: VCSchema QUJD"))
        << "o join (C5) também deve carregar o header da sessão";
}

// ===========================================================================
// Propagação do stop_token ponta-a-ponta (S15 / completa o ADR-004)
// ===========================================================================
//
// O FakeHttpClient captura o stop_token recebido (Call::stop). O CessGateway agora
// recebe o std::stop_token como ÚLTIMO parâmetro (defaulted) em cada método de rede
// e o REPASSA ao IHttpClient (http_->get/post_json/post_multipart). Isto fecha o
// cancelamento cooperativo do ADR-004 DENTRO de uma etapa: uma transferência HTTP
// em curso é abortável pelo mesmo stop_source que o orquestrador segura.
//
// Estes testes promovem a antiga caracterização (que TRAVAVA o estado "não
// repassa") para a ASSERÇÃO POSITIVA: o token que o chamador passa ao gateway é o
// MESMO que chega à camada HTTP (stop_possible() distingue "propagado" do default
// {}; stop_requested() reflete o source).
TEST(CessStopTokenPropagation, CreateTransactionRepassaStopTokenAoHttp) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});
    std::stop_source src;  // associado, NÃO sinalizado

    // act — o stop_token é o último parâmetro de create_transaction
    auto res = h.gateway.create_transaction(make_pdf_request(), src.get_token());

    // assert — a chamada HTTP recebeu o token DESTE source (não o default {})
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_TRUE(call.stop_possible())
        << "o stop_token do chamador deve chegar à camada HTTP (ADR-004)";
    EXPECT_FALSE(call.stop_requested()) << "o source ainda não foi sinalizado";
}

TEST(CessStopTokenPropagation, StopJaSinalizadoChegaSinalizadoAoHttp) {
    // O token compartilha o estado do source: se já foi pedido stop, a camada HTTP
    // o vê sinalizado (é o que a XFERINFOFUNCTION usa para abortar — ADR-004).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});
    std::stop_source src;
    src.request_stop();  // já cancelado

    // act
    auto res = h.gateway.create_transaction(make_pdf_request(), src.get_token());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    EXPECT_TRUE(h.http->calls().front().stop_possible());
    EXPECT_TRUE(h.http->calls().front().stop_requested())
        << "stop pedido no source deve ser visível na camada HTTP";
}

TEST(CessStopTokenPropagation, DefaultSemStopContinuaSemSource) {
    // Contraprova: chamada SEM stop_token (default {} do contrato) NÃO tem source
    // associado — distingue "propagado" de "default" e prova que o param é opcional
    // (call-sites antigos seguem compilando e sem cancelamento, como antes).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kCreateBody});

    // act — sem passar stop_token
    auto res = h.gateway.create_transaction(make_pdf_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    EXPECT_FALSE(h.http->calls().front().stop_possible())
        << "sem stop_token, a camada HTTP recebe o default {} (sem source)";
}

// Cada método de rede do gateway repassa o token. Exercita a família inteira (não
// só create_transaction) para travar a propagação em todos os verbos do pipeline.
TEST(CessStopTokenPropagation, GetTransactionRepassaStopTokenAoHttp) {
    Harness h;
    h.http->push_response(HttpResponse{201, kGetBodyDoisDocs});
    std::stop_source src;

    auto res = h.gateway.get_transaction(kTcn, src.get_token());

    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    EXPECT_TRUE(h.http->calls().front().stop_possible())
        << "get_transaction (C3, GET) deve repassar o stop_token";
}

TEST(CessStopTokenPropagation, UploadDocumentRepassaStopTokenAoHttp) {
    Harness h;
    // arquivo real mínimo p/ passar a validação de borda do upload (C2).
    const auto tmp = std::filesystem::temp_directory_path() /
                     "bids_s15_upload_propagation.bin";
    {
        std::ofstream f(tmp, std::ios::binary);
        f << "conteudo";
    }
    h.http->push_response(HttpResponse{201, R"({"tcn":"x","eot":true})"});
    std::stop_source src;

    auto res = h.gateway.upload_document(kTcn, tmp.string(), "default",
                                         src.get_token());

    std::error_code ec;
    std::filesystem::remove(tmp, ec);  // best-effort
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_MULTIPART");
    EXPECT_TRUE(call.stop_possible())
        << "upload_document (C2, multipart) deve repassar o stop_token";
}

TEST(CessStopTokenPropagation, RevokeSessionRepassaStopTokenAoHttp) {
    Harness h;
    h.http->push_response(HttpResponse{200, R"({"revoked":true})"});
    std::stop_source src;

    auto res = h.gateway.revoke_session(
        SecureString{std::string_view{"pseudo-token"}}, src.get_token());

    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    EXPECT_TRUE(h.http->calls().front().stop_possible())
        << "revoke_session (POST) deve repassar o stop_token";
}

// ===========================================================================
// validate_signature — POST /validator-service  (C7)
// ===========================================================================
//
// Valida uma assinatura no CESS via multipart/form-data:
//   - type      = "CMS" | "CAdES"            (campo de TEXTO)
//   - signature = <arquivo de assinatura>    (sempre)
//   - document  = <arquivo original>         (APENAS para assinaturas DETACHED)
// Resposta 2xx (tolera 200 E 201):
//   { "status": <bool>,
//     "detail": { "signature": {status,code,message}, "date": {...},
//                 "crl": {...}, "trust": {...} } }
//
// O FakeHttpClient captura cada parte do multipart-form em forma asserível
// (Call::form_parts: texto "nome=valor"; arquivo "nome@path") — então os testes
// verificam type/signature/document sem expor o variant. A borda valida os
// arquivos (existe/regular/não-vazio/teto) e, para DETACHED, exige o document
// original ANTES de qualquer HTTP (fail-fast). NÃO substitui a validação ITI.
//
// Decisão de contrato (documentada na impl): o /validator-service do CLAUDE.md §7
// NÃO leva Authorization; por isso o gateway NÃO anexa auth_header() aqui. Os
// testes abaixo travam essa decisão (NaoEnviaAuthorizationHeader).

// Resposta verde mínima e válida (todos os eixos status=true). Espelha o contrato.
constexpr char kValidatorBodyVerde[] = R"({
  "status": true,
  "detail": {
    "signature": { "status": true, "code": 1185, "message": "All digital signatures of the document are intact" },
    "date":      { "status": true, "code": 1187, "message": "Date of certificate is valid" },
    "crl":       { "status": true, "code": 1191, "message": "CRL is valid" },
    "trust":     { "status": true, "code": 1189, "chain": "Chain of certificate is trusted" }
  }
})";

// Fixture: tmpdir único por teste (espelha CessUpload/CessDownload). Cria os
// arquivos REAIS de assinatura/documento que a borda valida antes do HTTP.
class CessValidate : public ::testing::Test {
protected:
    void SetUp() override {
        dir_ = fs::temp_directory_path() /
               ("bids_validate_test_" +
                std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        fs::create_directories(dir_);
    }
    void TearDown() override {
        std::error_code ec;
        fs::remove_all(dir_, ec);  // best-effort; não falha o teste
    }

    // Cria um arquivo com `n` bytes 'A' e devolve o caminho.
    [[nodiscard]] fs::path make_file(const std::string& name, std::size_t n) {
        const fs::path p = dir_ / name;
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        const std::string chunk(n, 'A');
        out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        out.close();
        return p;
    }

    fs::path dir_;
};

TEST_F(CessValidate, MontaPostMultipartFormParaValidatorServiceComType) {
    // URL = /validator-service; método POST_MULTIPART_FORM; parte de texto
    // "type=CMS" e parte de arquivo "signature@<path>". ATTACHED (sem document).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 256);

    // act — attached: detached=false, sem document
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_MULTIPART_FORM");
    EXPECT_EQ(call.url, "http://cess.local/validator-service");
    EXPECT_TRUE(call.has_form_part("type=CMS"));
    EXPECT_TRUE(call.has_form_part("signature@" + sig.string()));
}

TEST_F(CessValidate, TypeCAdESMapeiaParaStringCAdES) {
    // ValidationType::CAdES -> campo "type=CAdES" (sum type, sem string mágica).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::CAdES, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(h.http->calls().front().has_form_part("type=CAdES"));
}

TEST_F(CessValidate, AttachedNaoEnviaParteDocument) {
    // Para attached, o documento original NÃO é enviado (a assinatura o embute).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert — só 2 partes (type + signature); nenhuma parte "document@...".
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto& parts = h.http->calls().front().form_parts;
    ASSERT_EQ(parts.size(), 2u) << "attached: apenas type + signature";
    for (const auto& p : parts) {
        EXPECT_EQ(p.rfind("document@", 0), std::string::npos)
            << "attached não deve enviar a parte document";
    }
}

TEST_F(CessValidate, DetachedEnviaParteDocumentComArquivoOriginal) {
    // Para detached, o documento original VAI no multipart (parte "document@path").
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);
    const fs::path doc = make_file("original.pdf", 128);

    // act — detached + document
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/true, doc.string());

    // assert — 3 partes: type + signature + document
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.form_parts.size(), 3u);
    EXPECT_TRUE(call.has_form_part("type=CMS"));
    EXPECT_TRUE(call.has_form_part("signature@" + sig.string()));
    EXPECT_TRUE(call.has_form_part("document@" + doc.string()));
}

TEST_F(CessValidate, ParseiaStatusGeralEOsQuatroEixosVerdes) {
    // O objetivo de C7: overall_status + os 4 eixos (signature/date/crl/trust) com
    // status/code/message. Corpo verde → tudo true, com os códigos do contrato.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(res->overall_status);
    EXPECT_TRUE(res->signature.status);
    EXPECT_EQ(res->signature.code, 1185);
    EXPECT_EQ(res->signature.message,
              "All digital signatures of the document are intact");
    EXPECT_TRUE(res->date.status);
    EXPECT_EQ(res->date.code, 1187);
    EXPECT_TRUE(res->crl.status);
    EXPECT_EQ(res->crl.code, 1191);
    EXPECT_TRUE(res->trust.status);
    EXPECT_EQ(res->trust.code, 1189);
}

TEST_F(CessValidate, TrustComChainSemMessageTemMessageVazia) {
    // No contrato §7 o eixo "trust" traz "chain" (não "message"). O parser lê
    // "message" (opcional → ""); "chain" não é mapeado. Documenta que trust.message
    // fica vazio nesse caso — NÃO é erro (o eixo é válido, só sem message).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(res->trust.status);
    EXPECT_TRUE(res->trust.message.empty())
        << "trust usa 'chain' no contrato; message ausente vira \"\" (não erro)";
}

TEST_F(CessValidate, CorpoVermelhoParseiaOverallFalseEEixosFalse) {
    // Assinatura inválida: status geral false e eixos com status false + mensagem.
    // O parser deve refletir fielmente (não confundir false com erro de parse).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({
      "status": false,
      "detail": {
        "signature": { "status": false, "code": 1186, "message": "signature broken" },
        "date":      { "status": true,  "code": 1187, "message": "date ok" },
        "crl":       { "status": false, "code": 1192, "message": "CRL invalid" },
        "trust":     { "status": false, "code": 1190, "message": "chain not trusted" }
      }
    })"});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(res->overall_status);
    EXPECT_FALSE(res->signature.status);
    EXPECT_EQ(res->signature.code, 1186);
    EXPECT_EQ(res->signature.message, "signature broken");
    EXPECT_TRUE(res->date.status);
    EXPECT_FALSE(res->crl.status);
    EXPECT_FALSE(res->trust.status);
}

TEST_F(CessValidate, EixoAusenteFicaComDefaultFalseFailSecure) {
    // detail SEM o eixo "crl": o eixo ausente vira default (status=false, code=0,
    // message="") — fail-secure: ausência NÃO vira "válido" silencioso. Os eixos
    // presentes são parseados normalmente.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({
      "status": true,
      "detail": {
        "signature": { "status": true, "code": 1185, "message": "ok" },
        "date":      { "status": true, "code": 1187, "message": "ok" },
        "trust":     { "status": true, "code": 1189, "message": "ok" }
      }
    })"});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert — crl ausente vira default
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(res->signature.status);
    EXPECT_FALSE(res->crl.status) << "eixo ausente: default fail-secure (false)";
    EXPECT_EQ(res->crl.code, 0);
    EXPECT_TRUE(res->crl.message.empty());
}

TEST_F(CessValidate, ToleraStatus200ComoSucesso) {
    // O contrato do /validator-service responde 200. Aceito como sucesso (2xx).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << "200 deve ser aceito como sucesso (2xx)";
    EXPECT_TRUE(res->overall_status);
}

TEST_F(CessValidate, ToleraStatus201ComoSucesso) {
    // Tolerância 2xx (nota de contrato do CESS): um 201 também é sucesso — a porta
    // não compara status == 200.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << "201 deve ser aceito como sucesso (2xx)";
    EXPECT_TRUE(res->overall_status);
}

TEST_F(CessValidate, DetachedSemDocumentRecusaSemChamarHttp) {
    // Borda (fail-fast): assinatura DETACHED sem o documento original → recusa
    // local (status 0), SEM emitir HTTP. document_path ausente.
    // arrange
    Harness h;
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act — detached=true mas SEM document_path
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/true);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty())
        << "detached sem documento não deve emitir HTTP";
    EXPECT_THAT(res.error().message, HasSubstr("detached"));
}

TEST_F(CessValidate, SignatureInexistenteRecusaSemChamarHttp) {
    // Borda: arquivo de assinatura inexistente → recusa local (status 0), sem HTTP.
    // arrange
    Harness h;
    const fs::path missing = dir_ / "nao_existe.p7s";

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, missing.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST_F(CessValidate, SignatureVaziaRecusaSemChamarHttp) {
    // Borda: assinatura de 0 bytes não tem o que validar → recusa local, sem HTTP.
    // arrange
    Harness h;
    const fs::path empty = make_file("vazia.p7s", 0);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, empty.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
}

TEST_F(CessValidate, DocumentDetachedInexistenteRecusaSemChamarHttp) {
    // Borda: detached com document_path que não existe → recusa local, sem HTTP.
    // (a assinatura existe; o documento original é que falta no disco).
    // arrange
    Harness h;
    const fs::path sig = make_file("assinatura.p7s", 64);
    const fs::path missing_doc = dir_ / "nao_existe.pdf";

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/true,
                                            missing_doc.string());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_TRUE(h.http->calls().empty());
    EXPECT_THAT(res.error().message, HasSubstr("documento"));
}

TEST_F(CessValidate, AttachedComDocumentPathFornecidoIgnoraODocumento) {
    // Para attached, document_path (se fornecido) é IGNORADO — não vai no multipart
    // nem é validado. Documenta o comportamento (o arquivo nem precisa existir).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);
    const fs::path inexistente = dir_ / "nem_existe.pdf";  // não criado

    // act — attached + document_path qualquer
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false,
                                            inexistente.string());

    // assert — sucesso (document ignorado) e sem parte document no multipart
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto& parts = h.http->calls().front().form_parts;
    EXPECT_EQ(parts.size(), 2u) << "attached ignora document_path";
    for (const auto& p : parts) {
        EXPECT_EQ(p.rfind("document@", 0), std::string::npos);
    }
}

TEST_F(CessValidate, Status400ViraCessErrorComStatusPreservado) {
    // CESS recusa a validação (ex.: tipo inválido) → erro de aplicação com status.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{400, R"({"error":"bad type"})"});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 400);
}

TEST_F(CessValidate, Status500ViraCessErrorComStatusPreservado) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{500, R"({"error":"boom"})"});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 500);
}

TEST_F(CessValidate, HttpErrorDeTransporteViraCessErrorStatusZero) {
    // Rede indisponível durante a validação → CessError pré-HTTP (status 0).
    // arrange
    Harness h;
    h.http->push_error(HttpError{HttpErrorKind::Network, "host inalcancavel", 7});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
    EXPECT_FALSE(res.error().message.empty());
}

TEST_F(CessValidate, Sucesso2xxComJsonMalformadoViraCessError) {
    // Parse defensivo (fail-secure): 2xx com corpo que não é JSON → erro cedo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, "<<< nao json >>>"});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
}

TEST_F(CessValidate, Sucesso2xxSemStatusObrigatorioViraCessError) {
    // "status" de topo é o veredito geral — obrigatório. 2xx com JSON válido mas
    // sem status é contrato quebrado → falha cedo (fail-secure: não inventar válido).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({"detail":{}})"});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
    EXPECT_THAT(res.error().message, HasSubstr("status"));
}

TEST_F(CessValidate, Sucesso2xxSemDetailObrigatorioViraCessError) {
    // "detail" (os 4 eixos) é obrigatório. 2xx sem detail → falha cedo (fail-secure).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({"status":true})"});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
    EXPECT_THAT(res.error().message, HasSubstr("detail"));
}

TEST_F(CessValidate, EixoComStatusDeTipoErradoViraCessError) {
    // Um eixo PRESENTE com campo de tipo errado (status não-booleano) é contrato
    // quebrado → erro (get_bool falha). Não silenciamos campo malformado.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({
      "status": true,
      "detail": { "signature": { "status": "sim", "code": 1185 } }
    })"});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
}

TEST_F(CessValidate, NaoEnviaAuthorizationHeader) {
    // Decisão de contrato (CLAUDE.md §7): o /validator-service NÃO leva
    // Authorization. Mesmo com sessão setada, o gateway NÃO deve anexar o header de
    // auth nesta chamada (só "Accept: application/json").
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, /*logger=*/nullptr, kBaseUrl};
    gw.set_session_auth(SecureString{std::string_view{"tk"}}, "VCSchema QUJD");
    http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = gw.validate_signature(ValidationType::Cms, sig.string(),
                                     /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    const auto& call = http->calls().front();
    EXPECT_FALSE(call.has_header_containing("Authorization"))
        << "/validator-service não deve receber Authorization (contrato §7)";
}

TEST_F(CessValidate, ParseiaCorpoEspelhandoAFixtureVerde) {
    // Sanidade com a fixture canônica validator_response.json (single source of
    // truth — Q5c). Garante que extraímos overall + os 4 eixos do payload de
    // referência sem derivar do inline.
    // arrange
    Harness h;
    h.http->push_response(
        HttpResponse{200, bids::test::load_fixture("validator_response.json")});
    const fs::path sig = make_file("assinatura.p7s", 64);

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_TRUE(res->overall_status);
    EXPECT_TRUE(res->signature.status);
    EXPECT_EQ(res->signature.code, 1185);
    EXPECT_TRUE(res->date.status);
    EXPECT_TRUE(res->crl.status);
    EXPECT_TRUE(res->trust.status);
}

TEST_F(CessValidate, ConteudoDosArquivosNaoVazaNoLog) {
    // ADR-006: o path dos arquivos (pode revelar PII no nome) JAMAIS vai no log; só
    // metadados (type/detached/overall). Aqui o nome do arquivo de assinatura tem
    // um marcador improvável que NÃO pode aparecer em nenhuma mensagem logada.
    // arrange
    CapturingLogger log;
    auto http = std::make_shared<FakeHttpClient>();
    CessGateway gw{http, &log, kBaseUrl};
    http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("PACIENTE-FULANO-SIG-12345.p7s", 64);

    // act
    auto res = gw.validate_signature(ValidationType::Cms, sig.string(),
                                     /*detached=*/false);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(log.contains("PACIENTE-FULANO-SIG-12345"))
        << "o path/nome do arquivo (PII) JAMAIS pode aparecer no log (ADR-006)";
}

TEST_F(CessValidate, RepassaStopTokenAoHttp) {
    // S15 (ADR-004): o stop_token do chamador chega à camada HTTP (cancelamento
    // cooperativo de uma validação em curso — uploads de doc grande p/ validar).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, kValidatorBodyVerde});
    const fs::path sig = make_file("assinatura.p7s", 64);
    std::stop_source src;

    // act
    auto res = h.gateway.validate_signature(ValidationType::Cms, sig.string(),
                                            /*detached=*/false, std::nullopt,
                                            src.get_token());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_MULTIPART_FORM");
    EXPECT_TRUE(call.stop_possible())
        << "validate_signature (C7) deve repassar o stop_token ao HTTP";
}

}  // namespace

// ===========================================================================
// vcschema_header — formato VERIFICADO do VCSchema (S18a)
// ---------------------------------------------------------------------------
// Trava o contrato do builder estatico privado CessGateway::vcschema_header.
// Formato oficial (doc §1.1): base64("<provider>-<username>|<access_token>");
// para reuso de sessao o username vai vazio ⇒ base64("<provider>-|<token>").
// Os valores base64 esperados foram computados off-line (RFC 4648, com '=') e
// ficam acoplados aqui como single source of truth do contrato.
//
// Acesso ao helper privado estatico via friend CessGatewayTestAccess (declarado
// friend no header de producao; definido SO no binario de teste). Precisa estar
// no NAMESPACE REAL bids::platform (nao no anonimo) para casar com o friend; por
// isso fica fora do "namespace {" acima.
// ===========================================================================

namespace bids::platform {
struct CessGatewayTestAccess {
    static std::string vcschema_header(std::string_view provider,
                                       std::string_view username,
                                       const bids::shared::SecureString& token) {
        return CessGateway::vcschema_header(provider, username, token);
    }
};
}  // namespace bids::platform

TEST(CessVcSchemaHeader, FormatoProviderUsernameTokenEmBase64) {
    // base64("SOLUTIHOM-12345678901|tok") == "U09MVVRJSE9NLTEyMzQ1Njc4OTAxfHRvaw=="
    bids::shared::SecureString token{std::string_view{"tok"}};
    const std::string header =
        bids::platform::CessGatewayTestAccess::vcschema_header(
            "SOLUTIHOM", "12345678901", token);
    EXPECT_EQ(header,
              "Authorization: VCSchema U09MVVRJSE9NLTEyMzQ1Njc4OTAxfHRvaw==");
}

TEST(CessVcSchemaHeader, UsernameVazioGeraReusoDeSessao) {
    // Reuso de sessao: username vazio ⇒ "<provider>-|<token>".
    // base64("SOLUTIHOM-|tok") == "U09MVVRJSE9NLXx0b2s="
    bids::shared::SecureString token{std::string_view{"tok"}};
    const std::string header =
        bids::platform::CessGatewayTestAccess::vcschema_header("SOLUTIHOM", "",
                                                               token);
    EXPECT_EQ(header, "Authorization: VCSchema U09MVVRJSE9NLXx0b2s=");
}

TEST(CessVcSchemaHeader, NaoVazaTokenEmClaroNoCabecalho) {
    // O token cru NUNCA pode aparecer em claro no header montado (ADR-006): ele
    // entra apenas dentro do payload base64.
    bids::shared::SecureString token{std::string_view{"super-secret-token-xyz"}};
    const std::string header =
        bids::platform::CessGatewayTestAccess::vcschema_header("PROVIDER",
                                                               "user", token);
    EXPECT_THAT(header,
                ::testing::Not(::testing::HasSubstr("super-secret-token-xyz")));
    EXPECT_THAT(header, ::testing::StartsWith("Authorization: VCSchema "));
}
