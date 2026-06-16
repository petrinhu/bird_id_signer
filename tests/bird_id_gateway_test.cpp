// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q2 — BirdIdGateway (Foundation / A2; ADR-001, ADR-006, ADR-008).
//
// Exercita a implementação REAL bids::platform::BirdIdGateway sobre o test
// double FakeHttpClient (sem rede). Cada teste trava um contrato observável
// contra o Bird-ID Cloud descrito em CLAUDE.md:
//   - pwd_authorize: monta o JSON certo (grant_type/scope/lifetime, credenciais
//     no corpo, provider só quando presente) e parseia access_token/expires_in;
//     persiste o token no keyring com expires_at; OTP NUNCA persiste.
//   - sign_hash: envia hash+algoritmo+formato, Bearer no header, e extrai
//     raw_signature de signatures[0]; trata array vazio.
//   - start_push: exige challenge+short_token; qr_code/auth_ttl/notified opc.
//   - poll_push_token: semântica de polling — 2xx=aprovado, 4xx=aguardando
//     (ApiError NÃO-fatal), 5xx=erro real.
//   - tratamento de erro: HttpError de transporte → ApiError{0,...};
//     HTTP>=400 → ApiError{status,...}; corpo malformado → ApiError.
//
// O FakeHttpClient registra method/url/body/headers/stop_token de cada chamada
// (calls()); a captura de extra_headers (S13) e do stop_token (Q5b) já está
// disponível. Os testes abaixo focam URL/método/corpo e efeito; o header de auth
// é exercitado em profundidade na suíte do CessGateway.
//
// A resposta "feliz" de pwd_authorize vem da fixture canônica
// tests/fixtures/token_response.json (Q5c / ACHADO-Q3-3: single source of truth,
// carregada via fixture_loader). Demais pseudo-segredos são inline (cobertos pela
// Allowlist 4 do gitleaks em tests/fixtures/*.json e tests/*_test.cpp).

#include "platform/bird_id_gateway.h"

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "core/interfaces/i_bird_id_gateway.h"
#include "fixture_loader.h"
#include "platform/logger.h"
#include "platform/test_doubles/fake_http_client.h"
#include "platform/test_doubles/fake_secret_store.h"
#include "shared/secure_string.h"

namespace {

using bids::core::HttpError;
using bids::core::HttpErrorKind;
using bids::core::HttpResponse;
using bids::core::PwdAuthorizeRequest;
using bids::core::SignHashRequest;
using bids::core::StartPushRequest;
using bids::platform::BirdIdGateway;
using bids::platform::ILogger;
using bids::platform::LogLevel;
using bids::platform::test_doubles::FakeHttpClient;
using bids::platform::test_doubles::FakeSecretStore;
using bids::shared::SecureString;
using ::testing::HasSubstr;
using ::testing::Not;

constexpr char kBaseUrl[] = "https://api.birdid.com.br";

// Logger de captura (test double de ILogger). Acumula as mensagens JÁ
// sanitizadas (o gateway chama Redactor::sanitize antes de logar) para asserir
// que um segredo — como a raw_signature — NÃO aparece em NENHUMA linha (ADR-006).
// Não persiste nada; só guarda em memória.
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

// Resposta 200 válida de pwd_authorize: carregada da fixture canônica
// tests/fixtures/token_response.json (Q5c — single source of truth). Função (não
// constexpr) porque lê do disco; devolve o JSON cru. O access_token é o pseudo da
// fixture ("test_access_token_abc123"); as asserções de valor abaixo usam esse
// mesmo valor — se a fixture mudar, o teste acompanha (esse é o ponto).
[[nodiscard]] std::string token_body() {
    return bids::test::load_fixture("token_response.json");
}

// Valor do access_token DENTRO da fixture token_response.json — referenciado nas
// asserções para manter teste e fixture acoplados a uma única fonte.
constexpr char kFixtureAccessToken[] = "test_access_token_abc123";

// Helper: monta o gateway com fake HTTP e fake store, retornando ponteiros aos
// fakes para inspeção. O http é shared_ptr (contrato do construtor).
struct Harness {
    std::shared_ptr<FakeHttpClient> http = std::make_shared<FakeHttpClient>();
    FakeSecretStore store;
    BirdIdGateway gateway{http, &store, /*logger=*/nullptr, kBaseUrl};
};

// Constrói um PwdAuthorizeRequest válido (move-only) com pseudo-credenciais.
PwdAuthorizeRequest make_pwd_request() {
    PwdAuthorizeRequest req;
    req.client_id = "app-client-id";
    req.client_secret = SecureString{std::string_view{"pseudo-client-secret"}};
    req.cpf = "12345678901";
    req.otp = SecureString{std::string_view{"123456"}};
    // scope/lifetime ficam no default do struct (signature_session / 604800).
    return req;
}

// ===========================================================================
// pwd_authorize — request correto
// ===========================================================================

TEST(BirdIdPwdAuthorize, MontaPostJsonParaEndpointCorretoComCamposObrigatorios) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, token_body()});
    PwdAuthorizeRequest req = make_pwd_request();

    // act
    auto res = h.gateway.pwd_authorize(req);

    // assert — sucesso e UMA chamada POST ao endpoint exato
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_JSON");
    EXPECT_EQ(call.url, "https://api.birdid.com.br/v0/oauth/pwd_authorize");

    // corpo: grant_type=password, scope/lifetime do contrato, credenciais no body
    const auto body = nlohmann::json::parse(call.body);
    EXPECT_EQ(body.at("grant_type"), "password");
    EXPECT_EQ(body.at("client_id"), "app-client-id");
    EXPECT_EQ(body.at("username"), "12345678901");
    EXPECT_EQ(body.at("scope"), "signature_session");
    EXPECT_EQ(body.at("lifetime"), 604800);
    // OTP vai como "password" no corpo do request (CLAUDE.md).
    EXPECT_EQ(body.at("password"), "123456");
}

TEST(BirdIdPwdAuthorize, ProviderOmitidoNoCorpoQuandoVazio) {
    // Contrato: provider é opcional; só entra no JSON quando preenchido (evita
    // mandar "provider":"" que o backend poderia interpretar errado).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, token_body()});
    PwdAuthorizeRequest req = make_pwd_request();  // provider vazio

    // act
    auto res = h.gateway.pwd_authorize(req);

    // assert
    ASSERT_TRUE(res.has_value());
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    EXPECT_FALSE(body.contains("provider"));
}

TEST(BirdIdPwdAuthorize, ProviderIncluidoNoCorpoQuandoPresente) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, token_body()});
    PwdAuthorizeRequest req = make_pwd_request();
    req.provider = "SOLUTIHOM";

    // act
    auto res = h.gateway.pwd_authorize(req);

    // assert
    ASSERT_TRUE(res.has_value());
    const auto body = nlohmann::json::parse(h.http->calls().front().body);
    ASSERT_TRUE(body.contains("provider"));
    EXPECT_EQ(body.at("provider"), "SOLUTIHOM");
}

// ===========================================================================
// pwd_authorize — parse da resposta
// ===========================================================================

TEST(BirdIdPwdAuthorize, ParseiaAccessTokenExpiresInEProviderDaResposta) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, token_body()});

    // act
    auto res = h.gateway.pwd_authorize(make_pwd_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->access_token.view(), kFixtureAccessToken);
    EXPECT_EQ(res->expires_in, 259200);
    EXPECT_EQ(res->provider, "SOLUTIHOM");
    EXPECT_EQ(res->authorization, "VCSchema dGVzdA==");
}

TEST(BirdIdPwdAuthorize, RespostaGiganteAcimaDoTetoViraApiErroSemParsear) {
    // S5(b): defense-in-depth anti-DoS — corpo 2xx absurdamente grande e recusado
    // por TAMANHO antes do parse, virando ApiError em vez de estourar memoria.
    // arrange
    Harness h;
    std::string gigante = R"({"access_token":")";
    gigante.append(static_cast<std::size_t>(9) * 1024 * 1024, 'A');  // 9 MiB > 8
    gigante += R"(","expires_in":1})";
    h.http->push_response(HttpResponse{200, gigante});

    // act — nao pode crashar nem travar; deve retornar erro.
    auto res = h.gateway.pwd_authorize(make_pwd_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
    EXPECT_THAT(res.error().message, Not(HasSubstr("AAAA")));  // ADR-006: nao vaza
    EXPECT_THAT(res.error().body, HasSubstr("truncado"));      // corpo CAPADO
}

TEST(BirdIdPwdAuthorize, ToleraStatus201ComoSucessoFamilia2xx) {
    // i_http_client.h / C3: a família 2xx INTEIRA é sucesso (CESS e até Bird-ID
    // podem responder 201). is_success() usa [200,300). Travamos o boundary.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{201, token_body()});

    // act
    auto res = h.gateway.pwd_authorize(make_pwd_request());

    // assert
    ASSERT_TRUE(res.has_value()) << "201 deve ser aceito como sucesso (2xx)";
    EXPECT_EQ(res->expires_in, 259200);
}

TEST(BirdIdPwdAuthorize, PersisteTokenNoKeyringComExpiresAtEnaoPersisteOtp) {
    // ADR-006: o access_token de sessão vai para o keyring com expires_at; o OTP
    // NUNCA é persistido. O FakeSecretStore deixa inspecionar o que foi gravado.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, token_body()});

    // act
    auto res = h.gateway.pwd_authorize(make_pwd_request());

    // assert
    ASSERT_TRUE(res.has_value());
    ASSERT_TRUE(h.store.has_key("access_token"));
    const auto stored = h.store.read("access_token");
    ASSERT_TRUE(stored.has_value());
    const auto record = nlohmann::json::parse(*stored);
    EXPECT_EQ(record.at("token"), kFixtureAccessToken);
    ASSERT_TRUE(record.contains("expires_at"));
    EXPECT_TRUE(record.at("expires_at").is_number_integer());

    // O OTP ("123456") NÃO pode aparecer em NENHUM segredo persistido.
    EXPECT_EQ(stored->find("123456"), std::string::npos)
        << "OTP jamais deve ser persistido (ADR-006)";
}

TEST(BirdIdPwdAuthorize, FalhaDePersistenciaNoKeyringEhDegradacaoNaoFatal) {
    // ADR-006: persistir é best-effort; se o keyring falhar, o login AINDA
    // sucede (o token já está na resposta). store=nullptr simula "sem keyring".
    // arrange
    auto http = std::make_shared<FakeHttpClient>();
    http->push_response(HttpResponse{200, token_body()});
    BirdIdGateway gateway{http, /*store=*/nullptr, nullptr, kBaseUrl};

    // act
    auto res = gateway.pwd_authorize(make_pwd_request());

    // assert — sucesso apesar de não haver onde persistir
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->expires_in, 259200);
}

// ===========================================================================
// pwd_authorize — erros
// ===========================================================================

TEST(BirdIdPwdAuthorize, HttpErrorDeTransporteViraApiErrorComStatusZero) {
    // Falha ABAIXO do HTTP (rede/TLS/timeout) → ApiError{status_code=0}.
    // arrange
    Harness h;
    h.http->push_error(HttpError{HttpErrorKind::Network, "conexao recusada", 7});

    // act
    auto res = h.gateway.pwd_authorize(make_pwd_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0)
        << "erro de transporte é pré-HTTP: status_code 0";
    EXPECT_FALSE(res.error().message.empty());
}

TEST(BirdIdPwdAuthorize, Status401ViraApiErrorComStatusEMensagemDoCorpo) {
    // HTTP >= 400 → ApiError preservando o status e extraindo "message"/"error".
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        401, R"({"error":"invalid_grant","message":"OTP invalido"})"});

    // act
    auto res = h.gateway.pwd_authorize(make_pwd_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 401);
    EXPECT_THAT(res.error().message, HasSubstr("OTP invalido"));
}

TEST(BirdIdPwdAuthorize, Status200ComCorpoMalformadoViraApiError) {
    // 2xx mas corpo não-JSON → ApiError (fail-secure, não inventa token).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, "isto nao eh json {{{"});

    // act
    auto res = h.gateway.pwd_authorize(make_pwd_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
}

TEST(BirdIdPwdAuthorize, Status200SemAccessTokenViraApiError) {
    // 2xx, JSON válido, mas SEM access_token (campo obrigatório) → ApiError.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({"expires_in":300})"});

    // act
    auto res = h.gateway.pwd_authorize(make_pwd_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_THAT(res.error().message, HasSubstr("access_token"));
}

// ===========================================================================
// sign_hash — request e parse
// ===========================================================================

TEST(BirdIdSignHash, MontaRequestComHashAlgoritmoEFormatoEExtraiRawSignature) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200,
        R"({"certificate_alias":"CERT:123","signatures":[{"id":"doc-1","raw_signature":"cHNldWRvc2ln"}]})"});
    SignHashRequest req;
    req.access_token = SecureString{std::string_view{"pseudo-session-token"}};
    req.certificate_alias = "CERT:123";
    req.hash = "aabbccdd11223344";
    // hash_algorithm/signature_format ficam no default (OID SHA-256 / "CMS").

    // act
    auto res = h.gateway.sign_hash(req);

    // assert — chamada e corpo
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_JSON");
    EXPECT_EQ(call.url, "https://api.birdid.com.br/v0/oauth/signature");

    const auto body = nlohmann::json::parse(call.body);
    EXPECT_EQ(body.at("certificate_alias"), "CERT:123");
    EXPECT_EQ(body.at("include_chain"), true);
    ASSERT_TRUE(body.at("hashes").is_array());
    ASSERT_EQ(body.at("hashes").size(), 1u);
    const auto& entry = body.at("hashes").front();
    EXPECT_EQ(entry.at("hash"), "aabbccdd11223344");
    EXPECT_EQ(entry.at("hash_algorithm"), "2.16.840.1.101.3.4.2.1");  // OID SHA-256
    EXPECT_EQ(entry.at("signature_format"), "CMS");

    // resultado: raw_signature extraída de signatures[0]
    EXPECT_EQ(res->raw_signature.view(), "cHNldWRvc2ln");
    EXPECT_EQ(res->certificate_alias, "CERT:123");
}

TEST(BirdIdSignHash, ArraySignaturesVazioViraApiError) {
    // 2xx com signatures:[] (sem assinatura) → ApiError: o contrato exige ≥1.
    // arrange
    Harness h;
    h.http->push_response(
        HttpResponse{200, R"({"certificate_alias":"C","signatures":[]})"});
    SignHashRequest req;
    req.access_token = SecureString{std::string_view{"pseudo-token"}};
    req.certificate_alias = "C";
    req.hash = "00";

    // act
    auto res = h.gateway.sign_hash(req);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
}

// --- C4 cobertura retroativa (impl inalterada — só testes) -----------------
// O sign_hash (C4) já estava implementado e correto, mas só tinha 2 testes.
// Os casos abaixo fecham a cobertura: o SecureString retornado, a tolerância
// 2xx, todos os ramos de erro (status HTTP, transporte, corpo malformado) e —
// crítico (ADR-006) — o não-vazamento da raw_signature no log.

// Constrói um SignHashRequest válido (move-only) com pseudo-credenciais.
SignHashRequest make_sign_hash_request() {
    SignHashRequest req;
    req.access_token = SecureString{std::string_view{"pseudo-session-token"}};
    req.certificate_alias = "CERT:123";
    req.hash = "aabbccdd11223344";
    return req;
}

TEST(BirdIdSignHash, RawSignatureRetornadaNoSecureStringComOValorCerto) {
    // O objetivo de C4: a raw_signature (segredo) chega no SecureString do
    // SignHashResponse com EXATAMENTE o valor de signatures[0].raw_signature.
    // O pseudo-valor é base64 puro (não-hex40, não-JWT): não é mascarado por
    // acaso, então o que sai do view() é fielmente o que veio no corpo.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200,
        R"({"certificate_alias":"CERT:123","signatures":)"
        R"([{"id":"doc-1","raw_signature":"cHNldWRvUmF3U2lnQmFzZTY0"}]})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->raw_signature.view(), "cHNldWRvUmF3U2lnQmFzZTY0");
    EXPECT_FALSE(res->raw_signature.empty());
    EXPECT_EQ(res->raw_signature.size(),
              std::string_view{"cHNldWRvUmF3U2lnQmFzZTY0"}.size());
}

TEST(BirdIdSignHash, CertificateAliasEcoadoDaRespostaSobrescreveODoRequest) {
    // certificate_alias é opcional na resposta; quando presente, é o ecoado pelo
    // Bird-ID que prevalece (pode normalizar o alias). Aqui o request manda
    // "CERT:123" e a resposta ecoa um alias diferente.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200,
        R"({"certificate_alias":"CERTIFICADO TESTE 1:12345678900","signatures":)"
        R"([{"id":"doc-1","raw_signature":"QQ=="}]})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->certificate_alias, "CERTIFICADO TESTE 1:12345678900");
}

TEST(BirdIdSignHash, CertificateAliasAusenteUsaODoRequestComoFallback) {
    // Sem certificate_alias na resposta, usa-se o do request (fallback).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200, R"({"signatures":[{"id":"doc-1","raw_signature":"QQ=="}]})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->certificate_alias, "CERT:123");  // o do request
}

TEST(BirdIdSignHash, ToleraStatus201ComoSucessoFamilia2xx) {
    // is_success = [200,300): um 201 também é sucesso (paridade com pwd_authorize).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        201,
        R"({"certificate_alias":"CERT:123","signatures":)"
        R"([{"id":"doc-1","raw_signature":"QQ=="}]})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_TRUE(res.has_value()) << "201 deve ser aceito como sucesso (2xx)";
    EXPECT_EQ(res->raw_signature.view(), "QQ==");
}

TEST(BirdIdSignHash, Status401ViraApiErrorComStatusEMensagemDoCorpo) {
    // Token expirado/sem permissão de assinar → 4xx. ApiError preserva o status
    // e extrai message/error do corpo para diagnóstico acionável.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        401, R"({"error":"invalid_token","message":"token expirado"})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 401);
    EXPECT_THAT(res.error().message, HasSubstr("token expirado"));
}

TEST(BirdIdSignHash, Status500ViraApiErrorComStatusPreservado) {
    // 5xx = falha do servidor de assinatura → ApiError com status preservado.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{500, R"({"message":"internal"})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 500);
}

TEST(BirdIdSignHash, HttpErrorDeTransporteViraApiErrorComStatusZero) {
    // Falha ABAIXO do HTTP (rede) durante a assinatura → ApiError{status_code=0}.
    // arrange
    Harness h;
    h.http->push_error(HttpError{HttpErrorKind::Network, "conexao recusada", 7});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0)
        << "erro de transporte é pré-HTTP: status_code 0";
    EXPECT_FALSE(res.error().message.empty());
}

TEST(BirdIdSignHash, TlsErrorDeTransporteViraApiErrorComStatusZero) {
    // ADR-006: falha de verificação TLS chega como HttpError{TlsError} e vira
    // ApiError pré-HTTP (status 0). O TLS é não-negociável; aqui só o mapeamento.
    // arrange
    Harness h;
    h.http->push_error(
        HttpError{HttpErrorKind::TlsError, "certificado nao confiavel", 60});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 0);
}

TEST(BirdIdSignHash, Status200ComCorpoMalformadoViraApiError) {
    // 2xx mas corpo não-JSON → ApiError (fail-secure; não inventa assinatura).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, "isto nao eh json {{{"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
}

TEST(BirdIdSignHash, Status200SemArraySignaturesViraApiError) {
    // 2xx, JSON válido, mas SEM o array signatures (obrigatório) → ApiError.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({"certificate_alias":"CERT:123"})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
    EXPECT_THAT(res.error().message, HasSubstr("signatures"));
}

TEST(BirdIdSignHash, SignaturesComTipoErradoViraApiError) {
    // signatures presente mas NÃO-array (ex.: objeto) → contrato quebrado.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200, R"({"certificate_alias":"CERT:123","signatures":{"id":"doc-1"}})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
    EXPECT_THAT(res.error().message, HasSubstr("signatures"));
}

TEST(BirdIdSignHash, PrimeiraSignatureSemRawSignatureViraApiError) {
    // signatures[0] presente mas SEM raw_signature (obrigatório) → ApiError.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200,
        R"({"certificate_alias":"CERT:123","signatures":[{"id":"doc-1"}]})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
    EXPECT_THAT(res.error().message, HasSubstr("raw_signature"));
}

TEST(BirdIdSignHash, RawSignatureComTipoErradoViraApiError) {
    // raw_signature presente mas não-string (ex.: número) → contrato quebrado.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200,
        R"({"certificate_alias":"CERT:123","signatures":)"
        R"([{"id":"doc-1","raw_signature":12345}]})"});

    // act
    auto res = h.gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 200);
    EXPECT_THAT(res.error().message, HasSubstr("raw_signature"));
}

TEST(BirdIdSignHash, RawSignatureNaoVazaNoLogDeSucesso) {
    // ADR-006 (crítico): a raw_signature (segredo) JAMAIS pode aparecer no log,
    // nem no caminho de sucesso. Usamos um CapturingLogger e um pseudo-valor
    // base64 que NÃO casa nenhum padrão genérico do Redactor (não-hex40, não-JWT)
    // — se ele NÃO aparece no log, é porque a impl não o loga (e não porque foi
    // mascarado por acaso).
    // arrange
    CapturingLogger log;
    auto http = std::make_shared<FakeHttpClient>();
    FakeSecretStore store;
    BirdIdGateway gateway{http, &store, &log, kBaseUrl};
    http->push_response(HttpResponse{
        200,
        R"({"certificate_alias":"CERT:123","signatures":)"
        R"([{"id":"doc-1","raw_signature":"cHNldWRvUmF3U2lnTm9Mb2dQbGVhc2U"}]})"});

    // act
    auto res = gateway.sign_hash(make_sign_hash_request());

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_FALSE(log.contains("cHNldWRvUmF3U2lnTm9Mb2dQbGVhc2U"))
        << "raw_signature JAMAIS pode aparecer no log (ADR-006)";
}

// ===========================================================================
// start_push — Push/QR
// ===========================================================================

TEST(BirdIdStartPush, ExtraiChallengeShortTokenQrCodeTtlNotified) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200,
        R"({"challenge":"chg-1","short_token":"st-1","qr_code":"data:image/png;base64,QQ==","auth_ttl":90,"notified":true})"});
    StartPushRequest req;
    req.client_id = "app-client-id";
    req.client_secret = SecureString{std::string_view{"pseudo-client-secret"}};

    // act
    auto res = h.gateway.start_push(req);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(h.http->calls().front().url,
              "https://api.birdid.com.br/v0/oauth/start");
    EXPECT_EQ(res->challenge, "chg-1");
    EXPECT_EQ(res->short_token, "st-1");
    EXPECT_EQ(res->qr_code, "data:image/png;base64,QQ==");
    EXPECT_EQ(res->auth_ttl, 90);
    EXPECT_TRUE(res->notified);
}

TEST(BirdIdStartPush, UsernameNoCorpoSomenteQuandoCpfFornecido) {
    // Contrato: username (CPF) é opcional no start; só entra no JSON se houver
    // cpf_cnpj (dispara push para aquele usuário). Sem CPF → só QR.
    // arrange
    Harness sem_cpf;
    sem_cpf.http->push_response(
        HttpResponse{200, R"({"challenge":"c","short_token":"s"})"});
    StartPushRequest req;
    req.client_id = "id";
    req.client_secret = SecureString{std::string_view{"sec"}};
    // cpf_cnpj vazio

    // act
    auto res = sem_cpf.gateway.start_push(req);

    // assert
    ASSERT_TRUE(res.has_value());
    const auto body = nlohmann::json::parse(sem_cpf.http->calls().front().body);
    EXPECT_FALSE(body.contains("username"));
}

TEST(BirdIdStartPush, SemChallengeViraApiError) {
    // challenge é obrigatório (sem ele não há o que pollar) → ApiError.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{200, R"({"short_token":"s"})"});
    StartPushRequest req;
    req.client_id = "id";
    req.client_secret = SecureString{std::string_view{"sec"}};

    // act
    auto res = h.gateway.start_push(req);

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_THAT(res.error().message, HasSubstr("challenge"));
}

// ===========================================================================
// poll_push_token — semântica de polling (2xx ok / 4xx pendente / 5xx erro)
// ===========================================================================

TEST(BirdIdPollPush, Status200ComAccessTokenRetornaSessaoAprovada) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200,
        R"({"access_token":"pseudo_at_aprovado","expires_in":300,"scope":"signature_session","username":"12345678901"})"});

    // act
    auto res = h.gateway.poll_push_token("short-token-xyz");

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    EXPECT_EQ(res->access_token.view(), "pseudo_at_aprovado");
    EXPECT_EQ(res->expires_in, 300);
    EXPECT_EQ(res->scope, "signature_session");
    EXPECT_EQ(res->username, "12345678901");
    // chamada foi GET ao endpoint de token
    EXPECT_EQ(h.http->calls().front().method, "GET");
    EXPECT_EQ(h.http->calls().front().url,
              "https://api.birdid.com.br/v0/oauth/token");
}

TEST(BirdIdPollPush, Status202EhTratadoComoSucessoExigindoAccessTokenNoCorpo) {
    // ACHADO-Q2-BIRD-1 (divergência de contrato): a interface (i_bird_id_gateway.h)
    // documenta "200 = autenticado" e cita ApiError{202,...} para "pendente". A
    // IMPLEMENTAÇÃO, porém, classifica TODA a família 2xx como sucesso (is_success
    // = [200,300)). Logo, um 202 SEM access_token NÃO é tratado como "pendente" e
    // sim como 2xx-malformado (ApiError de corpo inválido). Este teste documenta o
    // comportamento REAL para o integrador decidir (alinhar doc à impl ou vice).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{202, R"({"status":"pending"})"});

    // act
    auto res = h.gateway.poll_push_token("short-token-xyz");

    // assert — 202 sem access_token cai como erro de corpo (status 202 preservado)
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 202);
    EXPECT_THAT(res.error().message, HasSubstr("access_token"));
}

TEST(BirdIdPollPush, Status400EhPendenteNaoFatalAguardandoAprovacao) {
    // Semântica de polling da IMPL: 4xx = "ainda não aprovado" (o caller repete).
    // ApiError carrega o status e mensagem amena, sem logar como erro.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{400, R"({"error":"authorization_pending"})"});

    // act
    auto res = h.gateway.poll_push_token("short-token-xyz");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 400);
    EXPECT_THAT(res.error().message, HasSubstr("aguardando"));
}

TEST(BirdIdPollPush, Status404TambemEhPendente4xx) {
    // Boundary do range de "pendente": todo 4xx (400..499) é pendente. 404 inclui.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{404, "{}"});

    // act
    auto res = h.gateway.poll_push_token("st");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 404);
    EXPECT_THAT(res.error().message, HasSubstr("aguardando"));
}

TEST(BirdIdPollPush, Status500EhErroRealNaoPendente) {
    // 5xx = falha de servidor: NÃO é "aguardando" — é erro real (o caller deve
    // parar/alertar, não pollar para sempre). Distinto do caminho 4xx.
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{500, R"({"message":"internal"})"});

    // act
    auto res = h.gateway.poll_push_token("st");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().status_code, 500);
    EXPECT_THAT(res.error().message, ::testing::Not(HasSubstr("aguardando")));
}

TEST(BirdIdPollPush, Status200AprovadoPersisteTokenNoKeyring) {
    // Igual ao pwd_authorize: a aprovação via push também grava o token (ADR-006).
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200, R"({"access_token":"pseudo_push_at","expires_in":600})"});

    // act
    auto res = h.gateway.poll_push_token("st");

    // assert
    ASSERT_TRUE(res.has_value());
    ASSERT_TRUE(h.store.has_key("access_token"));
    const auto record =
        nlohmann::json::parse(*h.store.read("access_token"));
    EXPECT_EQ(record.at("token"), "pseudo_push_at");
}

// ===========================================================================
// user_discovery — body exige client_id + client_secret (S18a)
// ---------------------------------------------------------------------------
// Contrato VERIFICADO (doc oficial, crawl completo): alem de user_cpf_cnpj e
// val_cpf_cnpj, o body de POST /v0/oauth/user-discovery EXIGE client_id e
// client_secret. O client_secret trafega via SecureString (ADR-006: nao copia
// em claro) e nao pode vazar no log.
// ===========================================================================

TEST(BirdIdUserDiscovery, BodyContemCredenciaisAlemDoCpf) {
    // arrange
    Harness h;
    h.http->push_response(
        HttpResponse{200, R"({"status":"S","slots":[{"slot_alias":"SOLUTIHOM","label":"Cert Teste"}]})"});
    SecureString secret{std::string_view{"pseudo-client-secret"}};

    // act
    auto res = h.gateway.user_discovery("12345678901", "app-client-id", secret);

    // assert — endpoint correto e UMA chamada
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(h.http->calls().size(), 1u);
    const auto& call = h.http->calls().front();
    EXPECT_EQ(call.method, "POST_JSON");
    EXPECT_EQ(call.url, "https://api.birdid.com.br/v0/oauth/user-discovery");

    // body: CPF (tipo e valor) + credenciais agora obrigatorias
    const auto body = nlohmann::json::parse(call.body);
    EXPECT_EQ(body.at("user_cpf_cnpj"), "12345678901");
    EXPECT_EQ(body.at("val_cpf_cnpj"), "12345678901");
    EXPECT_EQ(body.at("client_id"), "app-client-id");
    EXPECT_EQ(body.at("client_secret"), "pseudo-client-secret");
}

TEST(BirdIdUserDiscovery, ParseiaSlotsDaResposta) {
    // arrange
    Harness h;
    h.http->push_response(HttpResponse{
        200,
        R"({"status":"S","slots":[{"slot_alias":"SOLUTIHOM","label":"Cert A"},{"slot_alias":"VAULTIDHOM","label":"Cert B"}]})"});
    SecureString secret{std::string_view{"sec"}};

    // act
    auto res = h.gateway.user_discovery("12345678901", "id", secret);

    // assert
    ASSERT_TRUE(res.has_value()) << res.error().message;
    ASSERT_EQ(res->slots.size(), 2u);
    EXPECT_EQ(res->slots[0].slot_alias, "SOLUTIHOM");
    EXPECT_EQ(res->slots[0].label, "Cert A");
    EXPECT_EQ(res->slots[1].slot_alias, "VAULTIDHOM");
}

TEST(BirdIdUserDiscovery, ClientSecretNaoVazaNoLogDeSucesso) {
    // ADR-006: o client_secret enviado no body NUNCA pode aparecer em log claro.
    // arrange
    CapturingLogger logger;
    auto http = std::make_shared<FakeHttpClient>();
    FakeSecretStore store;
    BirdIdGateway gateway{http, &store, &logger, kBaseUrl};
    http->push_response(
        HttpResponse{200, R"({"status":"S","slots":[]})"});
    SecureString secret{std::string_view{"top-secret-value-987"}};

    // act
    auto res = gateway.user_discovery("12345678901", "id", secret);

    // assert
    ASSERT_TRUE(res.has_value());
    EXPECT_FALSE(logger.contains("top-secret-value-987"));
}

}  // namespace
