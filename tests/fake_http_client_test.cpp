// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q5b — FakeHttpClient: captura do stop_token (ACHADO-Q2-FAKE-1; ADR-004).
//
// O FakeHttpClient é o test double de bids::core::IHttpClient usado pelos testes
// dos gateways REAIS (CessGateway/BirdIdGateway) sem rede. Para que esses testes
// possam ASSEVERAR a propagação do cancelamento cooperativo ponta-a-ponta, o fake
// precisa ser um instrumento FIEL: o stop_token que o chamador passa a get/
// post_json/post_multipart tem de CHEGAR ao registro da chamada (Call), e não ser
// silenciosamente descartado (estado anterior: `std::stop_token /*stop*/`).
//
// Estes testes travam o CONTRATO do instrumento:
//   - o token passado é capturado em Call::stop (mesmo stop_state do source);
//   - Call::stop_requested() reflete o source no instante da chamada;
//   - Call::stop_possible() distingue "token propagado" (source associado) de
//     "default {}" (sem source) — é a asserção central de "o token chegou";
//   - vale para os TRÊS verbos (GET/POST_JSON/POST_MULTIPART);
//   - o token capturado segue o source: pedir stop DEPOIS da chamada é observável
//     pelo Call (o stop_token compartilha o estado — não é um snapshot booleano).
//
// Sem rede; não toca disco. O multipart aponta para um path arbitrário (o fake
// não lê o arquivo — só registra a chamada).

#include "platform/test_doubles/fake_http_client.h"

#include <span>
#include <stop_token>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "core/interfaces/i_http_client.h"

namespace {

using bids::core::HttpResponse;
using bids::platform::test_doubles::FakeHttpClient;

constexpr char kUrl[] = "https://example.test/x";

// ===========================================================================
// GET — captura do stop_token
// ===========================================================================

TEST(FakeHttpClientStopToken, GetComStopSinalizadoChegaAoCall) {
    // arrange — token JÁ cancelado antes da chamada
    FakeHttpClient http;
    http.push_response(HttpResponse{200, "{}"});
    std::stop_source src;
    src.request_stop();

    // act
    auto res = http.get(kUrl, {}, src.get_token());

    // assert — a chamada registrou um token associado E já sinalizado
    ASSERT_TRUE(res.has_value());
    ASSERT_EQ(http.calls().size(), 1u);
    const auto& call = http.calls().front();
    EXPECT_EQ(call.method, "GET");
    EXPECT_TRUE(call.stop_possible())
        << "o stop_token propagado deve estar associado a um source";
    EXPECT_TRUE(call.stop_requested())
        << "o cancelamento pedido no source deve ser visível no token capturado";
}

TEST(FakeHttpClientStopToken, GetSemStopUsaDefaultSemSource) {
    // arrange — chamada SEM stop_token (default {} do contrato IHttpClient)
    FakeHttpClient http;
    http.push_response(HttpResponse{200, "{}"});

    // act — usa o default do parâmetro stop
    auto res = http.get(kUrl);

    // assert — default {} não tem source ⇒ não é "possível" cancelar
    ASSERT_TRUE(res.has_value());
    ASSERT_EQ(http.calls().size(), 1u);
    const auto& call = http.calls().front();
    EXPECT_FALSE(call.stop_possible())
        << "sem source associado, stop_possible() é false (distingue de propagado)";
    EXPECT_FALSE(call.stop_requested());
}

TEST(FakeHttpClientStopToken, GetTokenAssociadoMasNaoSinalizadoEhPossivelMasNaoRequerido) {
    // arrange — source vivo, porém SEM request_stop(): token "armado" mas não puxado
    FakeHttpClient http;
    http.push_response(HttpResponse{200, "{}"});
    std::stop_source src;

    // act
    auto res = http.get(kUrl, {}, src.get_token());

    // assert
    ASSERT_TRUE(res.has_value());
    const auto& call = http.calls().front();
    EXPECT_TRUE(call.stop_possible());
    EXPECT_FALSE(call.stop_requested());
}

// ===========================================================================
// POST_JSON — captura do stop_token
// ===========================================================================

TEST(FakeHttpClientStopToken, PostJsonComStopSinalizadoChegaAoCall) {
    // arrange
    FakeHttpClient http;
    http.push_response(HttpResponse{201, "{}"});
    std::stop_source src;
    src.request_stop();

    // act
    auto res = http.post_json(kUrl, R"({"k":"v"})", {}, src.get_token());

    // assert
    ASSERT_TRUE(res.has_value());
    const auto& call = http.calls().front();
    EXPECT_EQ(call.method, "POST_JSON");
    EXPECT_TRUE(call.stop_possible());
    EXPECT_TRUE(call.stop_requested());
}

// ===========================================================================
// POST_MULTIPART — captura do stop_token
// ===========================================================================

TEST(FakeHttpClientStopToken, PostMultipartComStopSinalizadoChegaAoCall) {
    // arrange — o fake NÃO lê o arquivo; path arbitrário basta para registrar.
    FakeHttpClient http;
    http.push_response(HttpResponse{201, "{}"});
    std::stop_source src;
    src.request_stop();

    // act
    auto res = http.post_multipart(kUrl, "/tmp/whatever.bin", "document", {},
                                   src.get_token());

    // assert
    ASSERT_TRUE(res.has_value());
    const auto& call = http.calls().front();
    EXPECT_EQ(call.method, "POST_MULTIPART");
    EXPECT_EQ(call.field, "document");
    EXPECT_TRUE(call.stop_possible());
    EXPECT_TRUE(call.stop_requested());
}

// ===========================================================================
// Semântica de compartilhamento de estado (não é um snapshot booleano)
// ===========================================================================

TEST(FakeHttpClientStopToken, TokenCapturadoSegueOSourceQuandoCanceladoDepois) {
    // O Call guarda o stop_token (que COMPARTILHA o stop_state do source), não um
    // bool fotografado na hora. Logo, cancelar o source DEPOIS da chamada já é
    // observável pelo token capturado — exatamente a semântica que permite a uma
    // transferência "em curso" ser abortada (ADR-004).
    // arrange
    FakeHttpClient http;
    http.push_response(HttpResponse{200, "{}"});
    std::stop_source src;

    // act — chama ANTES de pedir stop
    auto res = http.get(kUrl, {}, src.get_token());
    ASSERT_TRUE(res.has_value());
    const auto& call = http.calls().front();
    ASSERT_TRUE(call.stop_possible());
    EXPECT_FALSE(call.stop_requested()) << "ainda não pedimos stop";

    // pede stop agora, com o token já guardado no Call
    src.request_stop();

    // assert — o token guardado reflete o novo estado do source
    EXPECT_TRUE(call.stop_requested())
        << "o token compartilha o stop_state do source; não é snapshot";
}

// ===========================================================================
// Headers + stop_token coexistem (a captura de um não quebra a do outro)
// ===========================================================================

TEST(FakeHttpClientStopToken, HeadersEStopSaoCapturadosJuntos) {
    // Regressão: a adição do campo stop ao Call (Q5b) não pode regredir a captura
    // de headers (S13). Ambos devem aparecer no mesmo Call.
    // arrange
    FakeHttpClient http;
    http.push_response(HttpResponse{200, "{}"});
    std::stop_source src;
    src.request_stop();
    const std::vector<std::string> headers{"Authorization: Bearer xyz"};

    // act
    auto res = http.get(kUrl, std::span<const std::string>(headers), src.get_token());

    // assert
    ASSERT_TRUE(res.has_value());
    const auto& call = http.calls().front();
    EXPECT_TRUE(call.has_header_containing("Authorization: Bearer"));
    EXPECT_TRUE(call.stop_requested());
}

}  // namespace
