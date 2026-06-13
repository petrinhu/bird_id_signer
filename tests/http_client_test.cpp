// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q2 — CurlHttpClient (Foundation / F2, F2b, S2; ADR-004, ADR-005, ADR-006).
//
// Exercita a IMPLEMENTAÇÃO REAL bids::platform::CurlHttpClient (não um fake) no
// que é OBSERVÁVEL sem rede externa. O TLS hardened (VERIFYPEER=1/VERIFYHOST=2)
// e o backoff exponencial são código de borda do libcurl que só dispara contra
// um servidor real; aqui travamos os contratos que NÃO exigem um servidor TLS:
//
//   1. make_bearer_header — formatação exata da linha de header (puro).
//   2. RetryPolicy — defaults do contrato (F2b) e setter (sem dormir).
//   3. Estado movido — cada verbo recusa com HttpError{Other} (não-UB; ADR-004).
//   4. Cancelamento cooperativo — stop_token já sinalizado ⇒ HttpError{Cancelled}
//      ANTES de qualquer espera de rede (o perform reescreve para Cancelled).
//   5. Classificação de erro de transporte — conexão recusada em loopback
//      (127.0.0.1 numa porta fechada) cai em kind transiente (Network/Timeout),
//      NUNCA em HttpResponse. Isso exercita classify() + perform() reais sem
//      tocar a Internet.
//
// LIMITE conhecido (ver relatório, ACHADO-Q2-HTTP-1): o CurlHttpClient não expõe
// uma seam abaixo do libcurl, então o NÚMERO de tentativas de retry e o efeito
// exato dos setopt TLS não são observáveis em unit determinístico — exigiriam um
// servidor TLS de teste (integração) ou um shim de CURL*. O comportamento de
// "POST nunca faz retry" está garantido estruturalmente (o loop de retry só
// existe em get()); aqui cobrimos o lado observável (POST a host morto retorna
// uma única falha transiente, sem laço).

#include "platform/http_client.h"

#include <span>
#include <stop_token>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "core/interfaces/i_http_client.h"

namespace {

using bids::core::HttpErrorKind;
using bids::platform::CurlHttpClient;
using bids::platform::make_bearer_header;
using bids::platform::RetryPolicy;

// Endereço de loopback numa porta reservada/efêmera-baixa onde NINGUÉM escuta:
// o kernel recusa o connect() imediatamente (ECONNREFUSED) — sem tráfego de
// rede real, sem dependência externa, resposta em microssegundos. 127.0.0.1:9
// (porta "discard", tipicamente fechada em desktop) serve como buraco negro.
constexpr char kDeadLoopbackUrl[] = "http://127.0.0.1:9/";

// ===========================================================================
// make_bearer_header — formatação da linha de Authorization (puro, F2)
// ===========================================================================

TEST(MakeBearerHeader, MontaLinhaAuthorizationBearerExata) {
    // arrange / act
    const std::string h = make_bearer_header("abc123token");

    // assert — a linha vai inteira para o curl_slist; precisa do nome do header,
    // dois-pontos-espaço e o esquema "Bearer ". Qualquer desvio quebra o auth.
    EXPECT_EQ(h, "Authorization: Bearer abc123token");
}

TEST(MakeBearerHeader, TokenVazioAindaProduzLinhaBemFormada) {
    // Boundary: token vazio não deve corromper a sintaxe do header (o servidor é
    // quem rejeita o bearer vazio; o cliente não deve produzir lixo).
    // arrange / act
    const std::string h = make_bearer_header("");

    // assert
    EXPECT_EQ(h, "Authorization: Bearer ");
}

// ===========================================================================
// RetryPolicy — contrato dos defaults (F2b / ADR-005)
// ===========================================================================

TEST(RetryPolicyDefaults, ValoresPadraoBatemComOContratoF2b) {
    // O cabeçalho documenta: 3 retries, 200ms inicial, teto 5000ms. Travamos os
    // defaults para que uma mudança acidental seja detectada (compõem o SLA de
    // resiliência do GET).
    // arrange / act
    const RetryPolicy p{};

    // assert
    EXPECT_EQ(p.max_retries, 3);
    EXPECT_EQ(p.initial_delay_ms, 200);
    EXPECT_EQ(p.max_delay_ms, 5000);
}

TEST(RetryPolicySetter, SetRetryPolicyNaoLancaEAceitaPoliticaCustomizada) {
    // set_retry_policy é noexcept e espelha a política; aqui garantimos que
    // aceitar uma política (inclusive zero retries) não quebra a instância. O
    // efeito observável (sem rede) é apenas "não lança / objeto segue usável".
    // arrange
    CurlHttpClient client;

    // act / assert — não deve lançar
    EXPECT_NO_THROW(client.set_retry_policy(RetryPolicy{0, 1, 1}));
    EXPECT_NO_THROW(client.set_retry_policy(RetryPolicy{5, 10, 100}));
}

// ===========================================================================
// Estado movido — cada verbo recusa de forma segura (ADR-004; sem UB)
// ===========================================================================
//
// Após mover-de, o Impl é nullptr. Os três verbos devem devolver
// HttpError{Other,"cliente HTTP em estado movido"} em vez de derreferenciar
// nullptr. Isso é o contrato de "move-only seguro" do recurso libcurl.

TEST(CurlHttpClientMovido, GetEmEstadoMovidoRetornaHttpErrorOther) {
    // arrange
    CurlHttpClient origem;
    CurlHttpClient destino = std::move(origem);

    // act
    auto res = origem.get(kDeadLoopbackUrl);  // NOLINT(bugprone-use-after-move)

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().kind, HttpErrorKind::Other);
}

TEST(CurlHttpClientMovido, PostJsonEmEstadoMovidoRetornaHttpErrorOther) {
    // arrange
    CurlHttpClient origem;
    CurlHttpClient destino = std::move(origem);

    // act
    auto res = origem.post_json(kDeadLoopbackUrl, "{}");  // NOLINT(bugprone-use-after-move)

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().kind, HttpErrorKind::Other);
}

TEST(CurlHttpClientMovido, PostMultipartEmEstadoMovidoRetornaHttpErrorOther) {
    // arrange
    CurlHttpClient origem;
    CurlHttpClient destino = std::move(origem);

    // act
    auto res = origem.post_multipart(kDeadLoopbackUrl,  // NOLINT(bugprone-use-after-move)
                                     "/nao/importa.bin", "document");

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().kind, HttpErrorKind::Other);
}

// ===========================================================================
// Cancelamento cooperativo (ADR-004) — stop_token já sinalizado ⇒ Cancelled
// ===========================================================================
//
// Com o stop_token sinalizado ANTES da chamada, a XFERINFOFUNCTION aborta cedo
// e o perform() força HttpErrorKind::Cancelled mesmo que o curl tenha começado
// a falhar por outro motivo (corrida resolvida a favor de Cancelled). É o
// caminho que a UI usa para o botão "Cancelar". Determinístico: não depende de
// timing de rede, pois o token já está set.

TEST(CurlHttpClientCancel, GetComStopJaSinalizadoRetornaCancelled) {
    // arrange
    CurlHttpClient client;
    client.set_retry_policy(RetryPolicy{0, 1, 1});  // sem backoff p/ não atrasar
    std::stop_source src;
    src.request_stop();  // já cancelado antes de chamar

    // act
    auto res = client.get(kDeadLoopbackUrl, {}, src.get_token());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().kind, HttpErrorKind::Cancelled);
}

TEST(CurlHttpClientCancel, PostJsonComStopJaSinalizadoRetornaCancelled) {
    // POST não tem retry, mas o cancelamento cooperativo vale igual (ADR-004).
    // arrange
    CurlHttpClient client;
    std::stop_source src;
    src.request_stop();

    // act
    auto res = client.post_json(kDeadLoopbackUrl, "{}", {}, src.get_token());

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().kind, HttpErrorKind::Cancelled);
}

// ===========================================================================
// Classificação de erro de transporte — conexão recusada em loopback
// ===========================================================================
//
// Sem servidor na porta, o connect falha. O contrato (i_http_client.h) exige:
//   - NUNCA virar HttpResponse (não é 4xx/5xx — é falha ABAIXO do HTTP);
//   - kind transiente (Network ou Timeout) — a classe que o F2b consideraria
//     para retry. Aceitamos ambos: a depender do stack TCP local, ECONNREFUSED
//     vira CURLE_COULDNT_CONNECT (Network) ou, em casos de filtro, timeout.
// Isto exercita classify() + perform() reais. max_retries=0 mantém rápido e
// não-flaky (uma única tentativa).

TEST(CurlHttpClientTransporte, GetParaPortaFechadaRetornaErroTransienteNaoResponse) {
    // arrange
    CurlHttpClient client;
    client.set_retry_policy(RetryPolicy{0, 1, 1});  // 0 retries: 1 tentativa só

    // act
    auto res = client.get(kDeadLoopbackUrl);

    // assert
    ASSERT_FALSE(res.has_value())
        << "conexão recusada deve ser HttpError, nunca HttpResponse";
    const HttpErrorKind kind = res.error().kind;
    EXPECT_TRUE(kind == HttpErrorKind::Network || kind == HttpErrorKind::Timeout)
        << "esperava classe transiente (Network/Timeout) para porta fechada";
}

TEST(CurlHttpClientTransporte, PostJsonParaPortaFechadaRetornaErroTransiente) {
    // POST a host morto: também é falha de transporte (não HttpResponse). Como o
    // POST não tem laço de retry, retorna depois de UMA tentativa — o teste é
    // rápido por construção (se houvesse retry indevido, o caso de GET com
    // backoff seria o que atrasaria; POST não dorme).
    // arrange
    CurlHttpClient client;

    // act
    auto res = client.post_json(kDeadLoopbackUrl, R"({"k":"v"})");

    // assert
    ASSERT_FALSE(res.has_value());
    const HttpErrorKind kind = res.error().kind;
    EXPECT_TRUE(kind == HttpErrorKind::Network || kind == HttpErrorKind::Timeout);
    // curl_code bruto preservado para diagnóstico (contrato HttpError.curl_code).
    EXPECT_NE(res.error().curl_code, 0)
        << "curl_code bruto deve acompanhar o erro de transporte";
}

TEST(CurlHttpClientTransporte, MensagemDeErroNaoVazaSegredoDoHeaderAuthorization) {
    // ADR-006: a mensagem de HttpError descreve a falha de transporte e não deve
    // ecoar o conteúdo dos headers (que podem conter "Bearer <token>"). Aqui
    // passamos um header com um pseudo-token e conferimos que a mensagem de erro
    // de transporte não o contém. (Pseudo-token inline — Allowlist 4 gitleaks.)
    // arrange
    CurlHttpClient client;
    client.set_retry_policy(RetryPolicy{0, 1, 1});
    const std::string fake_token = "PSEUDO_TOKEN_NAO_SECRETO_0c95bfe4";
    const std::vector<std::string> headers{make_bearer_header(fake_token)};

    // act
    auto res = client.get(kDeadLoopbackUrl, std::span<const std::string>(headers));

    // assert
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().message.find(fake_token), std::string::npos)
        << "a mensagem de erro de transporte não pode conter o token do header";
}

}  // namespace
