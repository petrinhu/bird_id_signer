// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q5d — Integração TLS ponta-a-ponta (ACHADO-Q2-HTTP-1; ADR-006; complementa T1).
//
// Trava, contra servidores TLS REAIS, que o CurlHttpClient concreto aplica
// CURLOPT_SSL_VERIFYPEER=1 + CURLOPT_SSL_VERIFYHOST=2 SEM toggle de desligar:
//   - cert EXPIRADO, AUTO-ASSINADO e de HOST ERRADO ⇒ a conexão DEVE FALHAR
//     (HttpError; idealmente kind TlsError). Se passasse, a verificação estaria
//     desligada — exatamente o que ADR-006 proíbe.
//   - cert VÁLIDO ⇒ a conexão DEVE ter sucesso (HttpResponse 2xx). Garante que o
//     hardening não é um "nega tudo" trivial: rejeita só o que é inseguro.
//
// Os unit tests de http_client_test.cpp cobrem o lado observável SEM rede (estado
// movido, cancelamento, classificação de erro em loopback morto). O efeito real
// dos setopt de TLS só dispara contra um servidor TLS — é o que ESTE teste faz,
// usando os endpoints públicos do badssl.com (padrão da indústria p/ esse fim).
//
// --- GATING (por que isto NÃO roda no ctest hermético local) ----------------
// Este é um teste de REDE: depende de DNS + egress + dos serviços do badssl.com.
// No ctest local (offline / hermético) ele NÃO pode quebrar nem exigir internet.
// Dupla cancela:
//   1. Label CTest "network" (ver tests/CMakeLists.txt) — o CI roda só este label
//      com `ctest -L network`; o conjunto hermético usa `ctest -LE network`.
//   2. Guard de runtime BIDS_TLS_IT: sem a env var, cada caso faz GTEST_SKIP()
//      ANTES de tocar a rede. Assim, mesmo se alguém rodar este alvo sem filtro
//      offline, ele PULA (não falha).
// O CI seta BIDS_TLS_IT=1 num job com egress garantido (CI pendente de porte para GitHub Actions).

#include "platform/http_client.h"

#include <cstdlib>  // std::getenv
#include <string_view>

#include <gtest/gtest.h>

#include "core/interfaces/i_http_client.h"

namespace {

using bids::core::HttpErrorKind;
using bids::platform::CurlHttpClient;

// Endpoints canônicos do badssl.com (projeto público mantido p/ testar clientes
// TLS). Os três primeiros DEVEM falhar a verificação; o último DEVE passar.
constexpr char kExpired[]    = "https://expired.badssl.com/";
constexpr char kSelfSigned[] = "https://self-signed.badssl.com/";
constexpr char kWrongHost[]  = "https://wrong.host.badssl.com/";
constexpr char kValid[]      = "https://badssl.com/";

// true se o teste de rede está habilitado (CI seta BIDS_TLS_IT=1). Fora do CI,
// retorna false e os casos se auto-pulam — o ctest local segue hermético.
[[nodiscard]] bool network_it_enabled() {
    const char* v = std::getenv("BIDS_TLS_IT");
    return v != nullptr && std::string_view{v} == "1";
}

// Skip padronizado quando o IT de rede não está habilitado. Macro p/ que o
// GTEST_SKIP() retorne do CORPO do teste (não da função helper).
#define SKIP_IF_NO_NETWORK()                                            \
    do {                                                                \
        if (!network_it_enabled()) {                                    \
            GTEST_SKIP() << "IT de rede desabilitado (defina BIDS_TLS_IT=1 " \
                            "num ambiente com egress p/ rodar)";        \
        }                                                               \
    } while (0)

// ===========================================================================
// Certificado INVÁLIDO ⇒ conexão recusada (a verificação está LIGADA)
// ===========================================================================

TEST(TlsIntegration, CertificadoExpiradoFalhaAVerificacao) {
    SKIP_IF_NO_NETWORK();
    // arrange
    CurlHttpClient client;

    // act
    auto res = client.get(kExpired);

    // assert — NÃO pode haver HttpResponse: a verificação TLS tem de barrar.
    ASSERT_FALSE(res.has_value())
        << "cert EXPIRADO foi aceito (status " << (res ? res->status_code : -1)
        << ") — VERIFYPEER/VERIFYHOST estariam desligados (viola ADR-006)";
    EXPECT_EQ(res.error().kind, HttpErrorKind::TlsError)
        << "esperado TlsError; veio kind=" << static_cast<int>(res.error().kind)
        << " curl_code=" << res.error().curl_code;
}

TEST(TlsIntegration, CertificadoAutoAssinadoFalhaAVerificacao) {
    SKIP_IF_NO_NETWORK();
    // arrange
    CurlHttpClient client;

    // act
    auto res = client.get(kSelfSigned);

    // assert
    ASSERT_FALSE(res.has_value())
        << "cert AUTO-ASSINADO foi aceito — verificação de cadeia desligada?";
    EXPECT_EQ(res.error().kind, HttpErrorKind::TlsError)
        << "veio kind=" << static_cast<int>(res.error().kind)
        << " curl_code=" << res.error().curl_code;
}

TEST(TlsIntegration, HostnameErradoFalhaAVerificacao) {
    SKIP_IF_NO_NETWORK();
    // arrange — cert válido porém para OUTRO hostname: VERIFYHOST=2 deve barrar.
    CurlHttpClient client;

    // act
    auto res = client.get(kWrongHost);

    // assert
    ASSERT_FALSE(res.has_value())
        << "hostname ERRADO foi aceito — VERIFYHOST não está em 2 (viola ADR-006)";
    EXPECT_EQ(res.error().kind, HttpErrorKind::TlsError)
        << "veio kind=" << static_cast<int>(res.error().kind)
        << " curl_code=" << res.error().curl_code;
}

// ===========================================================================
// Certificado VÁLIDO ⇒ conexão bem-sucedida (não é "nega tudo" trivial)
// ===========================================================================

TEST(TlsIntegration, CertificadoValidoConecta) {
    SKIP_IF_NO_NETWORK();
    // arrange
    CurlHttpClient client;

    // act
    auto res = client.get(kValid);

    // assert — handshake OK e resposta HTTP (2xx). Prova que o hardening rejeita
    // só o inseguro: um cert legítimo passa. (Não seguimos redirect — FOLLOW=0 —
    // então esperamos a resposta direta do host.)
    ASSERT_TRUE(res.has_value())
        << "cert VÁLIDO foi recusado (kind="
        << static_cast<int>(res.error().kind)
        << " curl_code=" << res.error().curl_code
        << " msg=" << res.error().message << ") — falso positivo de TLS?";
    EXPECT_GE(res->status_code, 200);
    EXPECT_LT(res->status_code, 300)
        << "status inesperado do endpoint válido: " << res->status_code;
}

}  // namespace
