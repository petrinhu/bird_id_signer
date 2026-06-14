// SPDX-License-Identifier: AGPL-3.0-or-later
//
// G2 — Lógica pura extraída da LoginView (Front), testável sem GTK.
//
// A LoginView é gtkmm/libadwaita e não é compilada como lib (vai direto no
// executável), logo não é linkável pelos testes. As duas decisões puras que ela
// toma foram destacadas para src/ui/login_logic.h (header-only, namespace
// bids::ui), preservando o comportamento EXATO do anonymous namespace original:
//
//   - resolve_credential(store, key, fallback): override do usuário no keyring
//     tem prioridade; ausente/vazio recai no default embarcado (ADR-006). Cuida
//     tanto de client_id (não-secreto) quanto de client_secret (SEGREDO) — a
//     função apenas devolve a string; quem zera/protege é o chamador.
//   - is_pending_status(code): true enquanto o polling do QR/Push está pendente
//     (202/401/428/0), false em aprovação (200) ou falha terminal (404/500/...).
//
// Test double: FakeSecretStore (F4b), em memória, sem D-Bus.

#include "ui/login_logic.h"

#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include <gtest/gtest.h>

#include "core/interfaces/i_secret_store.h"
#include "platform/test_doubles/fake_secret_store.h"
#include "shared/secure_string.h"

namespace {

using bids::core::ISecretStore;
using bids::core::SecretError;
using bids::core::SecretErrorKind;
using bids::platform::test_doubles::FakeSecretStore;
using bids::shared::SecureString;
using bids::ui::is_pending_status;
using bids::ui::parse_session_json;
using bids::ui::PersistedSession;
using bids::ui::resolve_credential;
using bids::ui::resolve_credential_secure;
using bids::ui::serialize_session_json;

// ===========================================================================
// is_pending_status — semântica de polling do QR/Push
// ===========================================================================
//
// Contrato observável (LoginView::run_qr_polling): enquanto pendente, o gateway
// sinaliza com status "ainda aguardando"; só aí o worker continua o loop. Em
// aprovação (200) ou falha terminal, o polling encerra.

TEST(IsPendingStatus, Status202Accepted_EhPendente) {
    EXPECT_TRUE(is_pending_status(202));
}

TEST(IsPendingStatus, Status401_EhPendente_AlgunsServidoresBirdIdAntesDaAprovacao) {
    EXPECT_TRUE(is_pending_status(401));
}

TEST(IsPendingStatus, Status428PreconditionRequired_EhPendente) {
    EXPECT_TRUE(is_pending_status(428));
}

TEST(IsPendingStatus, StatusZero_PreTransporteTransitorio_EhPendente) {
    // 0 = falha de rede antes da resposta HTTP (rede instável); NÃO é terminal —
    // o polling deve insistir.
    EXPECT_TRUE(is_pending_status(0));
}

TEST(IsPendingStatus, Status200OK_NaoEhPendente_EhAprovacao) {
    // Aprovação encerra o loop; tratá-la como pendente faria o polling nunca sair.
    EXPECT_FALSE(is_pending_status(200));
}

TEST(IsPendingStatus, Status404NotFound_NaoEhPendente_FalhaTerminal) {
    EXPECT_FALSE(is_pending_status(404));
}

TEST(IsPendingStatus, Status500InternalServerError_NaoEhPendente_FalhaTerminal) {
    EXPECT_FALSE(is_pending_status(500));
}

TEST(IsPendingStatus, OutrosCodigosTerminais_NaoSaoPendentes) {
    // Defesa do contorno: apenas o conjunto {0,202,401,428} é pendente; qualquer
    // outro 2xx/4xx/5xx é desfecho terminal.
    EXPECT_FALSE(is_pending_status(201));
    EXPECT_FALSE(is_pending_status(204));
    EXPECT_FALSE(is_pending_status(400));
    EXPECT_FALSE(is_pending_status(403));
    EXPECT_FALSE(is_pending_status(429));  // vizinho de 428: NÃO é pendente
    EXPECT_FALSE(is_pending_status(503));
}

// ===========================================================================
// resolve_credential — prioridade keyring > default embarcado
// ===========================================================================

TEST(ResolveCredential, KeyringComValor_RetornaOValorDoKeyring) {
    FakeSecretStore store;
    ASSERT_TRUE(store.write("client_id", "id-do-usuario-123").has_value());

    EXPECT_EQ(resolve_credential(&store, "client_id", "fallback-embarcado"),
              "id-do-usuario-123");
}

TEST(ResolveCredential, KeyringMiss_NotFound_RecaiNoFallbackEmbarcado) {
    FakeSecretStore store;  // nada gravado → read() devolve NotFound

    EXPECT_EQ(resolve_credential(&store, "client_id", "fallback-embarcado"),
              "fallback-embarcado");
}

TEST(ResolveCredential, KeyringComStringVazia_RecaiNoFallback) {
    // Valor presente porém vazio NÃO conta como override: o `!val->empty()` do
    // contrato força o fallback (do contrário o app entraria "configurado" com
    // credencial em branco — ADR-006).
    FakeSecretStore store;
    ASSERT_TRUE(store.write("client_id", "").has_value());

    EXPECT_EQ(resolve_credential(&store, "client_id", "fallback-embarcado"),
              "fallback-embarcado");
}

TEST(ResolveCredential, StoreNulo_RetornaOFallback) {
    // Sem store injetado (placeholder/testes), resta o default embarcado.
    EXPECT_EQ(resolve_credential(nullptr, "client_id", "fallback-embarcado"),
              "fallback-embarcado");
}

TEST(ResolveCredential, FallbackVazioComKeyringMiss_RetornaStringVazia) {
    // É exatamente o estado "Aplicativo não configurado": sem override e sem
    // default embarcado (kDefaultClientId == "") → vazio → has_credentials()=false.
    FakeSecretStore store;

    EXPECT_EQ(resolve_credential(&store, "client_id", ""), "");
}

TEST(ResolveCredential, FallbackNulptr_RetornaStringVazia_SemUB) {
    // O chamador pode passar fallback nullptr; a função não deve construir
    // std::string a partir de ponteiro nulo.
    FakeSecretStore store;

    EXPECT_EQ(resolve_credential(&store, "client_id", nullptr), "");
}

TEST(ResolveCredential, ClientSecret_KeyringTemPrioridadeSobreDefault) {
    // O caminho do SEGREDO usa exatamente a mesma resolução; aqui só garantimos
    // a prioridade. (O zeramento do segredo é responsabilidade do chamador, não
    // testável nesta função pura.)
    FakeSecretStore store;
    ASSERT_TRUE(store.write("client_secret", "secret-do-usuario").has_value());

    EXPECT_EQ(resolve_credential(&store, "client_secret", "secret-embarcado"),
              "secret-do-usuario");
}

// ===========================================================================
// resolve_credential_secure — S12: client_secret nasce como SecureString
// ===========================================================================
//
// Hardening do achado G2-SEC-1: a versao "_secure" devolve um SecureString
// (mlock + explicit_bzero) em vez de std::string cru, adotando a protecao de
// memoria JA NA LEITURA do keyring — encurta ao minimo a janela em que o segredo
// vive como std::string swappavel. Mesma semantica de prioridade
// (keyring > default embarcado) de resolve_credential; aqui o contrato extra e o
// TIPO de retorno (SecureString) e o conteudo resolvido.

TEST(ResolveCredentialSecure, KeyringComValor_RetornaSecureStringComOValor) {
    FakeSecretStore store;
    ASSERT_TRUE(store.write("client_secret", "secret-do-usuario").has_value());

    const SecureString s =
        resolve_credential_secure(&store, "client_secret", "secret-embarcado");

    EXPECT_EQ(s.view(), "secret-do-usuario");
    EXPECT_FALSE(s.empty());
}

TEST(ResolveCredentialSecure, KeyringMiss_RecaiNoFallbackEmbarcado) {
    FakeSecretStore store;  // nada gravado -> NotFound

    const SecureString s =
        resolve_credential_secure(&store, "client_secret", "secret-embarcado");

    EXPECT_EQ(s.view(), "secret-embarcado");
}

TEST(ResolveCredentialSecure, KeyringComStringVazia_RecaiNoFallback) {
    // Mesma regra do resolve_credential: presente-porem-vazio NAO conta como
    // override (do contrario o app entraria "configurado" com secret em branco).
    FakeSecretStore store;
    ASSERT_TRUE(store.write("client_secret", "").has_value());

    const SecureString s =
        resolve_credential_secure(&store, "client_secret", "secret-embarcado");

    EXPECT_EQ(s.view(), "secret-embarcado");
}

TEST(ResolveCredentialSecure, StoreNulo_RetornaFallback) {
    const SecureString s =
        resolve_credential_secure(nullptr, "client_secret", "secret-embarcado");

    EXPECT_EQ(s.view(), "secret-embarcado");
}

TEST(ResolveCredentialSecure, FallbackVazioComKeyringMiss_RetornaSecureStringVazia) {
    // Estado "Aplicativo nao configurado": sem override e sem default embarcado.
    FakeSecretStore store;

    const SecureString s = resolve_credential_secure(&store, "client_secret", "");

    EXPECT_TRUE(s.empty());
    EXPECT_EQ(s.view(), "");
}

TEST(ResolveCredentialSecure, FallbackNullptr_RetornaSecureStringVazia_SemUB) {
    // O chamador pode passar fallback nullptr; nao deve construir a partir de
    // ponteiro nulo (mesma defesa do resolve_credential).
    FakeSecretStore store;

    const SecureString s =
        resolve_credential_secure(&store, "client_secret", nullptr);

    EXPECT_TRUE(s.empty());
}

TEST(ResolveCredentialSecure, ParidadeDeResolucaoComResolveCredential) {
    // O caminho _secure deve resolver para EXATAMENTE o mesmo valor logico que o
    // resolve_credential (std::string) — so muda o tipo/protecao de memoria, nunca
    // a decisao keyring>fallback. Trava essa equivalencia.
    FakeSecretStore store;
    ASSERT_TRUE(store.write("client_secret", "abc123").has_value());

    const std::string plain =
        resolve_credential(&store, "client_secret", "fb");
    const SecureString sec =
        resolve_credential_secure(&store, "client_secret", "fb");

    EXPECT_EQ(sec.view(), plain);
}

// ===========================================================================
// serialize/parse_session_json — round-trip da sessão persistida (S13)
// ===========================================================================
//
// O esquema do JSON gravado na chave "access_token" (token + expires_at +
// authorization + provider) vive num único lugar (login_logic.h). Estes testes
// travam o round-trip: o que o LoginView serializa, o MainWindow re-parseia com
// fidelidade — provando que o authorization (VCSchema, S13) e o provider deixam
// de chegar vazios ao ReusableSession. Pseudo-valores (Allowlist de tests/*).

TEST(SessionJson, RoundTripPreservaTodosOsCampos) {
    // arrange — serializa com authorization (VCSchema) e provider preenchidos.
    const std::string raw = serialize_session_json(
        "pseudo-bearer-tok", /*expires_at=*/1893456000,
        "VCSchema U09NRS1TQ0hFTUE=", "SOLUTIHOM");

    // act — re-parseia.
    const PersistedSession s = parse_session_json(raw);

    // assert — fidelidade ponta-a-ponta.
    EXPECT_EQ(s.token, "pseudo-bearer-tok");
    EXPECT_EQ(s.expires_at, 1893456000);
    EXPECT_EQ(s.authorization, "VCSchema U09NRS1TQ0hFTUE=");
    EXPECT_EQ(s.provider, "SOLUTIHOM");
}

TEST(SessionJson, AuthorizationEProviderVaziosRoundTripComoVazios) {
    // Caminho QR (sem VCSchema/provider): serializa vazios → re-parseia vazios,
    // sem quebrar (o gateway cai no Bearer <token>).
    const std::string raw = serialize_session_json(
        "tok", /*expires_at=*/100, /*authorization=*/"", /*provider=*/"");
    const PersistedSession s = parse_session_json(raw);
    EXPECT_EQ(s.token, "tok");
    EXPECT_TRUE(s.authorization.empty());
    EXPECT_TRUE(s.provider.empty());
    EXPECT_EQ(s.expires_at, 100);
}

TEST(SessionJson, ParseDeJsonAntigoSemAuthorizationNemProviderDegradaParaVazio) {
    // Retrocompatibilidade: uma sessão persistida ANTES do S13 só tem token +
    // expires_at. O parse não deve falhar; authorization/provider viram "".
    const std::string legacy =
        R"({"token":"tk-antigo","expires_at":1700000000})";
    const PersistedSession s = parse_session_json(legacy);
    EXPECT_EQ(s.token, "tk-antigo");
    EXPECT_EQ(s.expires_at, 1700000000);
    EXPECT_TRUE(s.authorization.empty());
    EXPECT_TRUE(s.provider.empty());
}

TEST(SessionJson, ParseDeJsonMalformadoNaoLancaERetornaDefault) {
    // Fail-secure: JSON corrompido (keyring adulterado) não lança; tudo default.
    const PersistedSession s = parse_session_json("<<< nao json >>>");
    EXPECT_TRUE(s.token.empty());
    EXPECT_TRUE(s.authorization.empty());
    EXPECT_TRUE(s.provider.empty());
    EXPECT_EQ(s.expires_at, 0);
}

TEST(SessionJson, ParseToleraCampoComTipoErradoSemLancar) {
    // expires_at como string (não-inteiro) → get_int falha → degrada para 0, sem
    // lançar. token válido ainda é lido. (defensivo)
    const std::string raw =
        R"({"token":"tk","expires_at":"oops","provider":"X"})";
    const PersistedSession s = parse_session_json(raw);
    EXPECT_EQ(s.token, "tk");
    EXPECT_EQ(s.provider, "X");
    EXPECT_EQ(s.expires_at, 0) << "expires_at malformado degrada para 0";
}

TEST(SessionJson, SerializaProduzJsonValidoComAsQuatroChaves) {
    // O JSON serializado deve ser válido e conter as quatro chaves do esquema.
    const std::string raw =
        serialize_session_json("t", 1, "VCSchema A", "P");
    const auto j = nlohmann::json::parse(raw);
    EXPECT_TRUE(j.contains("token"));
    EXPECT_TRUE(j.contains("expires_at"));
    EXPECT_TRUE(j.contains("authorization"));
    EXPECT_TRUE(j.contains("provider"));
    EXPECT_EQ(j.at("expires_at"), 1);
}

}  // namespace
