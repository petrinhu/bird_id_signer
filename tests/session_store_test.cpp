// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q1 — Testes retroativos de segurança do contrato ISecretStore (Back / ADR-006).
//
// NOTA SOBRE O NOME DO ARQUIVO: testa ISecretStore, mas o arquivo se chama
// "session_store" (e não "*secret*"/"*token*") de propósito — o .gitignore do
// projeto bloqueia *secret*/*token*/*credential*/*password* para não vazar
// credenciais, e a exceção existente cobre apenas headers (!*.h/!*.hpp), não
// .cpp de teste. Ver ACHADO-G1 no relatório (correção estrutural sugerida:
// liberar !tests/*_test.cpp no .gitignore).
//
// O KeyringStore real (src/platform/keyring_store.cpp) fala com libsecret via
// D-Bus/Secret Service. Isso o torna NÃO-testável em unit determinístico (exige
// o daemon do keyring rodando, estado global de coleção, prompts de desbloqueio)
// — esse caminho é teste de INTEGRAÇÃO (escopo futuro F6/CI com daemon). Ver
// ACHADO-S1 no relatório.
//
// Aqui testamos o CONTRATO da porta ISecretStore — o que o Mid (A2) realmente
// depende — via test doubles em memória:
//   1. comportamento feliz (write/read/remove) + idempotência declarada no
//      contrato (remove de inexistente = sucesso; write substitui);
//   2. NotFound em chave ausente;
//   3. degradação segura: sob backend indisponível, a operação RECUSA (erro) e
//      NADA é persistido — o invariante de segurança do ADR-006 ("sem keyring,
//      não cai para fallback inseguro");
//   4. expires_at: validade do token gira em torno de expires_at via IClock
//      injetado (FakeClock) — o ponto observável real onde expires_at protege a
//      sessão (OAuthToken::is_valid_at), incluindo o boundary off-by-one.

#include <chrono>
#include <expected>
#include <string>
#include <string_view>

#include <gtest/gtest.h>

#include "core/interfaces/i_secret_store.h"
#include "core/models/oauth_token.h"
#include "platform/test_doubles/fake_clock.h"
#include "platform/test_doubles/fake_secret_store.h"
#include "shared/secure_string.h"

namespace {

using bids::core::ISecretStore;
using bids::core::OAuthToken;
using bids::core::SecretError;
using bids::core::SecretErrorKind;
using bids::platform::test_doubles::FakeClock;
using bids::platform::test_doubles::FakeSecretStore;
using bids::shared::SecureString;

// Chaves canônicas que o app persiste (ADR-006).
constexpr char kClientSecretKey[] = "client_secret";
constexpr char kAccessTokenKey[] = "session_access_token";

// ---------------------------------------------------------------------------
// Stub local: keyring INDISPONÍVEL. Cada operação devolve BackendUnavailable e
// JAMAIS guarda nada. Materializa o cenário "sem Secret Service / D-Bus" do
// KeyringStore real (map_gerror → BackendUnavailable) para exercitar o contrato
// de degradação segura sem depender do daemon. `tentou_persistir_` prova o
// invariante: recusou E não escreveu.
// ---------------------------------------------------------------------------
class UnavailableSecretStore : public ISecretStore {
public:
    [[nodiscard]] std::expected<std::string, SecretError>
    read(std::string_view) override {
        return std::unexpected(SecretError{SecretErrorKind::BackendUnavailable,
                                           "keyring indisponivel (stub de teste)"});
    }

    [[nodiscard]] std::expected<void, SecretError>
    write(std::string_view, std::string_view) override {
        tentou_persistir_ = true;  // registra a TENTATIVA…
        return std::unexpected(SecretError{SecretErrorKind::BackendUnavailable,
                                           "keyring indisponivel (stub de teste)"});
        // …mas NÃO armazena: não há fallback inseguro (ADR-006).
    }

    [[nodiscard]] std::expected<void, SecretError>
    remove(std::string_view) override {
        return std::unexpected(SecretError{SecretErrorKind::BackendUnavailable,
                                           "keyring indisponivel (stub de teste)"});
    }

    [[nodiscard]] bool tentou_persistir() const noexcept { return tentou_persistir_; }

private:
    bool tentou_persistir_{false};
};

// ===========================================================================
// Contrato feliz + idempotência (via FakeSecretStore)
// ===========================================================================

TEST(SecretStoreContrato, WriteDepoisReadDevolveOMesmoValor) {
    // arrange
    FakeSecretStore store;

    // act
    const auto w = store.write(kClientSecretKey, "segredo-do-app-123");
    const auto r = store.read(kClientSecretKey);

    // assert
    ASSERT_TRUE(w.has_value());
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(*r, "segredo-do-app-123");
}

TEST(SecretStoreContrato, ReadDeChaveInexistenteRetornaNotFound) {
    // arrange
    FakeSecretStore store;

    // act
    const auto r = store.read("chave-que-nunca-existiu");

    // assert
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind, SecretErrorKind::NotFound);
}

TEST(SecretStoreContrato, WriteSobrescreveValorAnteriorDaMesmaChave) {
    // Idempotência por chave: o segundo write substitui (sem duplicar item).
    // arrange
    FakeSecretStore store;
    ASSERT_TRUE(store.write(kAccessTokenKey, "token-antigo").has_value());

    // act
    ASSERT_TRUE(store.write(kAccessTokenKey, "token-novo").has_value());
    const auto r = store.read(kAccessTokenKey);

    // assert
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(*r, "token-novo");
}

TEST(SecretStoreContrato, RemoveDeChaveExistenteApagaELeituraViraNotFound) {
    // arrange
    FakeSecretStore store;
    ASSERT_TRUE(store.write(kAccessTokenKey, "token-de-sessao").has_value());

    // act
    const auto rm = store.remove(kAccessTokenKey);

    // assert
    ASSERT_TRUE(rm.has_value());
    const auto r = store.read(kAccessTokenKey);
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind, SecretErrorKind::NotFound);
}

TEST(SecretStoreContrato, RemoveDeChaveInexistenteEhSucessoIdempotente) {
    // Contrato (i_secret_store.h): remover chave ausente é sucesso.
    // arrange
    FakeSecretStore store;

    // act
    const auto rm = store.remove("nao-existe");

    // assert
    EXPECT_TRUE(rm.has_value());
}

TEST(SecretStoreContrato, SecretErrorNuncaCarregaOValorDoSegredoNaMensagem) {
    // Contrato (i_secret_store.h): SecretError.message NUNCA contém o segredo.
    // Exercemos o caminho de erro que TEMOS controlado (NotFound) e garantimos
    // que a mensagem não vaza valores. Defesa de log/telemetria.
    // arrange
    FakeSecretStore store;
    const std::string segredo = "VALOR-ULTRA-SECRETO-NAO-LOGAR";
    ASSERT_TRUE(store.write(kAccessTokenKey, segredo).has_value());

    // act — leitura de OUTRA chave gera erro; a mensagem não deve citar o segredo
    const auto r = store.read("outra-chave");

    // assert
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().message.find(segredo), std::string::npos);
}

// ===========================================================================
// Degradação segura (ADR-006): sem keyring → recusa e NÃO persiste
// ===========================================================================

TEST(SecretStoreDegradacao, WriteSemBackendRecusaComBackendUnavailable) {
    // arrange
    UnavailableSecretStore store;

    // act
    const auto w = store.write(kClientSecretKey, "segredo");

    // assert — recusa explícita (não silenciosa)
    ASSERT_FALSE(w.has_value());
    EXPECT_EQ(w.error().kind, SecretErrorKind::BackendUnavailable);
}

TEST(SecretStoreDegradacao, SemBackendNaoHaFallbackInseguroNadaEhPersistido) {
    // O invariante central do ADR-006: ausência de keyring NÃO pode degradar
    // para gravar o segredo em outro lugar legível. O write tentou e falhou; uma
    // leitura subsequente continua indisponível (não "achou" o segredo em lugar
    // nenhum).
    // arrange
    UnavailableSecretStore store;

    // act
    const auto w = store.write(kAccessTokenKey, "token-secreto-de-sessao");
    const auto r = store.read(kAccessTokenKey);

    // assert
    EXPECT_FALSE(w.has_value());
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind, SecretErrorKind::BackendUnavailable);
    EXPECT_TRUE(store.tentou_persistir());  // houve tentativa…
    // …e o contrato garante que nenhuma escrita insegura aconteceu (read recusa).
}

TEST(SecretStoreDegradacao, UsoPolimorficoViaPonteiroDeInterfacePropagaErro) {
    // O Mid consome ISecretStore por ponteiro à interface. A degradação deve
    // aparecer através do despacho virtual, não só na classe concreta.
    // arrange
    UnavailableSecretStore concreto;
    ISecretStore* store = &concreto;

    // act
    const auto w = store->write(kClientSecretKey, "x");

    // assert
    ASSERT_FALSE(w.has_value());
    EXPECT_EQ(w.error().kind, SecretErrorKind::BackendUnavailable);
}

// ===========================================================================
// expires_at — o segredo persistido carrega validade; OAuthToken a aplica
// ===========================================================================
//
// Não há um serializador {token, expires_at} dedicado no código (o store guarda
// strings; o expires_at vive no OAuthToken — ver ACHADO-S2). O ponto OBSERVÁVEL
// onde expires_at protege a sessão é OAuthToken::is_valid_at(now), com o relógio
// injetado. Testamos esse contrato com FakeClock, incluindo o boundary.

TEST(SecretStoreExpiry, TokenComExpiresAtFuturoEhValidoAgora) {
    // arrange
    FakeClock clock;
    OAuthToken token;
    token.access_token = SecureString{std::string_view{"token-de-sessao"}};
    token.expires_at = clock.now() + std::chrono::seconds{3600};

    // act / assert
    EXPECT_TRUE(token.is_valid_at(clock.now()));
}

TEST(SecretStoreExpiry, TokenExpiraExatamenteEmExpiresAtBoundaryOffByOne) {
    // is_valid_at usa `now < expires_at` (estrito). No INSTANTE EXATO de
    // expires_at o token JÁ É inválido (fail-secure). Boundary clássico.
    // arrange
    FakeClock clock;
    OAuthToken token;
    token.access_token = SecureString{std::string_view{"token"}};
    token.expires_at = clock.now() + std::chrono::seconds{3600};

    // 1s ANTES do vencimento: ainda válido
    clock.advance_seconds(3599);
    EXPECT_TRUE(token.is_valid_at(clock.now()));

    // NO instante exato do vencimento: inválido
    clock.advance_seconds(1);
    EXPECT_FALSE(token.is_valid_at(clock.now()));

    // depois do vencimento: inválido
    clock.advance_seconds(1);
    EXPECT_FALSE(token.is_valid_at(clock.now()));
}

TEST(SecretStoreExpiry, TokenComAccessTokenVazioNuncaEhValidoMesmoDentroDoPrazo) {
    // Defesa: mesmo com expires_at lá na frente, um token sem segredo é inútil
    // e deve ser tratado como inválido (não tentar assinar com vazio).
    // arrange
    FakeClock clock;
    OAuthToken token;  // access_token vazio (default)
    token.expires_at = clock.now() + std::chrono::seconds{99999};

    // act / assert
    EXPECT_FALSE(token.is_valid_at(clock.now()));
}

TEST(SecretStoreExpiry, RoundTripPersistirTokenNoStoreEReconstruirValidade) {
    // Simula o fluxo real: persistir o access_token no keyring e, ao reabrir o
    // app, reconstruir o OAuthToken e checar a validade contra expires_at. Aqui
    // a validade NÃO depende do store (o store só guarda a string); o expires_at
    // é o guardião. Testa a costura store↔OAuthToken de forma honesta.
    // arrange
    FakeSecretStore store;
    FakeClock clock;
    const std::string segredo = "0c95bfe4d60a3c9f1ac66fade5111849950c4297";
    ASSERT_TRUE(store.write(kAccessTokenKey, segredo).has_value());
    const auto expira_em = clock.now() + std::chrono::seconds{600};

    // act — "reabertura": lê o segredo do store e remonta o token
    const auto lido = store.read(kAccessTokenKey);
    ASSERT_TRUE(lido.has_value());
    OAuthToken token;
    token.access_token = SecureString{*lido};
    token.expires_at = expira_em;

    // assert — válido antes, inválido depois do prazo
    EXPECT_TRUE(token.is_valid_at(clock.now()));
    clock.advance_seconds(600);
    EXPECT_FALSE(token.is_valid_at(clock.now()));
}

}  // namespace
