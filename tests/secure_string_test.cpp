// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q1 — Testes retroativos de segurança do SecureString (src/shared/, ADR-006).
//
// SecureString é o cofre de RAM dos segredos (otp, client_secret, access_token,
// raw_signature). Estes testes travam o CONTRATO OBSERVÁVEL da classe:
//   - conteúdo correto e NUL-terminado enquanto o objeto vive;
//   - move-only verificado em tempo de compilação (static_assert nos traits);
//   - move transfere a posse e deixa a origem em estado vazio seguro;
//   - clear()/reset deixam o objeto vazio;
//   - estado vazio canônico nunca devolve ponteiro nulo.
//
// LIMITE DELIBERADO (documentado): o contrato de zeragem por explicit_bzero
// (ADR-006, CWE-14) ocorre em memória JÁ LIBERADA no destrutor/clear. Ler esse
// buffer após free() é use-after-free — comportamento indefinido — e qualquer
// "teste" que o fizesse seria frágil e venenoso (passa/falha conforme o
// alocador, e o próprio ASan o reprovaria). Portanto NÃO observamos a zeragem
// pós-free aqui. A garantia anti-dead-store é assegurada por:
//   1. inspeção do fonte (usa explicit_bzero, nunca std::fill/memset — ver
//      secure_string.cpp::secure_wipe);
//   2. a suíte com -DENABLE_SANITIZERS=ON (ASan) que pega use-after-free/leak.
// O que SIM observamos: o buffer fica vazio (size()==0) e a C-string vira ""
// após clear()/move — o estado pós-zeragem visível ao chamador.

#include "shared/secure_string.h"

#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include <gtest/gtest.h>

namespace {

using bids::shared::SecureString;

// ---------------------------------------------------------------------------
// Move-only verificado em COMPILE TIME — o coração do contrato de segurança.
// Copiar um segredo multiplicaria cópias em RAM e furaria a zeragem
// determinística (ADR-006). A cópia DEVE estar deletada; o move, disponível e
// noexcept (para não degradar containers que movem OAuthToken/TransactionContext).
// ---------------------------------------------------------------------------
static_assert(!std::is_copy_constructible_v<SecureString>,
              "SecureString NAO pode ser copy-constructible (ADR-006)");
static_assert(!std::is_copy_assignable_v<SecureString>,
              "SecureString NAO pode ser copy-assignable (ADR-006)");
static_assert(std::is_move_constructible_v<SecureString>,
              "SecureString deve ser move-constructible");
static_assert(std::is_move_assignable_v<SecureString>,
              "SecureString deve ser move-assignable");
static_assert(std::is_nothrow_move_constructible_v<SecureString>,
              "move de SecureString deve ser noexcept");
static_assert(std::is_nothrow_move_assignable_v<SecureString>,
              "move-assign de SecureString deve ser noexcept");

// ---------------------------------------------------------------------------
// Construção e leitura
// ---------------------------------------------------------------------------

TEST(SecureString, ConstruidoDeStringViewPreservaConteudoETamanho) {
    // arrange / act
    const SecureString s{std::string_view{"segredo-otp-123"}};

    // assert
    EXPECT_EQ(s.size(), 15u);
    EXPECT_FALSE(s.empty());
    EXPECT_EQ(s.view(), "segredo-otp-123");
    EXPECT_STREQ(s.c_str(), "segredo-otp-123");
}

TEST(SecureString, ConstruidoDePonteiroEComprimentoPreservaConteudo) {
    // arrange
    const char* origem = "client-secret-do-app";

    // act
    const SecureString s{origem, std::char_traits<char>::length(origem)};

    // assert
    EXPECT_EQ(s.view(), "client-secret-do-app");
    EXPECT_EQ(s.size(), 20u);
}

TEST(SecureString, CStrEhSempreNulTerminado) {
    // c_str() é consumido por APIs C (libcurl). O byte em [size()] deve ser '\0'.
    // arrange / act
    const SecureString s{std::string_view{"abc"}};

    // assert
    ASSERT_EQ(s.size(), 3u);
    EXPECT_EQ(s.c_str()[3], '\0');
}

TEST(SecureString, PreservaTamanhoComNulInternoNoConteudoBinario) {
    // raw_signature/base64 podem ter bytes arbitrários; o tamanho lógico deve vir
    // do comprimento informado, não de strlen (que pararia no primeiro NUL).
    // arrange
    const char bruto[] = {'a', '\0', 'b', 'c'};  // 4 bytes, NUL no meio

    // act
    const SecureString s{bruto, sizeof(bruto)};

    // assert
    EXPECT_EQ(s.size(), 4u);
    EXPECT_EQ(s.view().size(), 4u);
    EXPECT_EQ(s.view()[1], '\0');
    EXPECT_EQ(s.view()[3], 'c');
}

// ---------------------------------------------------------------------------
// Estado vazio canônico — nunca devolver nullptr (segurança contra deref)
// ---------------------------------------------------------------------------

TEST(SecureString, DefaultConstruidoEhVazioMasCStrNaoEhNulo) {
    // arrange / act
    const SecureString s;

    // assert
    EXPECT_TRUE(s.empty());
    EXPECT_EQ(s.size(), 0u);
    ASSERT_NE(s.c_str(), nullptr);  // contrato: jamais nullptr
    EXPECT_STREQ(s.c_str(), "");
    EXPECT_TRUE(s.view().empty());
}

TEST(SecureString, ConstruidoDeStringVaziaNaoAlocaMasContinuaUsavel) {
    // arrange / act
    const SecureString s{std::string_view{""}};

    // assert
    EXPECT_TRUE(s.empty());
    EXPECT_EQ(s.size(), 0u);
    ASSERT_NE(s.c_str(), nullptr);
    EXPECT_STREQ(s.c_str(), "");
}

// ---------------------------------------------------------------------------
// Move semantics — transferência de posse + origem vazia segura
// ---------------------------------------------------------------------------

TEST(SecureString, MoveConstrutorTransfereConteudoEEsvaziaOrigem) {
    // arrange
    SecureString origem{std::string_view{"access-token-secreto"}};

    // act
    SecureString destino{std::move(origem)};

    // assert — destino fica com o conteúdo
    EXPECT_EQ(destino.view(), "access-token-secreto");
    EXPECT_EQ(destino.size(), 20u);
    // e a origem fica VAZIA (não deixa o segredo duplicado/pendurado)
    EXPECT_TRUE(origem.empty());  // NOLINT(bugprone-use-after-move) — verificar o estado pós-move É o teste
    EXPECT_EQ(origem.size(), 0u);
    EXPECT_STREQ(origem.c_str(), "");
}

TEST(SecureString, MoveAtribuicaoTransfereConteudoEEsvaziaOrigem) {
    // arrange
    SecureString origem{std::string_view{"raw-signature-b64"}};
    SecureString destino{std::string_view{"valor-antigo-a-ser-sobrescrito"}};

    // act
    destino = std::move(origem);

    // assert
    EXPECT_EQ(destino.view(), "raw-signature-b64");
    EXPECT_TRUE(origem.empty());  // NOLINT(bugprone-use-after-move)
    EXPECT_EQ(origem.size(), 0u);
}

TEST(SecureString, MoveAtribuicaoDeVazioParaCheioEsvaziaODestino) {
    // Atribuir um vazio sobre um cheio deve zerar o segredo antigo e deixar vazio.
    // arrange
    SecureString vazio;
    SecureString cheio{std::string_view{"segredo-a-descartar"}};

    // act
    cheio = std::move(vazio);

    // assert
    EXPECT_TRUE(cheio.empty());
    EXPECT_EQ(cheio.size(), 0u);
    EXPECT_STREQ(cheio.c_str(), "");
}

TEST(SecureString, AutoMoveAtribuicaoNaoCorrompeOEstado) {
    // Guard `this != &other` na implementação: auto-move não deve destruir o
    // próprio buffer. Usamos uma referência para driblar o -Wself-move do clang.
    // arrange
    SecureString s{std::string_view{"preservar-no-self-move"}};
    SecureString& alias = s;

    // act
    s = std::move(alias);  // NOLINT — auto-move é exatamente o que validamos

    // assert — conteúdo intacto, sem corrupção
    EXPECT_EQ(s.view(), "preservar-no-self-move");
    EXPECT_EQ(s.size(), 22u);
}

// ---------------------------------------------------------------------------
// clear() — zeragem antecipada e idempotência
// ---------------------------------------------------------------------------

TEST(SecureString, ClearDeixaObjetoVazioEReutilizavel) {
    // arrange
    SecureString s{std::string_view{"vou-ser-limpo"}};
    ASSERT_FALSE(s.empty());

    // act
    s.clear();

    // assert
    EXPECT_TRUE(s.empty());
    EXPECT_EQ(s.size(), 0u);
    EXPECT_STREQ(s.c_str(), "");
}

TEST(SecureString, ClearEhIdempotente) {
    // Limpar duas vezes (ou limpar um já-vazio) não deve quebrar nada.
    // arrange
    SecureString s{std::string_view{"x"}};

    // act / assert
    s.clear();
    EXPECT_TRUE(s.empty());
    s.clear();  // segunda chamada
    EXPECT_TRUE(s.empty());

    SecureString jaVazio;
    jaVazio.clear();  // clear em default-construído
    EXPECT_TRUE(jaVazio.empty());
}

}  // namespace
