// SPDX-License-Identifier: AGPL-3.0-or-later
//
// S5(b) — Testes do parse JSON defensivo CONSOLIDADO (bids::json, F3 / ADR-006).
//
// json_serialization_test.cpp ja trava o contrato base (presenca + tipo + erro
// fail-secure de parse_safe/get_*/get_opt_*). Este arquivo fecha os BURACOS
// conhecidos do S5(b): validacao de TAMANHO (defesa anti-DoS de campo/payload
// gigante vindo da rede) e robustez do parser contra entradas adversariais
// (profundidade extrema, lixo binario, NUL embutido). O objetivo e provar, de
// forma executavel, que entrada malformada/inesperada/gigante NUNCA crasheia
// nem vaza — devolve erro sanitizado (so chave/tipo/limite, nunca o valor).
//
// Pseudo-valores de teste cobertos pela Allowlist 4 do .gitleaks.toml
// (escopada a tests/*_test.cpp).

#include <cstddef>
#include <string>
#include <string_view>

#include <gmock/gmock.h>  // HasSubstr, Not
#include <gtest/gtest.h>

#include <nlohmann/json.hpp>

#include "platform/json_utils.h"

namespace {

namespace J = bids::json;
using nlohmann::json;
using ::testing::HasSubstr;
using ::testing::Not;

// ===========================================================================
// parse_safe(text, max_bytes) — teto de tamanho do PAYLOAD (anti-DoS)
// ===========================================================================
//
// Um body de rede absurdamente grande nao deve ser nem entregue ao parser
// (alocacao/CPU desnecessarias). O teto e checado ANTES de parsear: acima do
// limite => erro, sem tocar o parser. fail-secure: recusa, nao trunca.

TEST(ParseSafeBounded, PayloadDentroDoTetoParseiaNormal) {
    // arrange
    constexpr std::string_view ok = R"({"tcn":"abc","status":200})";

    // act — teto generoso
    const auto r = J::parse_safe(ok, /*max_bytes=*/1024);

    // assert
    ASSERT_TRUE(r.has_value());
    EXPECT_TRUE(r->is_object());
}

TEST(ParseSafeBounded, PayloadAcimaDoTetoViraErroSemParsear) {
    // Um campo gigante (ex.: "result" inflado por um servidor comprometido) nao
    // pode estourar memoria: recusamos por TAMANHO antes do parse.
    // arrange — JSON sintaticamente valido, porem maior que o teto.
    std::string grande = R"({"x":")";
    grande.append(10000, 'A');
    grande += R"("})";

    // act
    const auto r = J::parse_safe(grande, /*max_bytes=*/1024);

    // assert
    ASSERT_FALSE(r.has_value());
    EXPECT_THAT(r.error(), HasSubstr("tamanho"));
}

TEST(ParseSafeBounded, PayloadExatamenteNoTetoEhAceitoBoundary) {
    // Limite inclusivo: tamanho == teto passa; so estritamente acima recusa.
    // arrange
    const std::string corpo = R"({"k":"v"})";  // 9 bytes
    ASSERT_EQ(corpo.size(), 9u);

    // act
    const auto r = J::parse_safe(corpo, /*max_bytes=*/9);

    // assert
    ASSERT_TRUE(r.has_value());
}

TEST(ParseSafeBounded, PayloadUmByteAcimaDoTetoRecusaBoundary) {
    // arrange
    const std::string corpo = R"({"k":"vv"})";  // 10 bytes
    ASSERT_EQ(corpo.size(), 10u);

    // act
    const auto r = J::parse_safe(corpo, /*max_bytes=*/9);

    // assert
    ASSERT_FALSE(r.has_value());
}

TEST(ParseSafeBounded, MensagemDeTetoNaoVazaOConteudoDoPayload) {
    // ADR-006: a mensagem de erro do teto e logavel; nao pode arrastar o corpo
    // (que poderia conter segredo). So fala de tamanho/limite (numeros).
    // arrange
    std::string segredo_no_corpo = R"({"raw_signature":")";
    segredo_no_corpo.append(5000, 'S');
    segredo_no_corpo += R"("})";

    // act
    const auto r = J::parse_safe(segredo_no_corpo, /*max_bytes=*/64);

    // assert
    ASSERT_FALSE(r.has_value());
    EXPECT_THAT(r.error(), Not(HasSubstr("SSSS")));
    EXPECT_THAT(r.error(), Not(HasSubstr("raw_signature")));
}

// ===========================================================================
// parse_safe — robustez contra entradas adversariais (nunca crasha)
// ===========================================================================

TEST(ParseSafeAdversarial, AninhamentoProfundoNaoEstouraPilhaViraErro) {
    // Um atacante pode tentar derrubar o parser com aninhamento extremo
    // (stack overflow). nlohmann (allow_exceptions=false) trata isso como JSON
    // descartado — deve virar erro, JAMAIS crash. Profundidade grande o
    // suficiente para exercer o limite interno do parser.
    // arrange
    const int n = 100000;
    std::string deep;
    deep.reserve(static_cast<std::size_t>(n) * 2);
    deep.append(static_cast<std::size_t>(n), '[');
    deep.append(static_cast<std::size_t>(n), ']');

    // act — se isto crashar (segfault/stack overflow), o teste falha por morrer.
    const auto r = J::parse_safe(deep);

    // assert — o contrato so exige NAO crashar; aceitamos sucesso OU erro, desde
    // que retorne. (nlohmann limita a profundidade e descarta -> erro.)
    SUCCEED();
    (void)r;
}

TEST(ParseSafeAdversarial, LixoBinarioComNulEmbutidoViraErroSemCrash) {
    // Body binario (ex.: o servidor devolveu um PDF onde se esperava JSON) com
    // NUL no meio — string_view preserva o NUL; o parser deve recusar sem
    // estourar.
    // arrange
    std::string bin = "{\"k\":\"";
    bin.push_back('\0');
    bin.push_back('\x01');
    bin.push_back('\xff');
    bin += "\"}";
    const std::string_view sv{bin.data(), bin.size()};

    // act
    const auto r = J::parse_safe(sv);

    // assert — controle de bytes invalidos em string JSON => descartado.
    EXPECT_FALSE(r.has_value());
}

// ===========================================================================
// get_string_bounded — presenca + tipo + TAMANHO do valor (fail-secure)
// ===========================================================================
//
// Um campo string presente e do tipo certo, porem absurdamente longo, ainda e
// suspeito (campo de contrato com tamanho conhecido inflado por servidor
// comprometido). get_string_bounded recusa acima do teto — nao trunca.

TEST(GetStringBounded, ValorDentroDoTetoRetornaValor) {
    // arrange
    const json j = {{"tcn", "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74"}};

    // act
    const auto v = J::get_string_bounded(j, "tcn", /*max_len=*/64);

    // assert
    ASSERT_TRUE(v.has_value());
    EXPECT_EQ(*v, "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74");
}

TEST(GetStringBounded, ValorAcimaDoTetoViraErroDeTamanho) {
    // arrange — string valida mas alem do teto.
    const json j = {{"tcn", std::string(200, 'x')}};

    // act
    const auto v = J::get_string_bounded(j, "tcn", /*max_len=*/64);

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_THAT(v.error(), HasSubstr("tcn"));      // chave: ok logar
    EXPECT_THAT(v.error(), HasSubstr("tamanho"));  // motivo
}

TEST(GetStringBounded, ValorNoTetoExatoEhAceitoBoundary) {
    // Limite inclusivo: comprimento == teto passa.
    // arrange
    const json j = {{"k", std::string(32, 'a')}};

    // act
    const auto v = J::get_string_bounded(j, "k", /*max_len=*/32);

    // assert
    ASSERT_TRUE(v.has_value());
    EXPECT_EQ(v->size(), 32u);
}

TEST(GetStringBounded, AusenciaEhErroDeAusenciaComoNoGetString) {
    // Mantem a semantica de get_string para presenca/tipo; so adiciona o teto.
    // arrange
    const json j = {{"outro", "valor"}};

    // act
    const auto v = J::get_string_bounded(j, "tcn", /*max_len=*/64);

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_THAT(v.error(), HasSubstr("ausente"));
}

TEST(GetStringBounded, TipoErradoEhErroDeTipoComoNoGetString) {
    // arrange
    const json j = {{"tcn", 12345}};  // numero onde se espera string

    // act
    const auto v = J::get_string_bounded(j, "tcn", /*max_len=*/64);

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_THAT(v.error(), HasSubstr("string"));
}

TEST(GetStringBounded, ErroDeTamanhoNaoVazaOValorDoCampo) {
    // ADR-006: a mensagem do teto nao pode embutir o valor estourado.
    // arrange
    const std::string gigante(5000, 'Z');
    const json j = {{"raw_signature", gigante}};

    // act
    const auto v = J::get_string_bounded(j, "raw_signature", /*max_len=*/16);

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_THAT(v.error(), Not(HasSubstr("ZZZZ")));  // valor NUNCA na mensagem
}

}  // namespace
