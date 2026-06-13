// SPDX-License-Identifier: AGPL-3.0-or-later
//
// G9 — Construtor puro das opcoes de assinatura visivel (Back / src/core/,
// ADR-001 / ADR-013).
//
// Toda a regra de negocio de G9 vive aqui, numa unidade PURA testavel sem
// gtkmm: a UI (SignView, Front) e casca fina que coleta inputs e delega.
// O teste e escrito ANTES da implementacao (TDD red-green-refactor): trava o
// contrato de `montar_assinatura_visivel(RubricaInput, DimensaoPagina)`.
//
// Contrato verificado (ADR-013, decisoes imutaveis):
//   - Posicao default = center-bottom. Origem do PDF e canto INFERIOR-ESQUERDO,
//     y cresce para CIMA: center-bottom = x centralizado, y = margem inferior.
//   - Dimensao default da rubrica: width 230 x height 50 pt.
//   - Margem inferior default = 36 pt.
//   - x = (page_width - sign_width) / 2  (centralizado), com clamp x >= 0.
//   - y = margem inferior (pequeno, perto da base da pagina).
//   - visible = true por default; image_data_uri VAZIO por default (o CESS
//     desenha o carimbo a partir do certificado; PNG proprio e override).
//   - sign_page >= 1 (1-based); valor invalido (<1) e saneado para 1.
//   - reason/location/contact sao repassados verbatim.
//   - clamp: quando a rubrica e mais larga que a pagina, x nao fica negativo.
//   - override de imagem so e emitido quando fornecido (nao-vazio).
//
// Pseudo-dados (motivo/local/contato ficticios) cobertos pela Allowlist 4 do
// gitleaks (tests/*_test.cpp).

#include "core/signature_settings_builder.h"

#include <string>

#include <gtest/gtest.h>

#include "core/interfaces/i_cess_gateway.h"

namespace {

using bids::core::DimensaoPagina;
using bids::core::montar_assinatura_visivel;
using bids::core::RubricaInput;
using bids::core::SignatureSettings;

// Dimensoes de pagina canonicas (em pontos PostScript, 1 pt = 1/72 pol).
constexpr int kA4LarguraRetrato = 595;
constexpr int kA4AlturaRetrato = 842;
constexpr int kLetterLargura = 612;
constexpr int kLetterAltura = 792;

// Defaults de G9 (ADR-013).
constexpr int kLarguraRubricaDefault = 230;
constexpr int kAlturaRubricaDefault = 50;
constexpr int kMargemInferiorDefault = 36;

// ===========================================================================
// Posicao center-bottom — o coracao geometrico de G9
// ===========================================================================

TEST(MontarAssinaturaVisivel, A4RetratoCentralizaHorizontalmenteEAncoraNaBase) {
    // arrange — sem override; so a posicao default importa.
    const RubricaInput entrada{};

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert — x centralizado: (595 - 230) / 2 = 182 (divisao inteira)
    EXPECT_EQ(s.sign_width, kLarguraRubricaDefault);
    EXPECT_EQ(s.sign_height, kAlturaRubricaDefault);
    EXPECT_EQ(s.sign_x, (kA4LarguraRetrato - kLarguraRubricaDefault) / 2);
    // y = margem inferior (origem inferior-esquerda; y pequeno = perto da base)
    EXPECT_EQ(s.sign_y, kMargemInferiorDefault);
}

TEST(MontarAssinaturaVisivel, LetterRetratoCentralizaComBaseDimensaoCorreta) {
    // Boundary de papel: US Letter (612 x 792).
    // arrange
    const RubricaInput entrada{};

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kLetterLargura, kLetterAltura});

    // assert — (612 - 230) / 2 = 191
    EXPECT_EQ(s.sign_x, (kLetterLargura - kLarguraRubricaDefault) / 2);
    EXPECT_EQ(s.sign_y, kMargemInferiorDefault);
}

TEST(MontarAssinaturaVisivel, PaisagemUsaLarguraMaiorParaCentralizar) {
    // A4 deitado (paisagem): 842 x 595. A centralizacao usa a largura (842),
    // a base continua sendo a margem inferior — nao confundir largura/altura.
    // arrange
    const RubricaInput entrada{};

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4AlturaRetrato, kA4LarguraRetrato});

    // assert — (842 - 230) / 2 = 306
    EXPECT_EQ(s.sign_x, (kA4AlturaRetrato - kLarguraRubricaDefault) / 2);
    EXPECT_EQ(s.sign_y, kMargemInferiorDefault);
}

// ===========================================================================
// Defaults do struct (ADR-013) — visivel, sem imagem, pagina 1
// ===========================================================================

TEST(MontarAssinaturaVisivel, DefaultsVisivelSemImagemPaginaUm) {
    // arrange
    const RubricaInput entrada{};

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert
    EXPECT_TRUE(s.visible);
    EXPECT_TRUE(s.image_data_uri.empty())
        << "rubrica padrao do Bird-ID: CESS desenha do certificado (ADR-013)";
    EXPECT_GE(s.sign_page, 1);
    EXPECT_EQ(s.sign_page, 1);
    EXPECT_EQ(s.id, "default");
}

// ===========================================================================
// Clamp — rubrica mais larga que a pagina nao gera x negativo
// ===========================================================================

TEST(MontarAssinaturaVisivel, ClampQuandoRubricaMaisLargaQueAPaginaXNaoFicaNegativo) {
    // Pagina estreita (100 pt) com rubrica default (230 pt): a metade da
    // diferenca seria negativa (-65); o clamp leva x a 0.
    // arrange
    const RubricaInput entrada{};

    // act
    const SignatureSettings s = montar_assinatura_visivel(entrada, DimensaoPagina{100, 800});

    // assert
    EXPECT_GE(s.sign_x, 0) << "x nunca pode ser negativo (sairia da pagina)";
    EXPECT_EQ(s.sign_x, 0);
}

// ===========================================================================
// Repasse de metadados — reason/location/contact verbatim
// ===========================================================================

TEST(MontarAssinaturaVisivel, RepassaMotivoLocalContatoVerbatim) {
    // arrange
    RubricaInput entrada{};
    entrada.motivo = "Aprovacao do laudo";
    entrada.local = "Belo Horizonte, MG";
    entrada.contato = "31999990000";

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert
    EXPECT_EQ(s.reason, "Aprovacao do laudo");
    EXPECT_EQ(s.location, "Belo Horizonte, MG");
    EXPECT_EQ(s.contact, "31999990000");
}

TEST(MontarAssinaturaVisivel, MetadadosVaziosPorDefaultNaoInventaConteudo) {
    // Sem o usuario preencher nada, os campos textuais ficam vazios — o CESS
    // usa o padrao do certificado.
    // arrange
    const RubricaInput entrada{};

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert
    EXPECT_TRUE(s.reason.empty());
    EXPECT_TRUE(s.location.empty());
    EXPECT_TRUE(s.contact.empty());
}

// ===========================================================================
// Pagina — 1-based; valor invalido saneado
// ===========================================================================

TEST(MontarAssinaturaVisivel, PaginaEscolhidaEhRepassada) {
    // arrange
    RubricaInput entrada{};
    entrada.pagina = 3;

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert
    EXPECT_EQ(s.sign_page, 3);
}

TEST(MontarAssinaturaVisivel, PaginaMenorQueUmEhSaneadaParaUm) {
    // Fail-safe: pagina 0 ou negativa nao existe (1-based). Sanitiza para 1.
    // arrange
    RubricaInput entrada{};
    entrada.pagina = 0;

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert
    EXPECT_EQ(s.sign_page, 1);
}

// ===========================================================================
// Override de imagem — so emite quando fornecido
// ===========================================================================

TEST(MontarAssinaturaVisivel, OverrideDeImagemEhEmitidoQuandoFornecido) {
    // arrange — data URI ficticio (pseudo-dado, Allowlist 4 gitleaks).
    RubricaInput entrada{};
    entrada.imagem_data_uri = "data:image/png;base64,iVBORw0KGgoAAAA";

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert
    EXPECT_EQ(s.image_data_uri, "data:image/png;base64,iVBORw0KGgoAAAA");
}

TEST(MontarAssinaturaVisivel, SemOverrideImagemFicaVazia) {
    // arrange
    const RubricaInput entrada{};

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert
    EXPECT_TRUE(s.image_data_uri.empty());
}

// ===========================================================================
// Visibilidade desligada — "nao mostrar assinatura no documento"
// ===========================================================================

TEST(MontarAssinaturaVisivel, QuandoUsuarioDesligaVisibilidadeNaoCalculaPosicao) {
    // Se o usuario desmarca "Mostrar assinatura no documento", visible=false e
    // a posicao/dimensao perdem sentido — devem ficar zeradas (o CESS ignora).
    // arrange
    RubricaInput entrada{};
    entrada.visivel = false;

    // act
    const SignatureSettings s =
        montar_assinatura_visivel(entrada, DimensaoPagina{kA4LarguraRetrato, kA4AlturaRetrato});

    // assert
    EXPECT_FALSE(s.visible);
    EXPECT_EQ(s.sign_x, 0);
    EXPECT_EQ(s.sign_y, 0);
    EXPECT_EQ(s.sign_width, 0);
    EXPECT_EQ(s.sign_height, 0);
}

}  // namespace
