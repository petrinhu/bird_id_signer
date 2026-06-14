// SPDX-License-Identifier: AGPL-3.0-or-later
//
// G12 — Geometria PURA do visualizador PDF embutido (Back / src/core/,
// ADR-001 / ADR-012 / ADR-013).
//
// Toda a matematica do viewer vive aqui, numa unidade PURA testavel sem gtkmm,
// poppler ou cairo: a SignView (Front) e casca fina que renderiza com
// poppler-glib+cairo e arrasta o retangulo; ao soltar, traduz a posicao via
// estas funcoes. O teste e escrito ANTES da implementacao (TDD red-green).
//
// Contrato verificado (ADR-012 + ADR-013, imutaveis):
//   - Zoom fit-width: escala que faz a LARGURA da pagina caber na largura util
//     do viewport (com margem). Limitado a [zoom_min, zoom_max].
//   - Zoom in/out: passo multiplicativo, com clamp em [zoom_min, zoom_max].
//   - Coordenadas: o viewport (pixels do widget) tem origem no canto SUPERIOR-
//     esquerdo, y cresce para BAIXO. O PDF tem origem no canto INFERIOR-esquerdo,
//     y cresce para CIMA (ADR-013). A conversao inverte o eixo y e divide pelo
//     zoom (pixel -> ponto). Inverso multiplica (ponto -> pixel).
//   - Drag da rubrica: o usuario arrasta o retangulo no viewport; o canto
//     SUPERIOR-esquerdo em pixels vira o canto INFERIOR-esquerdo (sign_x, sign_y)
//     em pontos PDF, com clamp para nao sair da pagina.
//   - Round-trip pixel->ponto->pixel deve ser estavel (dentro do arredondamento).
//
// Pseudo-dados (dimensoes ficticias de pagina/viewport) — sem segredo.

#include "core/pdf_view_geometry.h"

#include <gtest/gtest.h>

namespace {

using bids::core::DimensaoPagina;
using bids::core::PageGeometry;
using bids::core::PontoPdf;
using bids::core::PontoViewport;
using bids::core::RetanguloRubrica;
using bids::core::ViewportSize;

// Defaults de zoom (ADR-012). Espelham os do header.
constexpr double kZoomMin = 0.25;
constexpr double kZoomMax = 6.0;
constexpr double kZoomStep = 1.25;

// A4 retrato em pontos PostScript.
constexpr double kA4Largura = 595.0;
constexpr double kA4Altura = 842.0;

// Tolerancia de ponto flutuante para comparacoes de escala/coordenada.
constexpr double kEps = 1e-6;

// ===========================================================================
// Zoom fit-width — escala que encaixa a largura da pagina no viewport
// ===========================================================================

TEST(PdfViewGeometry, FitWidthEscalaLarguraDaPaginaNaLarguraUtil) {
    // viewport de 1190 px de largura, pagina A4 (595 pt): sem margem, escala 2.0.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const ViewportSize viewport{1190, 1600};

    // act — margem 0 para o calculo exato.
    const double zoom = bids::core::calcular_zoom_fit_width(
        pagina, viewport, /*margem_px=*/0, kZoomMin, kZoomMax);

    // assert — 1190 / 595 = 2.0
    EXPECT_NEAR(zoom, 2.0, kEps);
}

TEST(PdfViewGeometry, FitWidthDescontaAMargemLateral) {
    // Com margem de 95 px de cada lado, a largura util cai para 1190-190=1000.
    // 1000 / 595 ~= 1.6807.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const ViewportSize viewport{1190, 1600};

    // act
    const double zoom = bids::core::calcular_zoom_fit_width(
        pagina, viewport, /*margem_px=*/95, kZoomMin, kZoomMax);

    // assert
    EXPECT_NEAR(zoom, 1000.0 / kA4Largura, 1e-4);
}

TEST(PdfViewGeometry, FitWidthRespeitaOTetoDeZoom) {
    // Viewport larguissimo: o fit puro estouraria o teto; deve travar em zoom_max.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const ViewportSize viewport{100000, 1600};

    // act
    const double zoom = bids::core::calcular_zoom_fit_width(
        pagina, viewport, /*margem_px=*/0, kZoomMin, kZoomMax);

    // assert
    EXPECT_NEAR(zoom, kZoomMax, kEps);
}

TEST(PdfViewGeometry, FitWidthRespeitaOPisoDeZoom) {
    // Viewport minusculo: o fit puro ficaria abaixo do piso; trava em zoom_min.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const ViewportSize viewport{10, 1600};

    // act
    const double zoom = bids::core::calcular_zoom_fit_width(
        pagina, viewport, /*margem_px=*/0, kZoomMin, kZoomMax);

    // assert
    EXPECT_NEAR(zoom, kZoomMin, kEps);
}

TEST(PdfViewGeometry, FitWidthPaginaDegeneradaCaiNoZoomNeutro) {
    // Pagina de largura 0 (PDF corrompido / nao carregado): evita divisao por
    // zero, devolve 1.0 (zoom neutro) em vez de NaN/inf.
    // arrange
    const DimensaoPagina pagina{0, 0};
    const ViewportSize viewport{1190, 1600};

    // act
    const double zoom = bids::core::calcular_zoom_fit_width(
        pagina, viewport, /*margem_px=*/0, kZoomMin, kZoomMax);

    // assert
    EXPECT_NEAR(zoom, 1.0, kEps);
}

// ===========================================================================
// Zoom in/out — passo multiplicativo com clamp
// ===========================================================================

TEST(PdfViewGeometry, ZoomInMultiplicaPeloPasso) {
    // arrange / act
    const double z = bids::core::aplicar_zoom_in(1.0, kZoomStep, kZoomMin, kZoomMax);
    // assert
    EXPECT_NEAR(z, 1.25, kEps);
}

TEST(PdfViewGeometry, ZoomOutDividePeloPasso) {
    // arrange / act
    const double z = bids::core::aplicar_zoom_out(1.0, kZoomStep, kZoomMin, kZoomMax);
    // assert
    EXPECT_NEAR(z, 1.0 / 1.25, kEps);
}

TEST(PdfViewGeometry, ZoomInNaoUltrapassaOTeto) {
    // arrange / act
    const double z = bids::core::aplicar_zoom_in(kZoomMax, kZoomStep, kZoomMin, kZoomMax);
    // assert
    EXPECT_NEAR(z, kZoomMax, kEps);
}

TEST(PdfViewGeometry, ZoomOutNaoFuraOPiso) {
    // arrange / act
    const double z = bids::core::aplicar_zoom_out(kZoomMin, kZoomStep, kZoomMin, kZoomMax);
    // assert
    EXPECT_NEAR(z, kZoomMin, kEps);
}

// ===========================================================================
// PageGeometry — superficie renderizada da pagina dentro do viewport
// ===========================================================================

TEST(PdfViewGeometry, PageGeometryDimensionaPeloZoomECentralizaHorizontal) {
    // Pagina A4, zoom 1.0, viewport 800 de largura: a pagina (595 px) e
    // centralizada => offset_x = (800 - 595)/2 = 102 (int).
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const ViewportSize viewport{800, 1200};

    // act
    const PageGeometry g = bids::core::calcular_page_geometry(pagina, viewport, 1.0);

    // assert
    EXPECT_NEAR(g.largura_px, kA4Largura, kEps);
    EXPECT_NEAR(g.altura_px, kA4Altura, kEps);
    EXPECT_NEAR(g.offset_x, (800.0 - kA4Largura) / 2.0, kEps);
    EXPECT_NEAR(g.zoom, 1.0, kEps);
}

TEST(PdfViewGeometry, PageGeometryNaoCentralizaQuandoPaginaMaiorQueViewport) {
    // Zoom 2.0: pagina (1190 px) maior que o viewport (800). offset_x nao fica
    // negativo (a pagina ancora na borda esquerda; o scroll cuida do resto).
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const ViewportSize viewport{800, 1200};

    // act
    const PageGeometry g = bids::core::calcular_page_geometry(pagina, viewport, 2.0);

    // assert
    EXPECT_NEAR(g.largura_px, kA4Largura * 2.0, kEps);
    EXPECT_GE(g.offset_x, 0.0);
    EXPECT_NEAR(g.offset_x, 0.0, kEps);
}

// ===========================================================================
// Conversao viewport (pixel, origem topo-esq, y p/ baixo) -> PDF (ponto,
// origem base-esq, y p/ cima). O coracao da geometria invertida.
// ===========================================================================

TEST(PdfViewGeometry, ViewportParaPdfInverteOEixoYEDivedePeloZoom) {
    // Zoom 1.0, sem offset. Um ponto no TOPO do viewport (y=0) mapeia para o
    // TOPO da pagina PDF (y = altura). Um ponto na BASE (y=altura) -> y=0.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const PageGeometry g = bids::core::calcular_page_geometry(
        pagina, ViewportSize{static_cast<int>(kA4Largura),
                             static_cast<int>(kA4Altura)},
        1.0);

    // act — ponto no topo-esquerdo do papel.
    const PontoPdf topo = bids::core::viewport_para_pdf(PontoViewport{0.0, 0.0}, g);
    // ponto na base-esquerda do papel.
    const PontoPdf base =
        bids::core::viewport_para_pdf(PontoViewport{0.0, kA4Altura}, g);

    // assert
    EXPECT_NEAR(topo.x, 0.0, kEps);
    EXPECT_NEAR(topo.y, kA4Altura, kEps) << "topo do viewport = topo do PDF (y alto)";
    EXPECT_NEAR(base.x, 0.0, kEps);
    EXPECT_NEAR(base.y, 0.0, kEps) << "base do viewport = base do PDF (y zero)";
}

TEST(PdfViewGeometry, ViewportParaPdfDescontaOffsetEZoom) {
    // Zoom 2.0, offset_x=10 (centralizacao). Um clique em (10 + 200, 100) px
    // (ja descontando o offset_y=0 deste caso) mapeia para:
    //   x_pt = (210 - 10) / 2 = 100 ; y_pt = altura - (100 - 0)/2.
    // arrange — viewport menor que a pagina ampliada (offset_y=0).
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    PageGeometry g;
    g.largura_px = kA4Largura * 2.0;
    g.altura_px = kA4Altura * 2.0;
    g.offset_x = 10.0;
    g.offset_y = 0.0;
    g.zoom = 2.0;
    g.pagina = pagina;

    // act
    const PontoPdf p =
        bids::core::viewport_para_pdf(PontoViewport{210.0, 100.0}, g);

    // assert
    EXPECT_NEAR(p.x, 100.0, kEps);
    EXPECT_NEAR(p.y, kA4Altura - 50.0, kEps);
}

TEST(PdfViewGeometry, RoundTripViewportPdfViewportEhEstavel) {
    // pixel -> ponto -> pixel deve voltar ao mesmo lugar (sem clamp envolvido).
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const PageGeometry g = bids::core::calcular_page_geometry(
        pagina, ViewportSize{900, 1300}, 1.5);
    const PontoViewport origem{300.0, 420.0};

    // act
    const PontoPdf pt = bids::core::viewport_para_pdf(origem, g);
    const PontoViewport volta = bids::core::pdf_para_viewport(pt, g);

    // assert
    EXPECT_NEAR(volta.x, origem.x, 1e-4);
    EXPECT_NEAR(volta.y, origem.y, 1e-4);
}

// ===========================================================================
// Drag da rubrica — retangulo arrastado (pixels) -> sign_x/sign_y (pontos PDF)
// ===========================================================================

TEST(PdfViewGeometry, DragDoRetanguloViraSignXYNaOrigemInferiorEsquerda) {
    // O retangulo da rubrica e desenhado no viewport; seu canto SUPERIOR-esquerdo
    // (origem do retangulo em pixels) e a base do drag. Convertido, vira o canto
    // INFERIOR-esquerdo (sign_x, sign_y) do PDF.
    //
    // Zoom 1.0, sem offset, pagina A4. Rubrica 230x50 pt. O usuario solta o canto
    // sup-esq em (100, 200) px. Como o retangulo tem 50 pt de altura (=50 px em
    // zoom 1.0), seu canto INFERIOR (na tela) esta em y_px = 250. Esse canto
    // inferior-na-tela e o sign_y do PDF:
    //   sign_x = 100 ; sign_y = altura - 250 = 842 - 250 = 592.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const PageGeometry g = bids::core::calcular_page_geometry(
        pagina, ViewportSize{static_cast<int>(kA4Largura),
                             static_cast<int>(kA4Altura)},
        1.0);
    const RetanguloRubrica rubrica_viewport{
        /*x_px=*/100.0, /*y_px=*/200.0, /*largura_px=*/230.0, /*altura_px=*/50.0};

    // act
    const bids::core::PosicaoRubricaPdf pos =
        bids::core::drag_para_sign_xy(rubrica_viewport, g);

    // assert
    EXPECT_EQ(pos.sign_x, 100);
    EXPECT_EQ(pos.sign_y, static_cast<int>(kA4Altura) - 250);
    EXPECT_EQ(pos.sign_width, 230);
    EXPECT_EQ(pos.sign_height, 50);
}

TEST(PdfViewGeometry, DragClampNaoDeixaRubricaSairPelaEsquerdaNemPelaBase) {
    // Solto fora da pagina (x negativo, y abaixo da base): clamp em 0.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const PageGeometry g = bids::core::calcular_page_geometry(
        pagina, ViewportSize{static_cast<int>(kA4Largura),
                             static_cast<int>(kA4Altura)},
        1.0);
    // Arrastado para cima-esquerda alem da borda: canto sup-esq em (-40, 830).
    // canto inferior-na-tela = 880 (abaixo da pagina) => sign_y negativo -> 0.
    const RetanguloRubrica rubrica_viewport{-40.0, 830.0, 230.0, 50.0};

    // act
    const bids::core::PosicaoRubricaPdf pos =
        bids::core::drag_para_sign_xy(rubrica_viewport, g);

    // assert
    EXPECT_GE(pos.sign_x, 0);
    EXPECT_EQ(pos.sign_x, 0);
    EXPECT_GE(pos.sign_y, 0);
    EXPECT_EQ(pos.sign_y, 0);
}

TEST(PdfViewGeometry, DragClampNaoDeixaRubricaUltrapassarBordaDireitaNemTopo) {
    // Solto perto da borda direita/topo: o canto + largura/altura nao pode passar
    // da pagina. x maximo = largura - sign_width ; y maximo = altura - sign_height.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const PageGeometry g = bids::core::calcular_page_geometry(
        pagina, ViewportSize{static_cast<int>(kA4Largura),
                             static_cast<int>(kA4Altura)},
        1.0);
    // canto sup-esq em (590, 0): x estouraria a direita; y no topo da tela.
    const RetanguloRubrica rubrica_viewport{590.0, 0.0, 230.0, 50.0};

    // act
    const bids::core::PosicaoRubricaPdf pos =
        bids::core::drag_para_sign_xy(rubrica_viewport, g);

    // assert
    EXPECT_LE(pos.sign_x + pos.sign_width, static_cast<int>(kA4Largura));
    EXPECT_EQ(pos.sign_x, static_cast<int>(kA4Largura) - 230);
    EXPECT_LE(pos.sign_y + pos.sign_height, static_cast<int>(kA4Altura));
    EXPECT_EQ(pos.sign_y, static_cast<int>(kA4Altura) - 50);
}

// ===========================================================================
// Posicao default center-bottom -> retangulo no viewport (para desenhar o
// overlay inicial antes de qualquer drag). Inverso de drag_para_sign_xy.
// ===========================================================================

TEST(PdfViewGeometry, SignXYParaRetanguloDesenhaOverlayNoLugarCorreto) {
    // Center-bottom default (sign_x=182, sign_y=36, 230x50) deve voltar a um
    // retangulo no viewport cujo canto SUPERIOR-esquerdo esta em
    //   x_px = offset_x + 182*zoom
    //   y_px = offset_y + (altura - (sign_y + sign_height))*zoom
    // Zoom 1.0, sem offset, A4: y_px = 842 - (36 + 50) = 756.
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const PageGeometry g = bids::core::calcular_page_geometry(
        pagina, ViewportSize{static_cast<int>(kA4Largura),
                             static_cast<int>(kA4Altura)},
        1.0);
    const bids::core::PosicaoRubricaPdf pos{182, 36, 230, 50};

    // act
    const RetanguloRubrica r = bids::core::sign_xy_para_retangulo(pos, g);

    // assert
    EXPECT_NEAR(r.x_px, 182.0, kEps);
    EXPECT_NEAR(r.y_px, kA4Altura - (36.0 + 50.0), kEps);
    EXPECT_NEAR(r.largura_px, 230.0, kEps);
    EXPECT_NEAR(r.altura_px, 50.0, kEps);
}

TEST(PdfViewGeometry, DragRoundTripCenterBottomVoltaAoMesmoSignXY) {
    // sign_xy -> retangulo -> sign_xy deve ser idempotente (sem clamp ativo).
    // arrange
    const DimensaoPagina pagina{static_cast<int>(kA4Largura),
                                static_cast<int>(kA4Altura)};
    const PageGeometry g = bids::core::calcular_page_geometry(
        pagina, ViewportSize{static_cast<int>(kA4Largura),
                             static_cast<int>(kA4Altura)},
        1.3);
    const bids::core::PosicaoRubricaPdf origem{182, 36, 230, 50};

    // act
    const RetanguloRubrica r = bids::core::sign_xy_para_retangulo(origem, g);
    const bids::core::PosicaoRubricaPdf volta = bids::core::drag_para_sign_xy(r, g);

    // assert — tolera 1 pt de arredondamento inteiro.
    EXPECT_NEAR(volta.sign_x, origem.sign_x, 1);
    EXPECT_NEAR(volta.sign_y, origem.sign_y, 1);
    EXPECT_EQ(volta.sign_width, origem.sign_width);
    EXPECT_EQ(volta.sign_height, origem.sign_height);
}

// ===========================================================================
// Navegacao de pagina — clamp do indice 0-based em [0, n-1]
// ===========================================================================

TEST(PdfViewGeometry, ProximaPaginaIncrementaAteOLimite) {
    // arrange / act / assert
    EXPECT_EQ(bids::core::clamp_pagina(1, /*total=*/3), 1);
    EXPECT_EQ(bids::core::clamp_pagina(2, 3), 2);
    EXPECT_EQ(bids::core::clamp_pagina(3, 3), 2) << "nao passa do ultimo indice (n-1)";
    EXPECT_EQ(bids::core::clamp_pagina(99, 3), 2);
}

TEST(PdfViewGeometry, PaginaAnteriorNaoFicaNegativa) {
    // arrange / act / assert
    EXPECT_EQ(bids::core::clamp_pagina(-1, 3), 0);
    EXPECT_EQ(bids::core::clamp_pagina(0, 3), 0);
}

TEST(PdfViewGeometry, ClampPaginaDocumentoVazioEhZero) {
    // Documento sem paginas (degenerado): indice fica 0 (fail-safe).
    // arrange / act / assert
    EXPECT_EQ(bids::core::clamp_pagina(5, /*total=*/0), 0);
}

}  // namespace
