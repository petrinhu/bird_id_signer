// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// G12 — Geometria PURA do visualizador PDF embutido (Back / ADR-001).
//
// Toda a matematica do viewer Layout B (ADR-012) vive AQUI, numa unidade pura
// testavel com gtest SEM poppler-glib, cairo ou gtkmm. A SignView (Front) e
// casca fina: renderiza a pagina com poppler-glib+cairo numa GtkDrawingArea,
// desenha o overlay do retangulo de rubrica e captura o drag; quando o usuario
// solta, traduz a posicao em pixels do widget para sign_x/sign_y em pontos PDF
// invocando estas funcoes. O render/drag em si nao tem unit test viavel.
//
// Sistemas de coordenadas (a fonte da complexidade — ADR-013, imutavel):
//   - VIEWPORT (pixels do widget): origem no canto SUPERIOR-esquerdo, y cresce
//     para BAIXO. E o que o cairo e os gestos do GTK usam.
//   - PDF (pontos PostScript): origem no canto INFERIOR-esquerdo, y cresce para
//     CIMA. E o que o CESS espera em visible_sign_x/visible_sign_y.
//   A conversao precisa INVERTER o eixo y, descontar o offset de centralizacao e
//   dividir/multiplicar pelo zoom.
//
// Header-only, sem dependencia de plataforma (ADR-001), coerente com o resto do
// Back (interfaces/, models/, signature_settings_builder.h tambem header-only).

#include <algorithm>
#include <cmath>

#include "core/signature_settings_builder.h"  // DimensaoPagina + defaults da rubrica

namespace bids::core {

// Defaults de zoom do viewer (ADR-012). Multiplicativos: 1.0 = 100%.
inline constexpr double kZoomMinPadrao = 0.25;   // 25%
inline constexpr double kZoomMaxPadrao = 6.0;    // 600%
inline constexpr double kZoomPassoPadrao = 1.25; // +25% por clique no botao

// ---------------------------------------------------------------------------
// Tipos de coordenada (structs nomeados para nao trocar x/y nem px/pt sem ver).
// ---------------------------------------------------------------------------

// Tamanho da area visivel do widget, em pixels.
struct ViewportSize {
    int largura{0};
    int altura{0};
};

// Ponto em pixels do viewport (origem topo-esquerda, y p/ baixo).
struct PontoViewport {
    double x{0.0};
    double y{0.0};
};

// Ponto em pontos PostScript do PDF (origem inferior-esquerda, y p/ cima).
struct PontoPdf {
    double x{0.0};
    double y{0.0};
};

// Retangulo da rubrica desenhado no viewport, em pixels. (x_px, y_px) e o canto
// SUPERIOR-esquerdo (convencao do cairo/GTK).
struct RetanguloRubrica {
    double x_px{0.0};
    double y_px{0.0};
    double largura_px{0.0};
    double altura_px{0.0};
};

// Posicao+tamanho da rubrica em pontos PDF (origem inferior-esquerda). Espelha
// os campos sign_* da SignatureSettings (C1/G9). Inteiros: o CESS recebe pontos
// inteiros.
struct PosicaoRubricaPdf {
    int sign_x{0};
    int sign_y{0};
    int sign_width{0};
    int sign_height{0};
};

// Superficie renderizada da pagina dentro do viewport: tamanho em pixels (ja
// com zoom), offset de centralizacao e o zoom efetivo. E o contexto que liga os
// dois sistemas de coordenadas.
struct PageGeometry {
    double largura_px{0.0};  // largura_pt * zoom
    double altura_px{0.0};   // altura_pt  * zoom
    double offset_x{0.0};    // px da borda esquerda do viewport ate a pagina
    double offset_y{0.0};    // px da borda superior do viewport ate a pagina
    double zoom{1.0};
    DimensaoPagina pagina{};  // dimensoes em pontos (origem do mapeamento)
};

// ---------------------------------------------------------------------------
// Zoom
// ---------------------------------------------------------------------------

// Limita zoom ao intervalo [min, max]. Helper interno reutilizado.
[[nodiscard]] inline double clamp_zoom(double zoom, double zoom_min,
                                       double zoom_max) {
    return std::clamp(zoom, zoom_min, zoom_max);
}

// Zoom que faz a LARGURA da pagina caber na largura util do viewport (largura do
// viewport menos 2x margem lateral). Limitado a [zoom_min, zoom_max]. Pagina ou
// largura util degeneradas (<= 0) caem no zoom neutro 1.0 (evita div/0 e NaN).
[[nodiscard]] inline double calcular_zoom_fit_width(DimensaoPagina pagina,
                                                    ViewportSize viewport,
                                                    int margem_px,
                                                    double zoom_min = kZoomMinPadrao,
                                                    double zoom_max = kZoomMaxPadrao) {
    const double largura_util =
        static_cast<double>(viewport.largura) - 2.0 * static_cast<double>(margem_px);
    if (pagina.largura <= 0 || largura_util <= 0.0) {
        return 1.0;
    }
    const double fit = largura_util / static_cast<double>(pagina.largura);
    return clamp_zoom(fit, zoom_min, zoom_max);
}

// Aumenta o zoom multiplicando pelo passo, com clamp no teto.
[[nodiscard]] inline double aplicar_zoom_in(double zoom_atual, double passo = kZoomPassoPadrao,
                                            double zoom_min = kZoomMinPadrao,
                                            double zoom_max = kZoomMaxPadrao) {
    return clamp_zoom(zoom_atual * passo, zoom_min, zoom_max);
}

// Reduz o zoom dividindo pelo passo, com clamp no piso.
[[nodiscard]] inline double aplicar_zoom_out(double zoom_atual, double passo = kZoomPassoPadrao,
                                             double zoom_min = kZoomMinPadrao,
                                             double zoom_max = kZoomMaxPadrao) {
    return clamp_zoom(zoom_atual / passo, zoom_min, zoom_max);
}

// ---------------------------------------------------------------------------
// PageGeometry
// ---------------------------------------------------------------------------

// Calcula a superficie renderizada da pagina: tamanho em pixels pelo zoom e
// offset de centralizacao horizontal/vertical. Quando a pagina (ampliada) e
// maior que o viewport, o offset e 0 (ancora na borda; o scroll do widget cobre
// o excedente) — nunca negativo.
[[nodiscard]] inline PageGeometry calcular_page_geometry(DimensaoPagina pagina,
                                                         ViewportSize viewport,
                                                         double zoom) {
    PageGeometry g;
    g.pagina = pagina;
    g.zoom = zoom;
    g.largura_px = static_cast<double>(pagina.largura) * zoom;
    g.altura_px = static_cast<double>(pagina.altura) * zoom;
    g.offset_x = std::max(0.0, (static_cast<double>(viewport.largura) - g.largura_px) / 2.0);
    g.offset_y = std::max(0.0, (static_cast<double>(viewport.altura) - g.altura_px) / 2.0);
    return g;
}

// ---------------------------------------------------------------------------
// Conversao viewport <-> PDF
// ---------------------------------------------------------------------------

// Pixel do viewport -> ponto do PDF. Desconta o offset de centralizacao, divide
// pelo zoom e INVERTE o eixo y (topo do viewport = topo da pagina = y alto).
[[nodiscard]] inline PontoPdf viewport_para_pdf(PontoViewport p, const PageGeometry& g) {
    const double zoom = g.zoom == 0.0 ? 1.0 : g.zoom;
    const double x_pt = (p.x - g.offset_x) / zoom;
    // y do viewport cresce p/ baixo; y do PDF cresce p/ cima a partir da base.
    const double y_na_pagina_px = p.y - g.offset_y;  // 0 = topo da pagina
    const double y_pt = static_cast<double>(g.pagina.altura) - (y_na_pagina_px / zoom);
    return PontoPdf{x_pt, y_pt};
}

// Ponto do PDF -> pixel do viewport. Inverso de viewport_para_pdf.
[[nodiscard]] inline PontoViewport pdf_para_viewport(PontoPdf p, const PageGeometry& g) {
    const double x_px = g.offset_x + p.x * g.zoom;
    const double y_na_pagina_px =
        (static_cast<double>(g.pagina.altura) - p.y) * g.zoom;
    const double y_px = g.offset_y + y_na_pagina_px;
    return PontoViewport{x_px, y_px};
}

// ---------------------------------------------------------------------------
// Drag da rubrica <-> sign_x/sign_y
// ---------------------------------------------------------------------------

// Retangulo arrastado no viewport -> posicao/tamanho em pontos PDF (sign_*).
//
// O canto SUPERIOR-esquerdo do retangulo na tela corresponde ao canto SUPERIOR
// do carimbo. O sign_y do PDF e o canto INFERIOR-esquerdo (origem base-esquerda),
// entao convertemos o canto INFERIOR-na-tela (y_px + altura_px). A largura/altura
// vao de pixels para pontos dividindo pelo zoom. Tudo com clamp para a rubrica
// nunca sair da pagina (x em [0, largura-width], y em [0, altura-height]).
[[nodiscard]] inline PosicaoRubricaPdf drag_para_sign_xy(const RetanguloRubrica& r,
                                                         const PageGeometry& g) {
    const double zoom = g.zoom == 0.0 ? 1.0 : g.zoom;

    // Dimensoes do carimbo em pontos (a partir do retangulo desenhado).
    const int width_pt = static_cast<int>(std::lround(r.largura_px / zoom));
    const int height_pt = static_cast<int>(std::lround(r.altura_px / zoom));

    // Canto inferior-na-tela -> ponto PDF (que e o canto inferior-esquerdo).
    const PontoViewport canto_inferior_esq{r.x_px, r.y_px + r.altura_px};
    const PontoPdf base = viewport_para_pdf(canto_inferior_esq, g);

    int sign_x = static_cast<int>(std::lround(base.x));
    int sign_y = static_cast<int>(std::lround(base.y));

    // Clamp dentro da pagina: x em [0, largura-width], y em [0, altura-height].
    // max(0, ...) garante que paginas menores que a rubrica nao gerem limite
    // superior negativo (a rubrica ancora em 0).
    const int x_max = std::max(0, g.pagina.largura - width_pt);
    const int y_max = std::max(0, g.pagina.altura - height_pt);
    sign_x = std::clamp(sign_x, 0, x_max);
    sign_y = std::clamp(sign_y, 0, y_max);

    return PosicaoRubricaPdf{sign_x, sign_y, width_pt, height_pt};
}

// Posicao em pontos PDF (sign_*) -> retangulo a desenhar no viewport. Inverso de
// drag_para_sign_xy: usa o canto SUPERIOR do carimbo, isto e, sign_y + altura.
// Serve para posicionar o overlay inicial (center-bottom default de G9) antes de
// qualquer arraste.
[[nodiscard]] inline RetanguloRubrica sign_xy_para_retangulo(const PosicaoRubricaPdf& pos,
                                                             const PageGeometry& g) {
    // Canto superior-esquerdo do carimbo no PDF (y maior = mais alto).
    const PontoPdf canto_superior_esq{static_cast<double>(pos.sign_x),
                                      static_cast<double>(pos.sign_y + pos.sign_height)};
    const PontoViewport tela = pdf_para_viewport(canto_superior_esq, g);
    return RetanguloRubrica{tela.x, tela.y,
                            static_cast<double>(pos.sign_width) * g.zoom,
                            static_cast<double>(pos.sign_height) * g.zoom};
}

// ---------------------------------------------------------------------------
// Navegacao de pagina
// ---------------------------------------------------------------------------

// Limita o indice 0-based de pagina a [0, total-1]. Documento sem paginas
// (total <= 0) fixa em 0 (fail-safe). Usado por "pagina anterior/proxima".
[[nodiscard]] inline int clamp_pagina(int indice, int total) {
    if (total <= 0) {
        return 0;
    }
    return std::clamp(indice, 0, total - 1);
}

}  // namespace bids::core
