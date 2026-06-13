// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// G9 — Construtor PURO das opcoes de assinatura visivel (Back / ADR-001).
//
// Toda a regra de negocio de G9 (calculo de posicao center-bottom, defaults,
// clamp, saneamento de pagina, repasse de metadados) vive AQUI, numa unidade
// pura testavel com gtest SEM gtkmm. O widget gtkmm (SignView, Front) e casca
// fina: coleta os inputs do usuario em um RubricaInput e chama esta funcao. A
// SignatureSettings resultante alimenta CreateTransactionRequest (C1, via
// orquestrador Mid — futuro I1).
//
// Geometria (ADR-013, imutavel): a origem do sistema de coordenadas do PDF e o
// canto INFERIOR-ESQUERDO e o eixo y cresce para CIMA. "Center-bottom" =
//   x = (largura_pagina - largura_rubrica) / 2   (centralizado, clamp x >= 0)
//   y = margem inferior pequena (perto da base)
// As dimensoes da pagina sao PARAMETROS: enquanto nao ha viewer (G12), a UI
// passa A4 retrato (595 x 842 pt); em G12 passara a dimensao real e habilitara
// o arraste, recalculando x/y a partir da posicao escolhida pelo usuario.
//
// Header-only, sem dependencia de plataforma (ADR-001), coerente com o resto do
// Back (interfaces/ e models/ tambem sao header-only).

#include <algorithm>
#include <string>

#include "core/interfaces/i_cess_gateway.h"

namespace bids::core {

// Defaults de G9 (ADR-013). Unidades em pontos PostScript (1 pt = 1/72 pol).
inline constexpr int kLarguraRubricaPadrao = 230;
inline constexpr int kAlturaRubricaPadrao = 50;
inline constexpr int kMargemInferiorPadrao = 36;

// Entrada coletada pela UI (SignView), sem jargao cripto (ADR-013). E o
// vocabulario amigavel pt-br que a casca fina preenche; a funcao traduz para a
// SignatureSettings do contrato CESS.
struct RubricaInput {
    bool visivel{true};          // "Mostrar assinatura no documento"
    std::string motivo;           // "Motivo"  -> reason
    std::string local;            // "Local"   -> location
    std::string contato;          // "Contato" -> contact
    int pagina{1};                // "Pagina" (1-based)
    std::string imagem_data_uri;  // override opcional (sub-secao "Avancado")
};

// Dimensoes da pagina em pontos PostScript. Struct nomeado (em vez de dois int
// adjacentes) para o chamador nao trocar largura por altura sem perceber.
struct DimensaoPagina {
    int largura{0};
    int altura{0};
};

// Monta as opcoes de assinatura visivel a partir do input da UI e das dimensoes
// da pagina. Pura e deterministica.
[[nodiscard]] inline SignatureSettings montar_assinatura_visivel(
    const RubricaInput& entrada, DimensaoPagina pagina) {
    SignatureSettings s;  // id="default", visible=true, sign_page=1 (defaults do struct)

    // Metadados repassados verbatim (vazios por default => CESS usa o padrao do
    // certificado).
    s.reason = entrada.motivo;
    s.location = entrada.local;
    s.contact = entrada.contato;

    // Override de imagem so e emitido quando fornecido (string vazia => o CESS
    // desenha o carimbo a partir do certificado, ADR-013).
    s.image_data_uri = entrada.imagem_data_uri;

    // Pagina 1-based; valor invalido (<1) e saneado para 1 (fail-safe).
    s.sign_page = entrada.pagina < 1 ? 1 : entrada.pagina;

    s.visible = entrada.visivel;
    if (!entrada.visivel) {
        // "Nao mostrar assinatura": posicao/dimensao perdem sentido; o CESS
        // ignora. Zera para nao emitir geometria espuria.
        s.sign_x = 0;
        s.sign_y = 0;
        s.sign_width = 0;
        s.sign_height = 0;
        return s;
    }

    s.sign_width = kLarguraRubricaPadrao;
    s.sign_height = kAlturaRubricaPadrao;

    // Center-bottom: x centralizado com clamp >= 0 (rubrica mais larga que a
    // pagina nao pode sair pela esquerda). pagina.altura nao entra no calculo
    // de y porque a ancora e a base (origem inferior-esquerda); fica disponivel
    // para G12 (posicao arrastavel relativa ao topo).
    (void)pagina.altura;
    const int x_centralizado = (pagina.largura - s.sign_width) / 2;
    s.sign_x = std::max(0, x_centralizado);
    s.sign_y = kMargemInferiorPadrao;

    return s;
}

}  // namespace bids::core
