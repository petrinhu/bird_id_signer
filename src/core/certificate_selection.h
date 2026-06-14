// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// G5 — Logica PURA do dropdown de selecao de certificado (Back / ADR-001).
//
// A SignView (Front) preenche um AdwComboRow com os certificados de A5
// (certificate-discovery) e mostra um subtitulo dinamico com o CN do titular e a
// validade. Toda a parte testavel vive AQUI, pura: montar as opcoes a partir do
// CertificateDiscoveryResponse, selecionar por indice e formatar o subtitulo
// (sem jargao cripto, pt-br — ADR-013).
//
// SEPARACAO DE MECANISMO (ADR-001): extrair CN e data de validade de um PEM exige
// OpenSSL (parse X.509) — isso e MECANISMO e mora na Foundation
// (pem_certificate_parser). Aqui o parser entra como FUNCAO INJETAVEL
// (CertSubjectParser), mantendo o Back sem dependencia de plataforma e a logica
// 100% testavel com um parser fake. A casca fina (SignView) injeta o parser real.
//
// Header-only, sem dependencia de plataforma, coerente com o resto do Back.

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "core/interfaces/i_bird_id_gateway.h"  // CertificateDiscoveryResponse / CertificateInfo

namespace bids::core {

// Subject parseado de um certificado X.509 (resultado do parser de PEM). ok=false
// quando o PEM nao pode ser interpretado (corrompido / formato inesperado).
struct CertSubject {
    std::string cn;            // Common Name do titular
    std::string validade_ate;  // data de expiracao (notAfter), texto legivel
    bool ok{false};            // parse bem-sucedido?
};

// Funcao que extrai o subject de um PEM. Implementacao real na Foundation
// (OpenSSL); nos testes, um fake. Recebe o PEM por string_view (nao copia).
using CertSubjectParser = std::function<CertSubject(std::string_view pem)>;

// Opcao exibivel no dropdown (G5). Deriva de um CertificateInfo de A5 + o parse
// do PEM. O alias e o que alimenta certificate_alias do fluxo (C1/C4).
struct CertificateOption {
    std::string alias;         // identifica o cert em sign_hash / create_transaction
    std::string cn;            // titular para exibicao (rotulo principal)
    std::string validade_ate;  // validade para o subtitulo (vazio se desconhecida)
    bool pem_valido{false};    // o PEM parseou? (a UI pode sinalizar quando false)
};

// Monta uma CertificateOption por certificado retornado por A5 (alias + PEM). O
// CN e a validade vem do parse do PEM (parser injetavel). Se o PEM nao parseia,
// o rotulo cai no alias — para o usuario nunca ver um item em branco — e
// pem_valido fica false (a UI pode sinalizar). A5 nao fornece CN fora do PEM
// (CertificateInfo so tem alias+pem), logo o parser e a unica fonte do titular.
[[nodiscard]] inline std::vector<CertificateOption> montar_opcoes(
    const CertificateDiscoveryResponse& resposta, const CertSubjectParser& parser) {
    std::vector<CertificateOption> opcoes;
    opcoes.reserve(resposta.certificates.size());

    for (const CertificateInfo& info : resposta.certificates) {
        CertificateOption opt;
        opt.alias = info.alias;

        const CertSubject subj = parser ? parser(info.pem) : CertSubject{};
        opt.pem_valido = subj.ok;

        if (subj.ok && !subj.cn.empty()) {
            opt.cn = subj.cn;
        } else {
            opt.cn = info.alias;  // fallback: alias (A5 nao tem CN fora do PEM)
        }

        opt.validade_ate = subj.ok ? subj.validade_ate : std::string{};

        opcoes.push_back(std::move(opt));
    }
    return opcoes;
}

// Devolve ponteiro para a opcao do indice (0-based) ou nullptr se fora de faixa
// (negativo / >= tamanho) ou lista vazia. Sem UB; o chamador checa o nullptr.
[[nodiscard]] inline const CertificateOption* selecionar(
    const std::vector<CertificateOption>& opcoes, int indice) {
    if (indice < 0 || static_cast<std::size_t>(indice) >= opcoes.size()) {
        return nullptr;
    }
    return &opcoes[static_cast<std::size_t>(indice)];
}

// Texto do subtitulo do AdwComboRow (sem jargao, pt-br — ADR-013): titular e,
// quando conhecida, a validade. Sem validade conhecida, mostra so o titular —
// nunca inventa data.
[[nodiscard]] inline std::string formatar_subtitulo(const CertificateOption& opt) {
    std::string s = opt.cn;
    if (!opt.validade_ate.empty()) {
        if (!s.empty()) {
            s += " \xE2\x80\xA2 ";  // " • " (bullet U+2022 em UTF-8)
        }
        s += "Valido ate ";
        s += opt.validade_ate;
    }
    return s;
}

}  // namespace bids::core
