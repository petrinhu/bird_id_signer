// SPDX-License-Identifier: AGPL-3.0-or-later
//
// G5 — Logica PURA do dropdown de selecao de certificado (Back / src/core/,
// ADR-001).
//
// A SignView (Front) preenche um AdwComboRow com os certificados vindos de A5
// (certificate-discovery) e mostra um subtitulo dinamico com o CN do titular e a
// validade do certificado selecionado. Toda a parte testavel — montar a lista de
// opcoes a partir do retorno de A5, selecionar por indice, formatar o subtitulo
// (sem jargao, pt-br, ADR-013) e tratar PEM que nao parseia — vive AQUI, pura.
//
// O parse do PEM em si (extrair CN e notAfter) e MECANISMO (OpenSSL) e mora na
// Foundation (pem_certificate_parser); aqui ele entra como FUNCAO INJETAVEL
// (CertSubjectParser), o que torna a logica 100% testavel com um parser fake,
// sem OpenSSL nem rede. TDD red-green-refactor: o teste trava o contrato antes.
//
// Pseudo-dados: aliases/CN/datas ficticios — sem segredo (PEM nao e chave
// privada; mesmo assim o ADR-006 manda mascarar PEM em log, fora do escopo puro).

#include "core/certificate_selection.h"

#include <string>
#include <string_view>

#include <gtest/gtest.h>

#include "core/interfaces/i_bird_id_gateway.h"

namespace {

using bids::core::CertificateOption;
using bids::core::CertSubject;
using bids::core::CertificateDiscoveryResponse;
using bids::core::CertificateInfo;

// Parser fake: deriva CN/validade do PEM ficticio por convencao de teste, sem
// OpenSSL. PEM "PEM-OK-<cn>|<validade>" => sucesso; "PEM-RUIM" => falha (vazio).
CertSubject fake_parser(std::string_view pem) {
    CertSubject s;
    const std::string p{pem};
    constexpr std::string_view kPrefixoOk = "PEM-OK-";
    if (p.rfind(kPrefixoOk, 0) == 0) {
        const std::string corpo = p.substr(kPrefixoOk.size());
        const auto sep = corpo.find('|');
        s.cn = corpo.substr(0, sep);
        s.validade_ate = (sep == std::string::npos) ? "" : corpo.substr(sep + 1);
        s.ok = true;
    }
    return s;
}

CertificateDiscoveryResponse resposta_com(std::initializer_list<CertificateInfo> certs) {
    CertificateDiscoveryResponse r;
    r.certificates.assign(certs);
    return r;
}

// ===========================================================================
// Montagem das opcoes a partir do retorno de A5
// ===========================================================================

TEST(CertificateSelection, MontaUmaOpcaoPorCertificadoComCnEValidade) {
    // arrange — dois certificados validos (CertificateInfo = alias + pem; o CN
    // vem do parse do PEM, nao de um campo separado de A5).
    const auto resp = resposta_com({
        {"alias-1", "PEM-OK-Maria Souza|2027-12-31"},
        {"alias-2", "PEM-OK-Joao Lima|2026-06-30"},
    });

    // act
    const auto opcoes = bids::core::montar_opcoes(resp, fake_parser);

    // assert
    ASSERT_EQ(opcoes.size(), 2u);
    EXPECT_EQ(opcoes[0].alias, "alias-1");
    EXPECT_EQ(opcoes[0].cn, "Maria Souza");
    EXPECT_EQ(opcoes[0].validade_ate, "2027-12-31");
    EXPECT_TRUE(opcoes[0].pem_valido);
    EXPECT_EQ(opcoes[1].alias, "alias-2");
    EXPECT_EQ(opcoes[1].cn, "Joao Lima");
}

TEST(CertificateSelection, ListaVaziaGeraNenhumaOpcao) {
    // arrange
    const CertificateDiscoveryResponse resp;

    // act
    const auto opcoes = bids::core::montar_opcoes(resp, fake_parser);

    // assert
    EXPECT_TRUE(opcoes.empty());
}

TEST(CertificateSelection, PemQueNaoParseiaCaiNoAliasComoFallback) {
    // Se o parser nao extrai o CN (PEM corrompido), o rotulo cai no alias e
    // pem_valido fica false (a UI pode sinalizar). A5 nao tem CN fora do PEM.
    // arrange
    const auto resp = resposta_com({
        {"alias-sem-nome", "PEM-RUIM"},
    });

    // act
    const auto opcoes = bids::core::montar_opcoes(resp, fake_parser);

    // assert
    ASSERT_EQ(opcoes.size(), 1u);
    EXPECT_EQ(opcoes[0].cn, "alias-sem-nome");
    EXPECT_FALSE(opcoes[0].pem_valido);
    EXPECT_TRUE(opcoes[0].validade_ate.empty());
}

// ===========================================================================
// Selecao por indice
// ===========================================================================

TEST(CertificateSelection, SelecionarRetornaAOpcaoDoIndice) {
    // arrange
    const auto resp = resposta_com({
        {"alias-1", "PEM-OK-A|2027-01-01"},
        {"alias-2", "PEM-OK-B|2028-01-01"},
    });
    const auto opcoes = bids::core::montar_opcoes(resp, fake_parser);

    // act
    const auto* sel = bids::core::selecionar(opcoes, 1);

    // assert
    ASSERT_NE(sel, nullptr);
    EXPECT_EQ(sel->alias, "alias-2");
}

TEST(CertificateSelection, SelecionarIndiceForaDeFaixaRetornaNulo) {
    // arrange
    const auto resp = resposta_com({{"alias-1", "PEM-OK-A|2027-01-01"}});
    const auto opcoes = bids::core::montar_opcoes(resp, fake_parser);

    // act / assert — alem do fim e negativo retornam nullptr (sem UB).
    EXPECT_EQ(bids::core::selecionar(opcoes, 5), nullptr);
    EXPECT_EQ(bids::core::selecionar(opcoes, -1), nullptr);
}

TEST(CertificateSelection, SelecionarEmListaVaziaRetornaNulo) {
    // arrange
    const std::vector<CertificateOption> vazio;

    // act / assert
    EXPECT_EQ(bids::core::selecionar(vazio, 0), nullptr);
}

// ===========================================================================
// Formatacao do subtitulo (sem jargao, pt-br — ADR-013)
// ===========================================================================

TEST(CertificateSelection, SubtituloMostraCnEValidade) {
    // arrange
    CertificateOption opt;
    opt.cn = "Maria Souza";
    opt.validade_ate = "2027-12-31";
    opt.pem_valido = true;

    // act
    const std::string sub = bids::core::formatar_subtitulo(opt);

    // assert — formato amigavel, sem termo cripto.
    EXPECT_NE(sub.find("Maria Souza"), std::string::npos);
    EXPECT_NE(sub.find("2027-12-31"), std::string::npos);
    EXPECT_NE(sub.find("Valido ate"), std::string::npos);
}

TEST(CertificateSelection, SubtituloSemValidadeMostraSoOCn) {
    // PEM nao parseou a data: nao inventa validade, mostra so o titular.
    // arrange
    CertificateOption opt;
    opt.cn = "Joao Lima";
    opt.validade_ate = "";
    opt.pem_valido = false;

    // act
    const std::string sub = bids::core::formatar_subtitulo(opt);

    // assert
    EXPECT_NE(sub.find("Joao Lima"), std::string::npos);
    EXPECT_EQ(sub.find("Valido ate"), std::string::npos)
        << "sem data conhecida, nao escreve validade";
}

TEST(CertificateSelection, SubtituloDeOpcaoVaziaNaoQuebra) {
    // Defesa: opcao sem CN nem validade nao deve produzir lixo nem crashar.
    // arrange
    const CertificateOption opt;

    // act
    const std::string sub = bids::core::formatar_subtitulo(opt);

    // assert — string definida (vazia ou placeholder), sem UB.
    SUCCEED();
    (void)sub;
}

}  // namespace
