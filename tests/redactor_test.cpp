// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q1 — Testes retroativos de segurança do Redactor (src/platform/, ADR-006).
//
// O Redactor é o ponto ÚNICO onde segredos e PII saem dos logs (que viram texto
// em claro no disco do usuário, dentro de pasta de sync — ver ADR-006). Cada
// teste prova que um campo sensível NÃO aparece em claro na saída e que um
// marcador de redação ([REDACTED] ou máscara de CPF/CNPJ) tomou o lugar.
//
// Estratégia de asserção (anti-vaidade): para cada segredo, asserimos as DUAS
// coisas que importam de verdade:
//   1. o valor secreto NÃO está contido na saída  (HasSubstr negado);
//   2. o marcador de redação ESTÁ presente.
// Só checar "tem [REDACTED]" passaria mesmo que o segredo vazasse ao lado; só
// checar "não tem o segredo" passaria com a string toda apagada. As duas juntas
// travam o contrato real.

#include "redactor.h"

#include <string>

#include <gmock/gmock.h>  // HasSubstr, Not, EXPECT_THAT
#include <gtest/gtest.h>

namespace {

using bids::platform::Redactor;
using ::testing::HasSubstr;
using ::testing::Not;

constexpr char kRedacted[] = "[REDACTED]";

// ===========================================================================
// Campos JSON sensíveis — formato real das requisições/respostas (CLAUDE.md)
// ===========================================================================

TEST(Redactor, MascaraAccessTokenEmJson) {
    const std::string segredo = "0c95bfe4d60a3c9f1ac66fade5111849950c4297";
    const std::string in = R"({"access_token":")" + segredo + R"("})";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(segredo)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
    // estrutura JSON preservada (a chave fica; só o valor some)
    EXPECT_THAT(out, HasSubstr("\"access_token\""));
}

TEST(Redactor, MascaraClientSecretEmJson) {
    const std::string segredo = "super-secret-do-aplicativo-2026";
    const std::string in = R"({"client_secret":")" + segredo + R"("})";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(segredo)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, MascaraPasswordEmJson) {
    const std::string segredo = "minhaSenhaForte!42";
    const std::string in = R"({"password":")" + segredo + R"("})";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(segredo)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, MascaraOtpEmJson) {
    const std::string segredo = "839201";
    const std::string in = R"({"otp":")" + segredo + R"("})";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(segredo)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, MascaraRawSignatureEmJson) {
    const std::string segredo = "MIIBdummyBase64DaAssinaturaCrua==";
    const std::string in = R"({"raw_signature":")" + segredo + R"("})";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(segredo)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, MascaraCodeECodeVerifierDoPkceEmJson) {
    const std::string code = "authorization-code-opaco-xyz";
    const std::string verifier = "code-verifier-pkce-s256-abcdef";
    const std::string in =
        R"({"code":")" + code + R"(","code_verifier":")" + verifier + R"("})";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(code)));
    EXPECT_THAT(out, Not(HasSubstr(verifier)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

// ===========================================================================
// Headers HTTP — Authorization (qualquer esquema) e VCSchema*
// ===========================================================================

TEST(Redactor, MascaraAuthorizationBearer) {
    const std::string segredo = "0c95bfe4d60a3c9f1ac66fade5111849950c4297";
    const std::string in = "Authorization: Bearer " + segredo;

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(segredo)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
    EXPECT_THAT(out, HasSubstr("Authorization"));  // nome do header preservado
}

TEST(Redactor, MascaraAuthorizationVCSchema) {
    // Formato real do retorno do Bird-ID (CLAUDE.md): Authorization: VCSchema <b64>.
    const std::string segredo = "U09MVVRJSE9NLXw0MTQ0MmE4YzJiYjA2MDlkMjQ4Y2M0Njcz";
    const std::string in = "Authorization: VCSchema " + segredo;

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(segredo)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, MascaraAuthorizationEhCaseInsensitive) {
    // Logs de libcurl podem vir com capitalização variada.
    const std::string segredo = "tokenSecretoEmMinusculas";
    const std::string in = "authorization: bearer " + segredo;

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(segredo)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, MascaraHeaderVCSchemaDataNoFormatoCanonico) {
    // O token de sessão do CESS volta em "VCSchemaData: accessToken;lifetime;provider"
    // (CLAUDE.md). No formato canônico (com dois-pontos), o valor é redatado.
    const std::string segredo = "accessTokenSecreto;604800;SOLUTIHOM";
    const std::string in = "VCSchemaData: " + segredo;

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr("accessTokenSecreto")));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, MascaraHeaderVCSchemaCfgNoFormatoCanonico) {
    const std::string in = "VCSchemaCfg: returnAccessToken=true;lifetime=604800;autoRevoke=false";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr("returnAccessToken")));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

// ===========================================================================
// PII — CPF / CNPJ (com e sem máscara)
// ===========================================================================

TEST(Redactor, MascaraCpfFormatado) {
    const std::string in = "usuario cpf 529.982.247-25 autenticado";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr("529.982.247-25")));
    EXPECT_THAT(out, HasSubstr("***.***.***-**"));
}

TEST(Redactor, MascaraCpfSemPontuacao) {
    // O username do Bird-ID é o CPF de 11 dígitos cru (CLAUDE.md).
    const std::string in = "username 52998224725 ok";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr("52998224725")));
    EXPECT_THAT(out, HasSubstr("***.***.***-**"));
}

TEST(Redactor, MascaraCnpjFormatado) {
    const std::string in = "empresa cnpj 11.222.333/0001-81 emitiu";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr("11.222.333/0001-81")));
    EXPECT_THAT(out, HasSubstr("**.***.***/****-**"));
}

// ===========================================================================
// JWT e blocos PEM (tokens longos)
// ===========================================================================

TEST(Redactor, MascaraJwtSolto) {
    // JWT do webhook QR/Push (header.payload.signature em base64url).
    const std::string jwt =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N9xkw0";
    const std::string in = "callback token=" + jwt;

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(jwt)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, MascaraBlocoPemInteiroIncluindoMiolo) {
    const std::string miolo = "MIIBSEGREDODAchavePRIVADAemBase64linha1linha2";
    const std::string in =
        "cadeia:\n-----BEGIN CERTIFICATE-----\n" + miolo +
        "\n-----END CERTIFICATE-----\nfim";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(miolo)));
    EXPECT_THAT(out, Not(HasSubstr("BEGIN CERTIFICATE")));
    EXPECT_THAT(out, HasSubstr(kRedacted));
    // contexto fora do bloco é preservado
    EXPECT_THAT(out, HasSubstr("cadeia:"));
    EXPECT_THAT(out, HasSubstr("fim"));
}

// ===========================================================================
// Token hex solto (access_token Bird-ID = 40 chars hex) — boundary
// ===========================================================================

TEST(Redactor, MascaraTokenHexDe40CharsSoltoForaDeJson) {
    const std::string token = "0c95bfe4d60a3c9f1ac66fade5111849950c4297";  // 40 hex
    ASSERT_EQ(token.size(), 40u);
    const std::string in = "header trazia " + token + " no corpo";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(token)));
    EXPECT_THAT(out, HasSubstr(kRedacted));
}

TEST(Redactor, NaoMascaraHexDe39CharsBoundaryInferior) {
    // O padrão é {40} EXATO (\b...\b). 39 chars não casa — evita engolir hashes
    // curtos legítimos. Boundary value: confirma o limite de baixo.
    const std::string hex39 = "0c95bfe4d60a3c9f1ac66fade5111849950c429";  // 39
    ASSERT_EQ(hex39.size(), 39u);
    const std::string in = "id curto " + hex39 + " fim";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, HasSubstr(hex39));  // passa intacto
}

// ===========================================================================
// Texto livre, múltiplos segredos, robustez e fail-secure
// ===========================================================================

TEST(Redactor, RedataMultiplosSegredosNumaUnicaMensagemMultilinha) {
    const std::string cpf = "52998224725";
    const std::string token = "0c95bfe4d60a3c9f1ac66fade5111849950c4297";
    const std::string secret = "secret-do-app";
    const std::string in =
        "login cpf " + cpf + "\n" +
        "Authorization: Bearer " + token + "\n" +
        R"({"client_secret":")" + secret + R"("})";

    const std::string out = Redactor::sanitize(in);

    EXPECT_THAT(out, Not(HasSubstr(cpf)));
    EXPECT_THAT(out, Not(HasSubstr(token)));
    EXPECT_THAT(out, Not(HasSubstr(secret)));
}

TEST(Redactor, TextoSemSegredoPassaIntactoCasoNegativo) {
    // Não pode "redatar demais": mensagem operacional benigna deve sair igual.
    const std::string in = "Documento contrato.pdf preparado e assinado em 1.8s (tcn ok).";

    const std::string out = Redactor::sanitize(in);

    EXPECT_EQ(out, in);
}

TEST(Redactor, StringVaziaResultaEmStringVazia) {
    EXPECT_EQ(Redactor::sanitize(""), "");
}

TEST(Redactor, NuncaDevolveOTextoOriginalComoMarcadorDeErro) {
    // Contrato fail-secure: a saída jamais é o marcador de erro para entrada
    // legítima (o [REDACTION-ERROR] só apareceria numa exceção do regex). Garante
    // que o caminho normal não cai no ramo de erro.
    const std::string out = Redactor::sanitize("mensagem comum sem segredo");
    EXPECT_NE(out, "[REDACTION-ERROR]");
}

// ===========================================================================
// ACHADOS de segurança travados como caracterização (golden) do comportamento
// ATUAL. NÃO são o comportamento ideal — são os LIMITES de cobertura conhecidos.
//
// Estão aqui (em vez de só no relatório) para:
//   (a) documentar executavelmente o gap, e
//   (b) se um dia o Redactor for endurecido para cobrir texto livre, estes
//       testes QUEBRAM e forçam a revisão consciente (vira teste de regressão
//       às avessas — o "alarme" de que o gap fechou).
// Severidade no relatório. Ver ACHADO-R1 e ACHADO-R2.
// ===========================================================================

TEST(Redactor, ACHADO_R1_OtpEmTextoLivreNaoEhRedatado) {
    // GAP: só a forma JSON "otp":"..." é coberta. OTP em prosa vaza.
    // Mitigado por: OTP é efêmero, nunca persistido (ADR-006), e na prática só
    // trafega em JSON. Caracterização do comportamento atual:
    const std::string in = "o codigo otp e 839201 neste momento";

    const std::string out = Redactor::sanitize(in);

    // Comportamento ATUAL (não-ideal): o OTP em texto livre permanece.
    EXPECT_THAT(out, HasSubstr("839201"))
        << "Se este teste FALHAR, o Redactor passou a cobrir OTP em texto "
           "livre — reavalie ACHADO-R1 e remova/ajuste esta caracterizacao.";
}

TEST(Redactor, ACHADO_R2_VCSchemaComEspacoSemDoisPontosNaoEhRedatado) {
    // GAP: o regex de VCSchema* exige ':' . "VCSchema <b64>" solto (separador
    // espaco, fora de Authorization:) não casa. Mitigado por: o formato real
    // (CLAUDE.md) usa "VCSchemaData:" (dois-pontos) ou "Authorization: VCSchema",
    // ambos JÁ cobertos. Caracterização do comportamento atual:
    const std::string segredo = "U09MVVRJSE9NLXw0MTQ0MmE4YzJiYjA2";
    const std::string in = "VCSchema " + segredo;  // separador = espaço, sem ':'

    const std::string out = Redactor::sanitize(in);

    // Comportamento ATUAL (não-ideal): valor permanece.
    EXPECT_THAT(out, HasSubstr(segredo))
        << "Se este teste FALHAR, o Redactor passou a cobrir VCSchema com "
           "espaco — reavalie ACHADO-R2 e remova/ajuste esta caracterizacao.";
}

}  // namespace
