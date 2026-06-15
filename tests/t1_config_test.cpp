// SPDX-License-Identifier: AGPL-3.0-or-later
//
// T1 (config) — testes HERMETICOS da logica pura do harness de integracao.
//
// Exercita tests/t1_config.h SEM rede, SEM tocar o environment real do processo
// e SEM tocar o disco: o lookup de env e o "arquivo legivel?" sao lambdas
// injetadas (mapa em memoria / predicado fixo). Cobre:
//   - defaults aplicados quando a env esta ausente (URLs, doc);
//   - env presente sobrescreve o default;
//   - string VAZIA na env conta como AUSENTE (nao "seta com nada");
//   - happy path: tudo presente + arquivos legiveis => ok, missing vazio;
//   - cada OBRIGATORIO ausente entra em `missing` (client_id/secret/username/
//     cainfo/doc), com a mensagem citando o NOME da env (nunca o valor — ADR-006);
//   - CAINFO/doc presentes porem ILEGIVEIS => entram em `missing`;
//   - OTP ausente NAO e falta: sinaliza otp_from_stdin=true (efemero);
//   - SEGREDO nunca e guardado na struct (so o bool has_*).
//
// Estes testes sao HERMETICOS (sem label network/homolog): entram na suite
// principal (bird_id_signer_tests) e somam ao conjunto de 499 que roda offline.

#include "t1_config.h"

#include <map>
#include <optional>
#include <string>
#include <string_view>

#include <gtest/gtest.h>
#include <gmock/gmock.h>

namespace {

using bids::t1::load_config;
using bids::t1::PreconditionReport;
using bids::t1::T1Config;
using bids::t1::validate_preconditions;
using ::testing::HasSubstr;
using ::testing::Not;

// Lookup de env em memoria: devolve nullopt para chave ausente; para presente,
// devolve o valor (string vazia conta como AUSENTE, espelhando o contrato).
class FakeEnv {
public:
    FakeEnv& set(std::string_view key, std::string value) {
        vars_[std::string(key)] = std::move(value);
        return *this;
    }

    bids::t1::EnvLookup lookup() const {
        // Captura por valor (copia do mapa) — a lambda sobrevive ao escopo.
        auto vars = vars_;
        return [vars](std::string_view key) -> std::optional<std::string> {
            auto it = vars.find(std::string(key));
            if (it == vars.end() || it->second.empty()) {
                return std::nullopt;  // ausente OU vazia => ausente
            }
            return it->second;
        };
    }

private:
    std::map<std::string, std::string> vars_;
};

// Caminho de fixture default arbitrario (so para o load_config compor o doc).
constexpr std::string_view kDefaultDoc = "/abs/fixtures/t1_sample.pdf";

// Preenche um FakeEnv com um conjunto VALIDO completo (happy path).
FakeEnv valid_env() {
    FakeEnv e;
    e.set(bids::t1::kEnvClientId, "app-homolog-123")
        .set(bids::t1::kEnvClientSecret, "s3cr3t-do-app")  // pseudo-segredo de teste
        .set(bids::t1::kEnvUsername, "00000000191")
        .set(bids::t1::kEnvCessCaInfo, "/etc/ssl/cess-homolog-ca.pem")
        .set(bids::t1::kEnvDoc, "/tmp/contrato.pdf")
        .set(bids::t1::kEnvOtp, "123456");
    return e;
}

// Predicado "tudo legivel" / "nada legivel" para isolar a logica de validacao.
const bids::t1::FileReadable kAllReadable = [](std::string_view) { return true; };
const bids::t1::FileReadable kNoneReadable = [](std::string_view) { return false; };

// ===========================================================================
// load_config — defaults e override
// ===========================================================================

TEST(T1Config, AplicaDefaultsDeUrlEDocQuandoEnvAusente) {
    // arrange — environment vazio.
    FakeEnv e;

    // act
    T1Config cfg = load_config(e.lookup(), kDefaultDoc);

    // assert — URLs caem no default de HOMOLOGACAO; doc cai no fixture default.
    EXPECT_EQ(cfg.birdid_base, "https://apihom.birdid.com.br");
    EXPECT_EQ(cfg.cess_base, "https://cess.lab.vaultid.com.br");
    EXPECT_EQ(cfg.doc_path, std::string(kDefaultDoc));
    EXPECT_FALSE(cfg.has_client_secret);
    EXPECT_FALSE(cfg.has_otp);
}

TEST(T1Config, EnvPresenteSobrescreveDefaultDeUrlEDoc) {
    // arrange
    FakeEnv e;
    e.set(bids::t1::kEnvBirdIdBase, "https://api.birdid.com.br")
        .set(bids::t1::kEnvCessBase, "http://cess.local")
        .set(bids::t1::kEnvDoc, "/home/u/meu.pdf");

    // act
    T1Config cfg = load_config(e.lookup(), kDefaultDoc);

    // assert
    EXPECT_EQ(cfg.birdid_base, "https://api.birdid.com.br");
    EXPECT_EQ(cfg.cess_base, "http://cess.local");
    EXPECT_EQ(cfg.doc_path, "/home/u/meu.pdf");
}

TEST(T1Config, StringVaziaNaEnvContaComoAusente) {
    // arrange — BIDS_T1_PROVIDER setado para "" deve ser tratado como ausente
    // (o load nao "seta com nada"); idem para o secret.
    FakeEnv e;
    e.set(bids::t1::kEnvProvider, "").set(bids::t1::kEnvClientSecret, "");

    // act
    T1Config cfg = load_config(e.lookup(), kDefaultDoc);

    // assert
    EXPECT_TRUE(cfg.provider.empty());
    EXPECT_FALSE(cfg.has_client_secret) << "secret vazio nao pode contar como presente";
}

TEST(T1Config, NaoGuardaValorDeSegredoNaConfig) {
    // arrange — secret/otp presentes com valores conhecidos.
    FakeEnv e = valid_env();

    // act
    T1Config cfg = load_config(e.lookup(), kDefaultDoc);

    // assert — a struct so carrega o BOOL de presenca; o VALOR do segredo nunca
    // aparece em nenhum campo (ADR-006). Varre todos os campos de string.
    EXPECT_TRUE(cfg.has_client_secret);
    EXPECT_TRUE(cfg.has_otp);
    for (const std::string* field :
         {&cfg.client_id, &cfg.username, &cfg.provider, &cfg.birdid_base,
          &cfg.cess_base, &cfg.cess_cainfo, &cfg.doc_path, &cfg.out_dir}) {
        EXPECT_THAT(*field, Not(HasSubstr("s3cr3t-do-app")));
        EXPECT_THAT(*field, Not(HasSubstr("123456")));
    }
}

// ===========================================================================
// validate_preconditions — happy path
// ===========================================================================

TEST(T1Precondition, TudoPresenteELegivelEhOk) {
    // arrange
    T1Config cfg = load_config(valid_env().lookup(), kDefaultDoc);

    // act
    PreconditionReport r = validate_preconditions(cfg, kAllReadable);

    // assert
    EXPECT_TRUE(r.ok);
    EXPECT_TRUE(r.missing.empty());
    EXPECT_FALSE(r.otp_from_stdin) << "OTP veio por env; nao deve pedir no stdin";
}

TEST(T1Precondition, OtpAusenteNaoEhFaltaMasSinalizaStdin) {
    // arrange — tudo valido, exceto o OTP (efemero — pode vir do stdin).
    FakeEnv e = valid_env();
    // remove o OTP recriando o env sem ele:
    FakeEnv sem_otp;
    sem_otp.set(bids::t1::kEnvClientId, "app-homolog-123")
        .set(bids::t1::kEnvClientSecret, "s3cr3t-do-app")
        .set(bids::t1::kEnvUsername, "00000000191")
        .set(bids::t1::kEnvCessCaInfo, "/etc/ssl/cess-homolog-ca.pem")
        .set(bids::t1::kEnvDoc, "/tmp/contrato.pdf");
    T1Config cfg = load_config(sem_otp.lookup(), kDefaultDoc);

    // act
    PreconditionReport r = validate_preconditions(cfg, kAllReadable);

    // assert — ainda ok (OTP nao e obrigatorio por env), mas vai pedir no stdin.
    EXPECT_TRUE(r.ok);
    EXPECT_TRUE(r.missing.empty());
    EXPECT_TRUE(r.otp_from_stdin);
}

// ===========================================================================
// validate_preconditions — cada obrigatorio ausente
// ===========================================================================

TEST(T1Precondition, ClientIdAusenteEntraEmMissing) {
    // arrange
    FakeEnv e = valid_env();
    FakeEnv sem_id;  // tudo menos client_id
    sem_id.set(bids::t1::kEnvClientSecret, "s3cr3t-do-app")
        .set(bids::t1::kEnvUsername, "00000000191")
        .set(bids::t1::kEnvCessCaInfo, "/etc/ssl/ca.pem")
        .set(bids::t1::kEnvDoc, "/tmp/c.pdf")
        .set(bids::t1::kEnvOtp, "123456");
    T1Config cfg = load_config(sem_id.lookup(), kDefaultDoc);

    // act
    PreconditionReport r = validate_preconditions(cfg, kAllReadable);

    // assert
    EXPECT_FALSE(r.ok);
    ASSERT_EQ(r.missing.size(), 1u);
    EXPECT_THAT(r.missing[0], HasSubstr("BIDS_T1_CLIENT_ID"));
}

TEST(T1Precondition, ClientSecretAusenteEntraEmMissingSemVazarValor) {
    // arrange
    FakeEnv sem_secret;
    sem_secret.set(bids::t1::kEnvClientId, "app-homolog-123")
        .set(bids::t1::kEnvUsername, "00000000191")
        .set(bids::t1::kEnvCessCaInfo, "/etc/ssl/ca.pem")
        .set(bids::t1::kEnvDoc, "/tmp/c.pdf")
        .set(bids::t1::kEnvOtp, "123456");
    T1Config cfg = load_config(sem_secret.lookup(), kDefaultDoc);

    // act
    PreconditionReport r = validate_preconditions(cfg, kAllReadable);

    // assert — cita o NOME da env, nunca um valor.
    EXPECT_FALSE(r.ok);
    ASSERT_EQ(r.missing.size(), 1u);
    EXPECT_THAT(r.missing[0], HasSubstr("BIDS_T1_CLIENT_SECRET"));
}

TEST(T1Precondition, UsernameAusenteEntraEmMissing) {
    // arrange
    FakeEnv sem_user;
    sem_user.set(bids::t1::kEnvClientId, "app-homolog-123")
        .set(bids::t1::kEnvClientSecret, "s3cr3t-do-app")
        .set(bids::t1::kEnvCessCaInfo, "/etc/ssl/ca.pem")
        .set(bids::t1::kEnvDoc, "/tmp/c.pdf")
        .set(bids::t1::kEnvOtp, "123456");
    T1Config cfg = load_config(sem_user.lookup(), kDefaultDoc);

    // act
    PreconditionReport r = validate_preconditions(cfg, kAllReadable);

    // assert
    EXPECT_FALSE(r.ok);
    ASSERT_EQ(r.missing.size(), 1u);
    EXPECT_THAT(r.missing[0], HasSubstr("BIDS_T1_USERNAME"));
}

TEST(T1Precondition, CainfoAusenteEntraEmMissing) {
    // arrange
    FakeEnv sem_ca;
    sem_ca.set(bids::t1::kEnvClientId, "app-homolog-123")
        .set(bids::t1::kEnvClientSecret, "s3cr3t-do-app")
        .set(bids::t1::kEnvUsername, "00000000191")
        .set(bids::t1::kEnvDoc, "/tmp/c.pdf")
        .set(bids::t1::kEnvOtp, "123456");
    T1Config cfg = load_config(sem_ca.lookup(), kDefaultDoc);

    // act
    PreconditionReport r = validate_preconditions(cfg, kAllReadable);

    // assert — mesmo "tudo legivel", a env do CAINFO nao foi setada.
    EXPECT_FALSE(r.ok);
    ASSERT_EQ(r.missing.size(), 1u);
    EXPECT_THAT(r.missing[0], HasSubstr("BIDS_CESS_CAINFO"));
}

TEST(T1Precondition, CainfoPresentePoremIlegivelEntraEmMissing) {
    // arrange — todas as envs setadas, mas o predicado diz que NADA abre.
    T1Config cfg = load_config(valid_env().lookup(), kDefaultDoc);

    // act
    PreconditionReport r = validate_preconditions(cfg, kNoneReadable);

    // assert — CAINFO e doc ilegiveis: ambos entram em missing.
    EXPECT_FALSE(r.ok);
    ASSERT_EQ(r.missing.size(), 2u);
    EXPECT_THAT(r.missing[0], HasSubstr("BIDS_CESS_CAINFO"));
    EXPECT_THAT(r.missing[0], HasSubstr("nao abre"));
    EXPECT_THAT(r.missing[1], HasSubstr("BIDS_T1_DOC"));
}

TEST(T1Precondition, DocIlegivelCitaOCaminhoNaMensagem) {
    // arrange — so o doc nao abre (CAINFO abre).
    T1Config cfg = load_config(valid_env().lookup(), kDefaultDoc);
    const std::string ca = cfg.cess_cainfo;
    bids::t1::FileReadable only_ca = [ca](std::string_view p) {
        return std::string(p) == ca;  // so o CAINFO abre; o doc nao
    };

    // act
    PreconditionReport r = validate_preconditions(cfg, only_ca);

    // assert — uma falta (o doc), citando o caminho para diagnostico.
    EXPECT_FALSE(r.ok);
    ASSERT_EQ(r.missing.size(), 1u);
    EXPECT_THAT(r.missing[0], HasSubstr("BIDS_T1_DOC"));
    EXPECT_THAT(r.missing[0], HasSubstr("/tmp/contrato.pdf"));
}

TEST(T1Precondition, MultiplasFaltasListadasJuntas) {
    // arrange — environment quase vazio: faltam varios obrigatorios de uma vez.
    FakeEnv e;  // nada setado
    T1Config cfg = load_config(e.lookup(), kDefaultDoc);  // doc cai no default

    // act — o default do doc existe como caminho, mas nada abre.
    PreconditionReport r = validate_preconditions(cfg, kNoneReadable);

    // assert — client_id, client_secret, username, cainfo, doc => 5 faltas.
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.missing.size(), 5u);
    EXPECT_TRUE(r.otp_from_stdin);  // OTP tambem ausente, mas nao conta como falta
}

}  // namespace
