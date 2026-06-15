// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// T1 — Config e pre-condicoes do harness de integracao em HOMOLOGACAO.
//
// Logica PURA (sem rede, sem segredo embutido, sem gtkmm) do harness T1 que
// roda o fluxo de assinatura ponta-a-ponta contra os servidores REAIS de
// homologacao (Bird-ID `apihom.birdid.com.br` + CESS `cess.lab.vaultid.com.br`).
// O corpo de REDE vive em t1_integration_test.cpp (gated por label "homolog" +
// env BIDS_T1_IT); ESTE header so concentra:
//   1. os NOMES das env vars (single source of truth, documentados);
//   2. os DEFAULTS das URLs/doc (ADR-006: TLS sempre verificado — a CA do CESS
//      homolog entra por BIDS_CESS_CAINFO, NUNCA por desligar a verificacao);
//   3. a struct de config NAO-secreta (URLs/CPF/provider/caminhos) + os FLAGS
//      de quais segredos estao presentes (sem NUNCA guardar o valor do segredo);
//   4. a validacao de PRE-CONDICOES: o que falta para tocar a rede, com mensagem
//      acionavel e SEM vazar valor (ADR-006).
//
// Por que injetar o lookup de env e o "arquivo legivel?": para testar a logica
// em UNIDADE de forma HERMETICA (sem mexer no environment real do processo nem
// tocar o disco). Os testes passam lambdas falsas; o corpo de rede passa os
// adaptadores reais (std::getenv / std::filesystem). Isso e o mesmo padrao das
// funcoes puras do projeto (ui/sign_flow_ui_logic.h, ui/login_logic.h).
//
// SEGURANCA (ADR-006): este header NUNCA imprime/loga o valor de um segredo.
// `client_secret` e `otp` so existem como BOOL "presente?" aqui. O carregamento
// real para SecureString acontece no corpo de rede (efemero, fora deste header).

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace bids::t1 {

// ---------------------------------------------------------------------------
// 1) Nomes das env vars (single source of truth). Prefixo BIDS_T1_* para os
//    parametros do fluxo; BIDS_BIRDID_*/BIDS_CESS_* para o transporte. Mantidos
//    como constantes para o script (run_t1.sh) e o teste citarem identico.
// ---------------------------------------------------------------------------

// App Bird-ID de homologacao (credenciais da APLICACAO, nao do usuario).
inline constexpr std::string_view kEnvClientId = "BIDS_T1_CLIENT_ID";
inline constexpr std::string_view kEnvClientSecret = "BIDS_T1_CLIENT_SECRET";  // SEGREDO

// Identificacao do usuario + OTP efemero.
inline constexpr std::string_view kEnvUsername = "BIDS_T1_USERNAME";  // CPF(11)/CNPJ(14)
inline constexpr std::string_view kEnvOtp = "BIDS_T1_OTP";            // SEGREDO efemero; pode vir do stdin
inline constexpr std::string_view kEnvProvider = "BIDS_T1_PROVIDER";  // opcional (senao: user-discovery)

// Bases de servico (defaults = homologacao). Trocaveis para producao/lab.
inline constexpr std::string_view kEnvBirdIdBase = "BIDS_BIRDID_BASE";
inline constexpr std::string_view kEnvCessBase = "BIDS_CESS_BASE";

// CA da rede interna do CESS homolog (CURLOPT_CAINFO). NAO desliga verificacao
// (ADR-006): apenas TROCA a ancora de confianca para a CA interna do laboratorio.
inline constexpr std::string_view kEnvCessCaInfo = "BIDS_CESS_CAINFO";

// Documento a assinar (default = PDF minimo em tests/fixtures/t1_sample.pdf).
inline constexpr std::string_view kEnvDoc = "BIDS_T1_DOC";

// Pasta de destino do download assinado (opcional; default = diretorio temp).
inline constexpr std::string_view kEnvOutDir = "BIDS_T1_OUT_DIR";

// Guard de runtime (espelha o padrao do bird_id_tls_it / BIDS_TLS_IT). Sem ele,
// o teste de integracao faz GTEST_SKIP() ANTES de tocar a rede.
inline constexpr std::string_view kEnvGate = "BIDS_T1_IT";

// ---------------------------------------------------------------------------
// 2) Defaults.
// ---------------------------------------------------------------------------

inline constexpr std::string_view kDefaultBirdIdBase = "https://apihom.birdid.com.br";
inline constexpr std::string_view kDefaultCessBase = "https://cess.lab.vaultid.com.br";
// Caminho default do doc resolvido em compile-time (BIDS_FIXTURES_DIR aponta a
// tests/fixtures — ver tests/CMakeLists.txt). Mantemos so o basename aqui; o
// caller compoe com o diretorio das fixtures (DRY com fixture_loader.h).
inline constexpr std::string_view kDefaultDocBasename = "t1_sample.pdf";

// ---------------------------------------------------------------------------
// Adaptadores injetaveis (para teste hermetico). EnvLookup devolve nullopt
// quando a var nao existe E quando existe porem VAZIA (string vazia = ausente,
// para o operador nao "setar com nada" sem querer). FileReadable responde se o
// caminho aponta a um arquivo regular legivel.
// ---------------------------------------------------------------------------

using EnvLookup = std::function<std::optional<std::string>(std::string_view)>;
using FileReadable = std::function<bool(std::string_view)>;

// ---------------------------------------------------------------------------
// 3) Config NAO-secreta resolvida do environment. Os segredos (client_secret,
//    otp) NUNCA entram aqui — apenas os flags has_* dizem se estao presentes.
//    O carregamento real do segredo para SecureString fica no corpo de rede.
// ---------------------------------------------------------------------------

struct T1Config {
    // Nao-secretos (seguros para log apos sanitizacao; CPF e PII -> mascarar).
    std::string client_id;
    std::string username;  // CPF/CNPJ — PII; mascarar em qualquer saida
    std::string provider;  // opcional ("" => tentar user-discovery)

    std::string birdid_base{std::string(kDefaultBirdIdBase)};
    std::string cess_base{std::string(kDefaultCessBase)};
    std::string cess_cainfo;  // caminho do .pem da CA interna do CESS homolog
    std::string doc_path;     // caminho do documento a assinar
    std::string out_dir;      // destino do download ("" => temp do SO)

    // Presenca dos SEGREDOS (valor jamais guardado aqui — ADR-006).
    bool has_client_secret{false};
    bool has_otp{false};  // se false, o corpo de rede pede no stdin (efemero)
};

// Aplica os defaults e le o environment (via lookup injetavel) para a config
// NAO-secreta. `default_doc_path` e o caminho absoluto do PDF de fixture (o
// caller passa BIDS_FIXTURES_DIR/kDefaultDocBasename). NAO valida nada aqui —
// so resolve valores; a validacao e responsabilidade de validate_preconditions.
[[nodiscard]] inline T1Config load_config(const EnvLookup& env,
                                          std::string_view default_doc_path) {
    T1Config cfg;

    const auto get = [&](std::string_view key) -> std::string {
        auto v = env(key);
        return v.has_value() ? *v : std::string{};
    };

    cfg.client_id = get(kEnvClientId);
    cfg.username = get(kEnvUsername);
    cfg.provider = get(kEnvProvider);

    // URLs: default quando a env esta ausente/vazia.
    if (auto v = env(kEnvBirdIdBase); v.has_value()) {
        cfg.birdid_base = *v;
    }
    if (auto v = env(kEnvCessBase); v.has_value()) {
        cfg.cess_base = *v;
    }

    cfg.cess_cainfo = get(kEnvCessCaInfo);

    // Documento: env quando presente, senao o PDF de fixture default.
    if (auto v = env(kEnvDoc); v.has_value()) {
        cfg.doc_path = *v;
    } else {
        cfg.doc_path = std::string(default_doc_path);
    }

    cfg.out_dir = get(kEnvOutDir);

    // Segredos: SO a presenca (nunca o valor).
    cfg.has_client_secret = env(kEnvClientSecret).has_value();
    cfg.has_otp = env(kEnvOtp).has_value();

    return cfg;
}

// ---------------------------------------------------------------------------
// 4) Pre-condicoes: o que FALTA para tocar a rede. Mensagem acionavel, SEM
//    vazar valor (so cita o NOME da env / o caminho que nao abriu). `ok` so e
//    true quando nada falta. `otp_from_stdin` sinaliza que o OTP nao veio por
//    env e tera de ser pedido interativamente (NAO e erro — o OTP e efemero).
// ---------------------------------------------------------------------------

struct PreconditionReport {
    bool ok{false};
    std::vector<std::string> missing;  // lista de itens faltantes (acionavel)
    bool otp_from_stdin{false};        // true => pedir OTP no stdin (nao e erro)
};

// Valida que o minimo para rodar o fluxo real existe. OBRIGATORIOS:
//   - client_id, client_secret (app de homolog);
//   - username (CPF/CNPJ);
//   - cess_cainfo presente E legivel (TLS verificado contra a CA interna — ADR-006);
//   - doc_path presente E legivel (o arquivo a assinar).
// OPCIONAIS (nao entram em `missing`): provider (senao user-discovery), out_dir
// (senao temp), e o OTP — se ausente, `otp_from_stdin=true` (sera pedido na hora).
//
// `file_readable` e injetado: nos testes herméticos verificamos a logica sem
// tocar disco; no corpo de rede passamos o adaptador real (std::filesystem).
[[nodiscard]] inline PreconditionReport validate_preconditions(
    const T1Config& cfg, const FileReadable& file_readable) {
    PreconditionReport r;

    if (cfg.client_id.empty()) {
        r.missing.emplace_back(std::string(kEnvClientId) +
                               " (client_id do app Bird-ID homolog) ausente");
    }
    if (!cfg.has_client_secret) {
        r.missing.emplace_back(std::string(kEnvClientSecret) +
                               " (client_secret do app) ausente");
    }
    if (cfg.username.empty()) {
        r.missing.emplace_back(std::string(kEnvUsername) +
                               " (CPF/CNPJ do usuario) ausente");
    }

    // CAINFO: obrigatorio E precisa abrir. A verificacao TLS NUNCA e desligada
    // (ADR-006); sem a CA interna, o handshake com o CESS homolog falharia —
    // melhor falhar cedo com mensagem clara do que no meio do fluxo.
    if (cfg.cess_cainfo.empty()) {
        r.missing.emplace_back(
            std::string(kEnvCessCaInfo) +
            " (caminho do .pem da CA interna do CESS homolog) ausente");
    } else if (!file_readable(cfg.cess_cainfo)) {
        r.missing.emplace_back(std::string(kEnvCessCaInfo) +
                               " aponta a um arquivo que nao abre/nao existe");
    }

    // Documento a assinar: precisa existir e abrir.
    if (cfg.doc_path.empty()) {
        r.missing.emplace_back(std::string(kEnvDoc) +
                               " (documento a assinar) ausente e sem default");
    } else if (!file_readable(cfg.doc_path)) {
        r.missing.emplace_back(std::string(kEnvDoc) +
                               " aponta a um arquivo que nao abre/nao existe: " +
                               cfg.doc_path);
    }

    r.otp_from_stdin = !cfg.has_otp;  // sem env => pedir no stdin (nao e falta)
    r.ok = r.missing.empty();
    return r;
}

}  // namespace bids::t1
