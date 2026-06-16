// SPDX-License-Identifier: AGPL-3.0-or-later
//
// T1 — Harness de INTEGRACAO ponta-a-ponta contra a HOMOLOGACAO (sem mocks).
//
// Roda o fluxo de assinatura REAL contra os servidores de homologacao:
//   Bird-ID  -> https://apihom.birdid.com.br   (auth + sign_hash)
//   CESS     -> https://cess.lab.vaultid.com.br (prepara, junta, baixa, valida)
// Wira os MESMOS componentes concretos do src/main.cpp (CurlHttpClient
// compartilhado -> BirdIdGateway + CessGateway), executa os 9 passos do fluxo e
// reporta PASSO A PASSO onde passa/falha (status HTTP/erro SEMPRE sanitizado).
// E isto que valida o CONTRATO real (anomalia CESS 201, polling do prepared_hash,
// header de auth VCSchema, juncao, download) — coisas que mock nenhum confirma.
//
// --- GATING (por que NAO roda no ctest hermetico) --------------------------
// Toca a rede + a VaultID + usa credenciais vivas. Defesa dupla, igual ao
// bird_id_tls_it (Q5d):
//   1. Label CTest "homolog" (ver tests/CMakeLists.txt) — o hermetico usa
//      `ctest -LE network -LE homolog`; este alvo so roda em `ctest -L homolog`.
//   2. Guard de runtime BIDS_T1_IT=1 — sem ele, GTEST_SKIP() ANTES de tocar a
//      rede (rodar o alvo sem a env / offline PULA, nao quebra).
// Alem disso, valida as PRE-CONDICOES (env + CAINFO legivel) e PULA com
// mensagem clara se faltar credencial — o operador (lider) roda via
// scripts/run_t1.sh, que injeta BIDS_T1_IT=1 e documenta cada env var.
//
// ADR-006: TLS sempre verificado (VERIFYPEER=1/VERIFYHOST=2 no CurlHttpClient,
// sem toggle). BIDS_CESS_CAINFO so TROCA a ancora de confianca para a CA interna
// do laboratorio (set_ca_info), NUNCA desliga a verificacao. Segredos
// (client_secret/otp/access_token/raw_signature/PEM) so trafegam em SecureString
// e NUNCA sao impressos — toda linha de status passa pelo Redactor.

#include "t1_config.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

#include <gtest/gtest.h>

#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_cess_gateway.h"
#include "platform/bird_id_gateway.h"
#include "platform/cess_gateway.h"
#include "platform/http_client.h"
#include "platform/logger.h"
#include "platform/redactor.h"
#include "shared/secure_string.h"

// Leitura do OTP sem eco (efemero). POSIX (alvo Linux/Fedora). Degrada para
// leitura comum se nao for um TTY (ex.: pipe). <strings.h> declara explicit_bzero
// (glibc) usado para zerar copias em claro de segredo (ADR-006).
#include <strings.h>
#include <termios.h>
#include <unistd.h>

namespace {

using bids::core::ApiError;
using bids::core::CessError;
using bids::core::CreateTransactionRequest;
using bids::core::DocumentType;
using bids::core::JoinSignatureRequest;
using bids::core::PwdAuthorizeRequest;
using bids::core::SignatureSettings;
using bids::core::SignaturePart;
using bids::core::SignHashRequest;
using bids::core::TransactionStatus;
using bids::core::ValidationType;
using bids::platform::BirdIdGateway;
using bids::platform::CessGateway;
using bids::platform::CurlHttpClient;
using bids::platform::Redactor;
using bids::shared::SecureString;

// --- env / arquivo: adaptadores REAIS (o teste de config injeta falsos) -----

std::optional<std::string> real_env(std::string_view key) {
    const char* v = std::getenv(std::string(key).c_str());
    if (v == nullptr) {
        return std::nullopt;
    }
    std::string s{v};
    if (s.empty()) {
        return std::nullopt;  // vazia == ausente (contrato de t1_config.h)
    }
    return s;
}

bool real_file_readable(std::string_view path) {
    std::error_code ec;
    const std::filesystem::path p{std::string(path)};
    if (!std::filesystem::is_regular_file(p, ec) || ec) {
        return false;
    }
    std::ifstream in(p, std::ios::binary);
    return static_cast<bool>(in);
}

// true se o IT de homologacao esta habilitado (run_t1.sh seta BIDS_T1_IT=1).
[[nodiscard]] bool homolog_it_enabled() {
    auto v = real_env(bids::t1::kEnvGate);
    return v.has_value() && *v == "1";
}

// --- impressao de status passo a passo (SEMPRE sanitizada) -------------------
//
// Numeramos os passos do fluxo (1..9). ok() e fail() escrevem em stdout (o `-V`
// do ctest captura). fail() passa o detalhe pelo Redactor antes de imprimir —
// nenhuma string crua de erro/corpo vaza segredo (ADR-006). Apos imprimir, o
// teste ainda faz ASSERT para o gtest registrar a falha.

void step_ok(int n, std::string_view name, std::string_view detail = {}) {
    std::cout << "  [PASSO " << n << "] OK   " << name;
    if (!detail.empty()) {
        std::cout << " — " << Redactor::sanitize(detail);
    }
    std::cout << "\n" << std::flush;
}

void step_fail(int n, std::string_view name, std::string_view detail) {
    std::cout << "  [PASSO " << n << "] FALHA " << name << " — "
              << Redactor::sanitize(detail) << "\n"
              << std::flush;
}

// Monta um resumo sanitizado de ApiError/CessError para a linha de status.
std::string api_err(const ApiError& e) {
    return "status=" + std::to_string(e.status_code) + " msg=" + e.message;
}
std::string cess_err(const CessError& e) {
    return "status=" + std::to_string(e.status_code) + " msg=" + e.message;
}

// Le o OTP do stdin SEM eco (efemero — nunca persistido; ADR-006). Se stdin nao
// for TTY, cai para leitura comum (com aviso). Devolve SecureString.
SecureString read_otp_from_stdin() {
    std::cout << "\n  >> Digite o OTP do Bird-ID (gere agora no app; nao sera "
                 "exibido): "
              << std::flush;

    std::string line;
    const bool is_tty = ::isatty(STDIN_FILENO) != 0;
    termios old_t{};
    bool restored = true;
    if (is_tty && ::tcgetattr(STDIN_FILENO, &old_t) == 0) {
        termios no_echo = old_t;
        no_echo.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        restored = (::tcsetattr(STDIN_FILENO, TCSANOW, &no_echo) != 0);
    }
    std::getline(std::cin, line);
    if (is_tty && !restored) {
        ::tcsetattr(STDIN_FILENO, TCSANOW, &old_t);
    }
    std::cout << "\n" << std::flush;

    // trim de \r/\n/espaços nas bordas (cola de terminal costuma deixar \r).
    auto not_space = [](unsigned char c) {
        return c != '\r' && c != '\n' && c != ' ' && c != '\t';
    };
    std::size_t b = 0;
    std::size_t e = line.size();
    while (b < e && !not_space(static_cast<unsigned char>(line[b]))) ++b;
    while (e > b && !not_space(static_cast<unsigned char>(line[e - 1]))) --e;
    std::string trimmed = line.substr(b, e - b);

    SecureString otp{trimmed};
    // zera a copia intermediaria em claro (defense-in-depth — ADR-006).
    if (!trimmed.empty()) {
        ::explicit_bzero(trimmed.data(), trimmed.size());
    }
    if (!line.empty()) {
        ::explicit_bzero(line.data(), line.size());
    }
    return otp;
}

// ===========================================================================
// O HARNESS: 1 teste = 1 fluxo completo, com 9 passos reportados.
// ===========================================================================

TEST(T1Homolog, FluxoCompletoDeAssinaturaPontaAPonta) {
    // --- GATE: pula ANTES de tocar a rede se BIDS_T1_IT != 1 ---------------
    if (!homolog_it_enabled()) {
        GTEST_SKIP() << "IT de homologacao desabilitado. Rode via "
                        "scripts/run_t1.sh (seta BIDS_T1_IT=1) num ambiente com "
                        "acesso a apihom.birdid.com.br + cess.lab.vaultid.com.br.";
    }

    // --- PRE-CONDICOES: o que falta? (sem vazar valor) ---------------------
    const std::filesystem::path default_doc =
        std::filesystem::path(BIDS_FIXTURES_DIR) /
        std::string(bids::t1::kDefaultDocBasename);
    bids::t1::T1Config cfg =
        bids::t1::load_config(real_env, default_doc.string());
    bids::t1::PreconditionReport pre =
        bids::t1::validate_preconditions(cfg, real_file_readable);

    if (!pre.ok) {
        std::string msg =
            "Pre-condicoes ausentes para o T1 (defina as env vars / use "
            "scripts/run_t1.sh):\n";
        for (const auto& m : pre.missing) {
            msg += "    - " + m + "\n";
        }
        GTEST_SKIP() << msg;
    }

    std::cout << "\n=== T1 — Fluxo de assinatura em HOMOLOGACAO ===\n"
              << "  Bird-ID base : " << cfg.birdid_base << "\n"
              << "  CESS base    : " << cfg.cess_base << "\n"
              << "  CA (CESS)    : " << cfg.cess_cainfo << "\n"
              << "  Documento    : " << cfg.doc_path << "\n"
              << "  (segredos nao sao exibidos — ADR-006)\n"
              << std::flush;

    // --- WIRING dos componentes REAIS (espelha src/main.cpp) ---------------
    // ILogger: console com sanitizacao (ConsoleLogger ja passa pelo Redactor).
    auto logger = std::make_unique<bids::platform::ConsoleLogger>();

    // Transporte unico compartilhado por Bird-ID e CESS (mesmo handle libcurl).
    auto http = std::make_shared<CurlHttpClient>();
    // ADR-006: TLS verificado SEMPRE. set_ca_info NAO desliga verificacao —
    // apenas aponta a CA interna do CESS homolog (a do badssl/Bird-ID publica
    // vem do bundle do SO; o curl tenta a CA configurada + as do sistema).
    http->set_ca_info(cfg.cess_cainfo);

    // store=nullptr: o harness NAO persiste a sessao no keyring real do usuario
    // (efeito colateral surpreendente num teste). pwd_authorize so devolve o
    // token na resposta (suportado pelo BirdIdGateway). A persistencia e
    // responsabilidade do SignOrchestrator no app, coberta pelos unit tests.
    BirdIdGateway bird(http, /*store=*/nullptr, logger.get(), cfg.birdid_base);
    CessGateway cess(http, logger.get(), cfg.cess_base);

    // ======================================================================
    // PASSO 1 — user-discovery (OPCIONAL): so se o provider nao veio por env.
    // ======================================================================
    if (cfg.provider.empty()) {
        // S18a: user-discovery exige client_id + client_secret no body. O secret
        // vem de env (mesma fonte do PASSO 2); vira SecureString local e é zerado
        // ao sair do escopo (ADR-006).
        SecureString disc_secret;
        if (auto s = real_env(bids::t1::kEnvClientSecret); s.has_value()) {
            disc_secret = SecureString{*s};
            if (!s->empty()) ::explicit_bzero(s->data(), s->size());
        }
        auto disc =
            bird.user_discovery(cfg.username, cfg.client_id, disc_secret);
        if (disc.has_value() && !disc->slots.empty()) {
            cfg.provider = disc->slots.front().slot_alias;
            step_ok(1, "user-discovery",
                    "provider resolvido=" + cfg.provider +
                        " (slots=" + std::to_string(disc->slots.size()) + ")");
        } else if (disc.has_value()) {
            step_ok(1, "user-discovery", "sem slots; segue sem provider");
        } else {
            // Nao-fatal: o pwd_authorize pode funcionar sem provider explicito.
            step_fail(1, "user-discovery (nao-fatal)", api_err(disc.error()));
        }
    } else {
        step_ok(1, "user-discovery", "pulado (provider veio por env)");
    }

    // ======================================================================
    // PASSO 2 — pwd_authorize (scope signature_session) -> access_token.
    // O OTP vem de env ou do stdin (efemero). client_secret de env.
    // ======================================================================
    SecureString access_token;
    std::string authorization;  // header "VCSchema ..." p/ o CESS (de A2)
    {
        // client_secret: a pre-condicao ja garantiu presenca; ainda assim
        // checamos explicitamente (defensivo; o analisador nao ve o invariante).
        auto secret_env = real_env(bids::t1::kEnvClientSecret);
        if (!secret_env.has_value()) {
            FAIL() << "BIDS_T1_CLIENT_SECRET sumiu apos a pre-condicao (race?).";
            return;
        }

        // OTP: do stdin (efemero) quando nao veio por env; senao, da env.
        SecureString otp;
        if (pre.otp_from_stdin) {
            otp = read_otp_from_stdin();
        } else {
            auto otp_env = real_env(bids::t1::kEnvOtp);
            if (!otp_env.has_value()) {
                FAIL() << "BIDS_T1_OTP esperado por env mas ausente (race?).";
                return;
            }
            otp = SecureString{*otp_env};
        }

        PwdAuthorizeRequest req;
        req.client_id = cfg.client_id;
        req.client_secret = SecureString{*secret_env};
        req.cpf = cfg.username;
        req.otp = std::move(otp);
        req.scope = "signature_session";  // ADR-008: sessao reutilizavel
        req.provider = cfg.provider;

        // Zera a copia em claro do secret vinda do environment (defense-in-depth
        // — ADR-006); a copia "viva" agora so existe dentro do SecureString.
        if (!secret_env->empty()) {
            ::explicit_bzero(secret_env->data(), secret_env->size());
        }

        auto auth = bird.pwd_authorize(req);
        if (!auth.has_value()) {
            step_fail(2, "pwd_authorize", api_err(auth.error()));
            FAIL() << "pwd_authorize falhou (ver linha de PASSO 2 sanitizada). "
                      "Sem sessao nao da para seguir o fluxo.";
            return;
        }
        access_token = std::move(auth->access_token);
        authorization = std::move(auth->authorization);
        step_ok(2, "pwd_authorize",
                "sessao aberta; expires_in=" +
                    std::to_string(auth->expires_in) +
                    "s provider=" + auth->provider +
                    " authorization_presente=" +
                    (authorization.empty() ? "nao" : "sim"));
    }

    // Credencial da sessao para as chamadas CESS (S13): usa o header VCSchema
    // pronto quando presente, senao cai no Bearer <token>. Um clone do token
    // (move-only) iria zerar o original; em vez disso passamos uma copia
    // efemera do conteudo (o CESS guarda internamente em SecureString).
    cess.set_session_auth(SecureString{access_token.view()}, authorization);

    // ======================================================================
    // PASSO 3 — C1 create_transaction (PAdES AD-RB; ADR-013). tcn de saida.
    // ======================================================================
    std::string tcn;
    std::string certificate_alias;  // pode vir vazio do CESS; o sign usa o que vier
    {
        CreateTransactionRequest req;
        // PDF -> PDFSignature (ADR-013). O doc default e PDF; se o operador
        // trocar por nao-PDF, o tipo correto seria CMS — mas o T1 usa PDF.
        req.type = DocumentType::PdfSignature;
        req.policy = "AD_RB";       // ADR-013 (default do Back)
        req.hash_algorithm = "SHA256";
        // Assinatura visivel padrao (center-bottom — o CESS posiciona). Mantemos
        // simples: rubrica visivel na pagina 1. O alias do certificado normalmente
        // e resolvido por certificate-discovery; aqui deixamos o CESS usar o
        // default da sessao (campo vazio e aceito quando ha 1 certificado).
        SignatureSettings ss;
        ss.visible = true;
        ss.sign_page = 1;
        ss.reason = "Teste de integracao T1 (homologacao)";
        req.signature_settings = ss;

        auto tx = cess.create_transaction(req);
        if (!tx.has_value()) {
            step_fail(3, "C1 create_transaction", cess_err(tx.error()));
            FAIL() << "create_transaction falhou (ver PASSO 3).";
            return;
        }
        tcn = tx->tcn;
        certificate_alias = tx->certificate_alias;
        step_ok(3, "C1 create_transaction",
                "tcn=" + tcn + " alias=" + certificate_alias);
    }

    // ======================================================================
    // PASSO 4 — C2 upload_document (multipart). Sobe o PDF a assinar.
    // ======================================================================
    {
        auto up = cess.upload_document(tcn, cfg.doc_path, "default");
        if (!up.has_value()) {
            step_fail(4, "C2 upload_document", cess_err(up.error()));
            FAIL() << "upload_document falhou (ver PASSO 4).";
            return;
        }
        step_ok(4, "C2 upload_document",
                std::string("eot=") + (up->eot ? "true" : "false") +
                    " mode=" + up->executed_mode);
    }

    // ======================================================================
    // PASSO 5 — C3 get_transaction com POLLING do prepared_hash.
    // VALIDACAO DE CONTRATO: o CESS pode responder 201 no GET (anomalia) e o
    // documento pode voltar PENDING (modo async) ate o hash ficar pronto.
    // Fazemos um polling simples com backoff curto, limitado por deadline.
    // ======================================================================
    std::string prepared_hash;
    int doc_id = 0;
    std::string original_file_name;
    {
        using clock = std::chrono::steady_clock;
        const auto deadline = clock::now() + std::chrono::seconds(60);
        int attempt = 0;
        std::optional<CessError> last_err;

        while (clock::now() < deadline) {
            ++attempt;
            auto st = cess.get_transaction(tcn);
            if (!st.has_value()) {
                last_err = st.error();
                // Erro de transporte/HTTP: ainda tenta de novo dentro do prazo.
                std::this_thread::sleep_for(std::chrono::milliseconds(750));
                continue;
            }
            // Procura o primeiro documento com prepared_hash nao-vazio.
            const TransactionStatus& ts = *st;
            for (const auto& d : ts.documents) {
                if (!d.prepared_hash.empty()) {
                    prepared_hash = d.prepared_hash;
                    doc_id = d.id;
                    original_file_name = d.original_file_name;
                    break;
                }
            }
            if (!prepared_hash.empty()) {
                step_ok(5, "C3 get_transaction (prepared_hash)",
                        "tentativa=" + std::to_string(attempt) +
                            " doc_id=" + std::to_string(doc_id) +
                            " hash_len=" +
                            std::to_string(prepared_hash.size()) +
                            " arquivo=" + original_file_name);
                break;
            }
            // Sem hash ainda (PENDING). Aguarda e tenta de novo.
            std::this_thread::sleep_for(std::chrono::milliseconds(750));
        }

        if (prepared_hash.empty()) {
            const std::string detail =
                last_err.has_value()
                    ? cess_err(*last_err)
                    : "documento nunca apresentou prepared_hash dentro de 60s";
            step_fail(5, "C3 get_transaction (prepared_hash)", detail);
            FAIL() << "prepared_hash nao obtido (ver PASSO 5).";
            return;
        }
    }

    // ======================================================================
    // PASSO 6 — C4 sign_hash no Bird-ID. Assina o prepared_hash -> raw_signature.
    // signature_format = CMS (detached, necessario para o join no CESS).
    // ======================================================================
    SecureString raw_signature;
    {
        SignHashRequest req;
        req.access_token = SecureString{access_token.view()};
        req.certificate_alias = certificate_alias;  // o que o CESS ecoou
        req.hash = prepared_hash;
        req.signature_format = "CMS";

        auto sig = bird.sign_hash(req);
        if (!sig.has_value()) {
            step_fail(6, "C4 sign_hash (Bird-ID)", api_err(sig.error()));
            FAIL() << "sign_hash falhou (ver PASSO 6).";
            return;
        }
        raw_signature = std::move(sig->raw_signature);
        if (certificate_alias.empty()) {
            certificate_alias = sig->certificate_alias;  // Bird-ID pode resolver
        }
        step_ok(6, "C4 sign_hash (Bird-ID)",
                "raw_signature obtida (len=" +
                    std::to_string(raw_signature.size()) +
                    ") alias=" + sig->certificate_alias);
    }

    // ======================================================================
    // PASSO 7 — C5 join_signature no CESS. Junta a raw_signature ao documento.
    // ======================================================================
    {
        JoinSignatureRequest req;
        SignaturePart part{doc_id};
        part.raw_signature = SecureString{raw_signature.view()};
        req.parts.push_back(std::move(part));
        // certificates: a cadeia PEM normalmente vem de certificate-discovery /
        // do include_chain no sign_hash. Quando vazia, alguns fluxos do CESS
        // resolvem pela sessao. Deixamos vazio e validamos o comportamento real.

        auto joined = cess.join_signature(tcn, req);
        if (!joined.has_value()) {
            step_fail(7, "C5 join_signature", cess_err(joined.error()));
            FAIL() << "join_signature falhou (ver PASSO 7). Se exigir a cadeia "
                      "PEM, capturar via certificate-discovery e preencher "
                      "JoinSignatureRequest.certificates.";
            return;
        }
        // Confirma SIGNED no documento alvo, se o CESS reportar.
        std::string status_doc;
        for (const auto& d : joined->documents) {
            if (d.id == doc_id) {
                status_doc = d.status;
            }
        }
        step_ok(7, "C5 join_signature",
                "status_doc=" + (status_doc.empty() ? "(n/d)" : status_doc));
    }

    // ======================================================================
    // PASSO 8 — C6 download_document. Baixa o assinado para uma pasta temp/out.
    // ======================================================================
    std::filesystem::path out_dir;
    std::filesystem::path saved;
    {
        std::error_code ec;
        if (!cfg.out_dir.empty()) {
            out_dir = cfg.out_dir;
        } else {
            out_dir = std::filesystem::temp_directory_path(ec) / "bids_t1_out";
        }
        std::filesystem::create_directories(out_dir, ec);

        const std::string filename =
            original_file_name.empty() ? "t1_signed.pdf" : original_file_name;

        auto dl = cess.download_document(tcn, doc_id, out_dir.string(), filename);
        if (!dl.has_value()) {
            step_fail(8, "C6 download_document", cess_err(dl.error()));
            FAIL() << "download_document falhou (ver PASSO 8).";
            return;
        }
        saved = out_dir / filename;
        std::error_code sec;
        const auto sz = std::filesystem::file_size(saved, sec);
        step_ok(8, "C6 download_document",
                "salvo em=" + saved.string() +
                    " bytes=" + (sec ? std::string("?") : std::to_string(sz)));

        ASSERT_TRUE(std::filesystem::exists(saved))
            << "download relatou sucesso mas o arquivo nao existe: "
            << saved.string();
    }

    // ======================================================================
    // PASSO 9 — C7 validate_signature (OPCIONAL). Valida o PDF assinado no CESS.
    // PAdES e attached (assinatura integrada ao PDF) -> detached=false, sem doc.
    // O resultado nao bloqueia o T1 (a validacao oficial e do ITI), mas e um
    // forte indicador de que o fluxo produziu uma assinatura integra.
    // ======================================================================
    {
        auto val = cess.validate_signature(ValidationType::Cms, saved.string(),
                                           /*detached=*/false);
        if (!val.has_value()) {
            // Nao-fatal: o endpoint pode recusar PAdES como "CMS" — reportamos.
            step_fail(9, "C7 validate_signature (nao-fatal)",
                      cess_err(val.error()));
        } else {
            step_ok(9, "C7 validate_signature",
                    std::string("overall=") +
                        (val->overall_status ? "VALIDO" : "invalido") +
                        " signature=" + (val->signature.status ? "ok" : "x") +
                        " date=" + (val->date.status ? "ok" : "x") +
                        " crl=" + (val->crl.status ? "ok" : "x") +
                        " trust=" + (val->trust.status ? "ok" : "x"));
        }
    }

    std::cout << "\n=== T1 CONCLUIDO ===\n"
              << "  Documento assinado: " << saved.string() << "\n"
              << "  (revise a validade oficial no validador do ITI)\n"
              << std::flush;

    SUCCEED() << "Fluxo de assinatura ponta-a-ponta concluido em homologacao. "
                 "Documento assinado salvo em: "
              << saved.string();
}

}  // namespace
