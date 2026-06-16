// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// A3 — CessGateway (Foundation / ADR-001).
// Implementação concreta de ICessGateway sobre IHttpClient (CurlHttpClient).
// Base URL configurável: http://cess.local (prod) ou https://cess.lab.vaultid.com.br (homo).
//
// Autenticação (S13): o caller chama set_session_auth(token, authorization) após
// resolver a sessão (A2/pwd_authorize ou sessão reusada). A CessGateway monta o
// header de Authorization em auth_header(): usa o authorization PRONTO (VCSchema,
// de A2) quando presente, senão cai no Bearer <token>. set_access_token() segue
// disponível (define só o token; Bearer mode). VCSchema/Basic builders são helpers
// privados de fallback (vcschema_header() com formato VERIFICADO em S18a: base64 de
// "<provider>-<username>|<token>"); ainda sem call-site de producao.
//
// Pipeline CESS completo: revoke_session + create_transaction (C1) +
// upload_document (C2) + get_transaction (C3) + join_signature (C5) +
// download_document (C6). Sem stubs pendentes.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

#include "core/interfaces/i_cess_gateway.h"
#include "core/interfaces/i_http_client.h"  // IHttpClient, HttpResponse, HttpError
#include "platform/logger.h"
#include "shared/secure_string.h"

namespace bids::platform {

class CessGateway : public bids::core::ICessGateway {
public:
    // Teto default de tamanho de upload (C2/S5 — defense-in-depth anti-DoS).
    // 50 MiB: folga confortável para PDFs médicos/contratos, inclusive
    // escaneados com imagens, barrando arquivos claramente anômalos antes de
    // gastar conexão/banda. É POLÍTICA DE PRODUTO (configurável por construtor);
    // valor a confirmar com o líder supremo (ver relatório, DECISÃO/ACHADO).
    static constexpr std::uint64_t kDefaultMaxUploadBytes =
        50ULL * 1024ULL * 1024ULL;

    explicit CessGateway(
        std::shared_ptr<bids::core::IHttpClient> http,
        bids::platform::ILogger* logger,
        std::string base_url = "http://cess.local",
        std::uint64_t max_upload_bytes = kDefaultMaxUploadBytes
    );
    ~CessGateway() override = default;

    CessGateway(const CessGateway&) = delete;
    CessGateway& operator=(const CessGateway&) = delete;

    // Auth: define o access_token para chamadas subsequentes (Bearer mode).
    // Deve ser chamado após login bem-sucedido (A2). Move-friendly.
    void set_access_token(bids::shared::SecureString token);
    void clear_access_token();  // logout — zera o token E o authorization em memória

    // S13 — define a credencial da sessão para C1–C6 (ver ICessGateway). Guarda o
    // token (Bearer fallback) e o authorization PRONTO ("VCSchema <b64>"/"Bearer
    // <tok>"). Quando authorization é não-vazio, o header de auth o usa tal qual;
    // senão cai no Bearer <token>. authorization embute base64(username|token) → é
    // SEGREDO (ADR-006): nunca logado.
    void set_session_auth(bids::shared::SecureString token,
                          std::string authorization) override;

    // Teto de tamanho de upload efetivamente em uso (bytes). Diagnóstico/teste.
    [[nodiscard]] std::uint64_t max_upload_bytes() const noexcept {
        return max_upload_bytes_;
    }

    // ---- ICessGateway -------------------------------------------------------

    // POST /revoke — logout. stop: cancelamento cooperativo (ADR-004/S15).
    [[nodiscard]] std::expected<void, bids::core::CessError>
    revoke_session(const bids::shared::SecureString& access_token,
                   std::stop_token stop = {}) override;

    // POST /validator-service (C7) — valida assinatura (multipart: type + arquivos).
    [[nodiscard]] std::expected<bids::core::ValidationResult, bids::core::CessError>
    validate_signature(bids::core::ValidationType type,
                       std::string_view signature_path,
                       bool detached,
                       std::optional<std::string_view> document_path = std::nullopt,
                       std::stop_token stop = {}) override;

    // POST /signature-service (C1) — cria a transação.
    [[nodiscard]] std::expected<bids::core::CreateTransactionResponse, bids::core::CessError>
    create_transaction(const bids::core::CreateTransactionRequest& request,
                       std::stop_token stop = {}) override;

    // POST /file-transfer/<tcn>/eot/<sig_id> (C2) — upload multipart.
    [[nodiscard]] std::expected<bids::core::UploadResult, bids::core::CessError>
    upload_document(std::string_view tcn,
                    std::string_view file_path,
                    std::string_view sig_id = "default",
                    std::stop_token stop = {}) override;

    // GET /signature-service/<tcn> (C3) — lê estado / prepared_hash.
    [[nodiscard]] std::expected<bids::core::TransactionStatus, bids::core::CessError>
    get_transaction(std::string_view tcn, std::stop_token stop = {}) override;

    // POST /join-signature/<tcn> (C5) — junta a(s) assinatura(s).
    [[nodiscard]] std::expected<bids::core::TransactionStatus, bids::core::CessError>
    join_signature(std::string_view tcn,
                   const bids::core::JoinSignatureRequest& request,
                   std::stop_token stop = {}) override;

    // GET /file-transfer/<tcn>/<doc_id> (C6) — baixa o documento assinado e o
    // grava em base_dir/filename (F8/§10.1: base CONFIÁVEL + filename
    // NÃO-confiável). Anti path-traversal (CWE-22/S5) na borda: filename validado
    // como basename puro + ancorado na base + contenção canônica fail-secure;
    // escrita atômica com permissões 0600 (PII médica). Retorna void (efeito =
    // arquivo).
    [[nodiscard]] std::expected<void, bids::core::CessError>
    download_document(std::string_view tcn,
                      int doc_id,
                      std::string_view base_dir,
                      std::string_view filename,
                      std::stop_token stop = {}) override;

private:
    std::shared_ptr<bids::core::IHttpClient> http_;
    bids::platform::ILogger* logger_;
    std::string base_url_;
    std::uint64_t max_upload_bytes_;          // teto de upload (C2/S5)
    bids::shared::SecureString access_token_;  // Bearer token da sessão atual
    // S13 — header de Authorization PRONTO ("VCSchema <b64>" de A2). Quando
    // não-vazio, tem prioridade sobre o Bearer no auth_header(). SEGREDO (ADR-006):
    // embute base64(username|token); nunca logado. std::string (não SecureString)
    // por decisão de design (espelha SessionState.authorization do Mid).
    std::string authorization_;

    // Auth header builders (privados — usados pelos métodos de instância).
    // auth_header(): escolhe o header de Authorization das chamadas C1–C6 (S13).
    // Prefere authorization_ quando não-vazio ("Authorization: " + authorization_);
    // senão "Authorization: Bearer <access_token_>". O segredo (token/authorization)
    // é efêmero no retorno e vai ao array de headers do request — NUNCA ao log.
    [[nodiscard]] std::string auth_header() const;

    // vcschema_header(): "Authorization: VCSchema <base64(provider-username|token)>"
    // Formato VCSchema VERIFICADO (S18a; doc oficial §1.1): o payload é
    // "<provider>-<username>|<access_token>" em base64 padrao. Para REUSO de sessao
    // o username vai vazio ⇒ "<provider>-|<access_token>" (o CESS devolve exatamente
    // esse formato no Authorization da resposta de login).
    //
    // Este helper é o FALLBACK para quando o pwd_authorize NAO devolver o
    // authorization pronto (caso tratado no S18b/d). Hoje auth_header() prefere o
    // authorization_ vindo do servidor; vcschema_header() ainda nao tem call-site de
    // producao. Embute SEGREDO (token) — NUNCA logar (ADR-006).
    [[nodiscard]] static std::string vcschema_header(
        std::string_view provider, std::string_view username,
        const bids::shared::SecureString& token);
    // Acesso de teste ao builder privado estatico (TDD S18a). Sem call-site de
    // producao, este friend é o unico caminho para travar o contrato do formato
    // sem tornar o helper publico. Definido apenas no binario de teste.
    friend struct CessGatewayTestAccess;

    // basic_header(): "Authorization: Basic <base64(username:otp)>"
    [[nodiscard]] static std::string basic_header(
        std::string_view username, std::string_view otp);

    // Converte HttpError em CessError{0, sanitized_msg}
    [[nodiscard]] static bids::core::CessError transport_error(
        const bids::core::HttpError& err, std::string_view context);

    // Converte HttpResponse com status>=400 em CessError{status, sanitized_body}
    [[nodiscard]] static bids::core::CessError http_status_error(
        const bids::core::HttpResponse& resp, std::string_view context);

    // Falha LOCAL pré-HTTP (validação de borda: arquivo, teto de tamanho).
    // status 0 (não houve resposta HTTP), mensagem sanitizada e sem body.
    [[nodiscard]] static bids::core::CessError local_error(
        std::string_view context, std::string_view reason);

    // Parser defensivo COMPARTILHADO da resposta de TransactionStatus. A mesma
    // estrutura é devolvida pelo GET /signature-service/<tcn> (C3) e pelo POST
    // /join-signature/<tcn> (C5); o parse vive em um único lugar (DRY, fail-secure
    // — ver i_cess_gateway.h). `http_status` é o status HTTP da resposta (preenche
    // CessError.status_code em falha de parse); `context` nomeia a operação na
    // mensagem de erro. `body` é o corpo cru já confirmado 2xx pelo chamador.
    [[nodiscard]] static std::expected<bids::core::TransactionStatus,
                                       bids::core::CessError>
    parse_transaction_status(int http_status, std::string_view context,
                             const std::string& body);

    // Anti path-traversal (CWE-22 / S5 — C6 download). F8 (§10.1): recebe base
    // CONFIÁVEL + filename NÃO-confiável (deriva do original_file_name do CESS).
    // Devolve o caminho CANÔNICO validado (base canônica / filename), ancorado e
    // contido na base, ou CessError local (status 0) SEM tocar a rede. Ver
    // cess_gateway.cpp p/ o modelo de defesa documentado:
    //   (1) filename é BASENAME PURO: != ".."/"."/vazio e sem "/"/"\\";
    //   (2) base_dir resolve para um diretório REAL (weakly_canonical + is_directory);
    //   (3) anti-symlink no destino + contenção canônica: (base_canon / filename)
    //       re-canonicalizado deve permanecer DENTRO de base_canon (pega symlink do
    //       filename — e da própria base — que aponte p/ fora). Fail-secure.
    [[nodiscard]] static std::expected<std::filesystem::path,
                                       bids::core::CessError>
    resolve_dest_path(std::string_view base_dir, std::string_view filename);

    // Escrita ATÔMICA do conteúdo baixado (C6). Grava em arquivo temporário no
    // MESMO diretório do destino (permissões 0600 — PII médica) e faz rename
    // atômico por cima do destino. Em qualquer falha de I/O, remove o temporário
    // (nunca deixa arquivo parcial). `dest` é o caminho JÁ validado por
    // validate_dest_path. Devolve CessError local (status 0) em falha.
    [[nodiscard]] static std::expected<void, bids::core::CessError>
    write_file_atomic(const std::filesystem::path& dest, const std::string& bytes);
};

}  // namespace bids::platform
