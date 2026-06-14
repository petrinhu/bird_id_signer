// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// A3 — CessGateway (Foundation / ADR-001).
// Implementação concreta de ICessGateway sobre IHttpClient (CurlHttpClient).
// Base URL configurável: http://cess.local (prod) ou https://cess.lab.vaultid.com.br (homo).
//
// Autenticação: o caller chama set_access_token() após login (A2/pwd_authorize).
// A CessGateway gera o header Authorization: Bearer <token> internamente.
// VCSchema e Basic são helpers privados para uso futuro (C1-C6, I1).
//
// Em W5: revoke_session() implementado; demais métodos retornam stub 501.
// C1 (W6) implementa create_transaction(); C2-C6 seguem nas waves seguintes.

#include <cstdint>
#include <expected>
#include <memory>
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
    void clear_access_token();  // logout — zera o token em memória

    // Teto de tamanho de upload efetivamente em uso (bytes). Diagnóstico/teste.
    [[nodiscard]] std::uint64_t max_upload_bytes() const noexcept {
        return max_upload_bytes_;
    }

    // ---- ICessGateway -------------------------------------------------------

    // W5: revoke_session implementado.
    [[nodiscard]] std::expected<void, bids::core::CessError>
    revoke_session(const bids::shared::SecureString& access_token) override;

    // W6: C1 implementa este método.
    [[nodiscard]] std::expected<bids::core::CreateTransactionResponse, bids::core::CessError>
    create_transaction(const bids::core::CreateTransactionRequest& request) override;

    // W7: C2 implementa este método.
    [[nodiscard]] std::expected<bids::core::UploadResult, bids::core::CessError>
    upload_document(std::string_view tcn,
                    std::string_view file_path,
                    std::string_view sig_id = "default") override;

    // W8: C3 implementa este método.
    [[nodiscard]] std::expected<bids::core::TransactionStatus, bids::core::CessError>
    get_transaction(std::string_view tcn) override;

    // W9: C4 implementa este método.
    [[nodiscard]] std::expected<bids::core::TransactionStatus, bids::core::CessError>
    join_signature(std::string_view tcn,
                   const bids::core::JoinSignatureRequest& request) override;

    // W10: C5/C6 implementa este método.
    [[nodiscard]] std::expected<void, bids::core::CessError>
    download_document(std::string_view tcn,
                      int doc_id,
                      std::string_view dest_path) override;

private:
    std::shared_ptr<bids::core::IHttpClient> http_;
    bids::platform::ILogger* logger_;
    std::string base_url_;
    std::uint64_t max_upload_bytes_;          // teto de upload (C2/S5)
    bids::shared::SecureString access_token_;  // Bearer token da sessão atual

    // Auth header builders (privados — usados pelos métodos de instância).
    // bearer_header(): "Authorization: Bearer <token>"
    [[nodiscard]] std::string bearer_header() const;

    // vcschema_header(): "Authorization: VCSchema <base64(username|token)>"
    // Formato VCSchema: base64url de "<username>|<access_token>"
    [[nodiscard]] static std::string vcschema_header(
        std::string_view username, const bids::shared::SecureString& token);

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

    // Stub para métodos ainda não implementados (C1-C6)
    [[nodiscard]] static bids::core::CessError not_implemented(std::string_view method);
};

}  // namespace bids::platform
