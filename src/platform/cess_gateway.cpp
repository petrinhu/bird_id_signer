// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A3 — CessGateway (Foundation / ADR-001, ADR-006). Ver cess_gateway.h.
//
// W5: infraestrutura de auth (Bearer/VCSchema/Basic), revoke_session() e stubs
// 501 para os 5 métodos restantes (create/upload/get/join/download → C1-C6).

#include "platform/cess_gateway.h"

#include <array>
#include <cstddef>
#include <span>
#include <string>
#include <utility>

#include <nlohmann/json.hpp>

#include "platform/json_utils.h"
#include "platform/redactor.h"

namespace bids::platform {

namespace {

using bids::core::CessError;
using bids::core::HttpError;
using bids::core::HttpErrorKind;
using bids::core::HttpResponse;

// 2xx INTEIRO é sucesso de transporte. O CESS responde 201 em vários endpoints
// (anomalia de contrato — ver i_cess_gateway.h / i_http_client.h / C3); por isso
// NUNCA comparar status == 200. Interpretação do corpo fica para cada método.
[[nodiscard]] bool is_success(int status) noexcept {
    return status >= 200 && status < 300;
}

// Monta "{base_url}{path}" com path começando por '/'. Remove uma barra final
// defensiva do base_url para tolerar configuração com barra
// ("http://cess.local/" + "/revoke").
[[nodiscard]] std::string endpoint(std::string_view base, std::string_view path) {
    std::string url{base};
    if (!url.empty() && url.back() == '/') {
        url.pop_back();
    }
    url.append(path);
    return url;
}

// base64 padrão (RFC 4648, charset A-Z a-z 0-9 + /). Usado para os headers de
// autorização Basic/VCSchema. Padding com '='. Sem variante URL-safe (Bearer e
// VCSchema do CESS usam base64 padrão).
[[nodiscard]] std::string base64_encode(std::string_view input) {
    static constexpr std::string_view kTable =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((input.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < input.size(); i += 3) {
        unsigned char b0 = static_cast<unsigned char>(input[i]);
        unsigned char b1 =
            (i + 1 < input.size()) ? static_cast<unsigned char>(input[i + 1]) : 0;
        unsigned char b2 =
            (i + 2 < input.size()) ? static_cast<unsigned char>(input[i + 2]) : 0;
        out += kTable[(b0 >> 2) & 0x3F];
        out += kTable[((b0 << 4) | (b1 >> 4)) & 0x3F];
        out += (i + 1 < input.size()) ? kTable[((b1 << 2) | (b2 >> 6)) & 0x3F] : '=';
        out += (i + 2 < input.size()) ? kTable[b2 & 0x3F] : '=';
    }
    return out;
}

}  // namespace

// ---------------------------------------------------------------------------

CessGateway::CessGateway(std::shared_ptr<bids::core::IHttpClient> http,
                         bids::platform::ILogger* logger,
                         std::string base_url)
    : http_(std::move(http)),
      logger_(logger),
      base_url_(std::move(base_url)) {}

// ---- auth state -----------------------------------------------------------

void CessGateway::set_access_token(bids::shared::SecureString token) {
    access_token_ = std::move(token);
}

void CessGateway::clear_access_token() {
    access_token_.clear();
}

// ---- auth header builders -------------------------------------------------

std::string CessGateway::bearer_header() const {
    // SecureString::view() é estável enquanto o objeto vive; a string montada
    // aqui contém o segredo e é efêmera (vai para o array de headers do request,
    // nunca para log).
    return "Authorization: Bearer " + std::string(access_token_.view());
}

std::string CessGateway::vcschema_header(std::string_view username,
                                         const bids::shared::SecureString& token) {
    std::string payload;
    payload.reserve(username.size() + 1 + token.size());
    payload.append(username);
    payload.push_back('|');
    payload.append(token.view());
    return "Authorization: VCSchema " + base64_encode(payload);
}

std::string CessGateway::basic_header(std::string_view username,
                                      std::string_view otp) {
    std::string payload;
    payload.reserve(username.size() + 1 + otp.size());
    payload.append(username);
    payload.push_back(':');
    payload.append(otp);
    return "Authorization: Basic " + base64_encode(payload);
}

// ---- error mappers --------------------------------------------------------

CessError CessGateway::transport_error(const HttpError& err,
                                       std::string_view context) {
    std::string kind;
    switch (err.kind) {
        case HttpErrorKind::Network:   kind = "rede indisponível";        break;
        case HttpErrorKind::Timeout:   kind = "tempo de espera esgotado"; break;
        case HttpErrorKind::TlsError:  kind = "falha de verificação TLS"; break;
        case HttpErrorKind::Cancelled: kind = "operação cancelada";       break;
        case HttpErrorKind::Other:     kind = "falha de transporte";      break;
    }
    std::string msg =
        "CESS " + std::string(context) + ": " + kind + ": " + err.message;
    return CessError{0, Redactor::sanitize(msg), {}};
}

CessError CessGateway::http_status_error(const HttpResponse& resp,
                                         std::string_view context) {
    return CessError{
        resp.status_code,
        Redactor::sanitize("CESS " + std::string(context) + ": HTTP " +
                           std::to_string(resp.status_code)),
        Redactor::sanitize(resp.body),
    };
}

CessError CessGateway::not_implemented(std::string_view method) {
    return CessError{501,
                     "CessGateway::" + std::string(method) +
                         " not yet implemented (W5 stub)",
                     {}};
}

// ---------------------------------------------------------------------------
// revoke_session — POST /revoke
// ---------------------------------------------------------------------------
std::expected<void, CessError>
CessGateway::revoke_session(const bids::shared::SecureString& access_token) {
    if (logger_) {
        logger_->info("revoke_session: revogando sessão no CESS");
    }

    // Corpo: {"token": "<access_token>"}. Contém o segredo e é descartado ao fim
    // do método (nunca logado).
    nlohmann::json j{{"token", std::string(access_token.view())}};
    const std::string url = endpoint(base_url_, "/revoke");
    const std::string body = j.dump();

    // Header de auth Bearer com o mesmo token (efêmero, fora de log).
    const std::string auth =
        "Authorization: Bearer " + std::string(access_token.view());
    std::array<std::string, 1> headers{auth};

    auto res = http_->post_json(url, body, std::span<const std::string>(headers));
    if (!res) {
        CessError err = transport_error(res.error(), "revoke_session");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        CessError err = http_status_error(resp, "revoke_session");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // Sucesso de transporte. Confirma o corpo {"revoked": true} quando presente;
    // alguns ambientes podem responder 2xx sem corpo estruturado — nesse caso o
    // 2xx já basta (o CESS efetivou o revoke), mas um corpo explícito
    // {"revoked": false} é tratado como falha de aplicação.
    if (auto parsed = bids::json::parse_safe(resp.body); parsed) {
        if (auto revoked = bids::json::get_bool(*parsed, "revoked"); revoked) {
            if (!*revoked) {
                CessError err{resp.status_code,
                              Redactor::sanitize(
                                  "revoke_session: CESS retornou revoked=false"),
                              Redactor::sanitize(resp.body)};
                if (logger_) logger_->error(err.message);
                return std::unexpected(std::move(err));
            }
        }
        // Campo ausente em 2xx: aceitar (revoke efetivado pelo status).
    }

    if (logger_) {
        logger_->info("revoke_session: sessão revogada");
    }
    return {};
}

// ---------------------------------------------------------------------------
// Stubs — implementados em C1-C6 (waves seguintes). Cada um falha cedo com 501.
// ---------------------------------------------------------------------------

std::expected<bids::core::CreateTransactionResponse, CessError>
CessGateway::create_transaction(
    const bids::core::CreateTransactionRequest& /*request*/) {
    if (logger_) {
        logger_->warn("create_transaction: não implementado em W5 — vem em C1-C6");
    }
    return std::unexpected(not_implemented("create_transaction"));
}

std::expected<bids::core::UploadResult, CessError>
CessGateway::upload_document(std::string_view /*tcn*/,
                             std::string_view /*file_path*/,
                             std::string_view /*sig_id*/) {
    if (logger_) {
        logger_->warn("upload_document: não implementado em W5 — vem em C1-C6");
    }
    return std::unexpected(not_implemented("upload_document"));
}

std::expected<bids::core::TransactionStatus, CessError>
CessGateway::get_transaction(std::string_view /*tcn*/) {
    if (logger_) {
        logger_->warn("get_transaction: não implementado em W5 — vem em C1-C6");
    }
    return std::unexpected(not_implemented("get_transaction"));
}

std::expected<bids::core::TransactionStatus, CessError>
CessGateway::join_signature(std::string_view /*tcn*/,
                            const bids::core::JoinSignatureRequest& /*request*/) {
    if (logger_) {
        logger_->warn("join_signature: não implementado em W5 — vem em C1-C6");
    }
    return std::unexpected(not_implemented("join_signature"));
}

std::expected<void, CessError>
CessGateway::download_document(std::string_view /*tcn*/,
                               int /*doc_id*/,
                               std::string_view /*dest_path*/) {
    if (logger_) {
        logger_->warn("download_document: não implementado em W5 — vem em C1-C6");
    }
    return std::unexpected(not_implemented("download_document"));
}

}  // namespace bids::platform
