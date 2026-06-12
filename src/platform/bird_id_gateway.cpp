// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A2 — BirdIdGateway (Foundation / ADR-001, ADR-006, ADR-008). Ver bird_id_gateway.h.

#include "platform/bird_id_gateway.h"

#include <array>
#include <ctime>
#include <span>
#include <string>
#include <utility>

#include <nlohmann/json.hpp>

#include "platform/http_client.h"   // make_bearer_header
#include "platform/json_utils.h"
#include "platform/redactor.h"

namespace bids::platform {

namespace {

using bids::core::HttpError;
using bids::core::HttpErrorKind;
using bids::core::HttpResponse;

// 2xx INTEIRO é sucesso de transporte (Bird-ID/CESS podem responder 201 — ver
// i_http_client.h / C3). Interpretação do corpo fica para cada método.
[[nodiscard]] bool is_success(int status) noexcept {
    return status >= 200 && status < 300;
}

// Monta "{base_url}{path}" com path começando por '/'. base_url chega sem barra
// final (contrato do construtor); ainda assim removemos uma barra final defensiva
// para tolerar configuração com barra ("https://host/" + "/v0/..").
[[nodiscard]] std::string endpoint(std::string_view base, std::string_view path) {
    std::string url{base};
    if (!url.empty() && url.back() == '/') {
        url.pop_back();
    }
    url.append(path);
    return url;
}

// HttpError (falha ABAIXO do HTTP: rede/TLS/timeout/cancel) → ApiError.
// status_code = 0 (pré-transporte). message sanitizada; sem segredos/PII.
[[nodiscard]] ApiError transport_error(const HttpError& e, std::string_view op) {
    std::string kind;
    switch (e.kind) {
        case HttpErrorKind::Network:   kind = "rede indisponível";        break;
        case HttpErrorKind::Timeout:   kind = "tempo de espera esgotado"; break;
        case HttpErrorKind::TlsError:  kind = "falha de verificação TLS"; break;
        case HttpErrorKind::Cancelled: kind = "operação cancelada";       break;
        case HttpErrorKind::Other:     kind = "falha de transporte";      break;
    }
    std::string msg = std::string(op) + ": " + kind + ": " + e.message;
    return ApiError{0, Redactor::sanitize(msg), {}};
}

// HttpResponse com status >= 400 → ApiError. Tenta extrair um "message"/"error"
// estruturado do corpo JSON do Bird-ID para um resumo acionável; o corpo bruto
// (sanitizado) sempre acompanha em .body para diagnóstico. body NUNCA cru.
[[nodiscard]] ApiError http_status_error(const HttpResponse& resp,
                                         std::string_view op) {
    std::string summary = std::string(op) + ": HTTP " +
                          std::to_string(resp.status_code);

    if (auto j = bids::json::parse_safe(resp.body); j) {
        // Campos comuns de erro da API; todos opcionais.
        if (auto m = bids::json::get_opt_string(*j, "message"); m && *m) {
            summary += ": " + **m;
        } else if (auto e = bids::json::get_opt_string(*j, "error"); e && *e) {
            summary += ": " + **e;
        } else if (auto d = bids::json::get_opt_string(*j, "error_description");
                   d && *d) {
            summary += ": " + **d;
        }
    }

    return ApiError{resp.status_code,
                    Redactor::sanitize(summary),
                    Redactor::sanitize(resp.body)};
}

// Corpo de sucesso (2xx) que não casa o contrato esperado → ApiError. Preserva o
// status real e o motivo do parse; corpo sanitizado para diagnóstico.
[[nodiscard]] ApiError malformed_body_error(int status, std::string_view op,
                                            std::string_view reason,
                                            std::string_view body) {
    std::string msg = std::string(op) + ": resposta inválida (HTTP " +
                     std::to_string(status) + "): " + std::string(reason);
    return ApiError{status, Redactor::sanitize(msg), Redactor::sanitize(body)};
}

}  // namespace

// ---------------------------------------------------------------------------

BirdIdGateway::BirdIdGateway(std::shared_ptr<bids::core::IHttpClient> http,
                             bids::core::ISecretStore* store,
                             bids::platform::ILogger* logger,
                             std::string base_url)
    : http_(std::move(http)),
      store_(store),
      logger_(logger),
      base_url_(std::move(base_url)) {}

// ---------------------------------------------------------------------------
// pwd_authorize — POST /v0/oauth/pwd_authorize
// ---------------------------------------------------------------------------
std::expected<PwdAuthorizeResponse, ApiError>
BirdIdGateway::pwd_authorize(const PwdAuthorizeRequest& req) {
    if (logger_) {
        logger_->info("pwd_authorize: iniciando para CPF " +
                      Redactor::sanitize(req.cpf));
    }

    // Corpo do request. SecureString → std::string só aqui, no escopo mínimo
    // necessário para serializar; o JSON `body` resultante contém segredos e é
    // descartado ao fim do método (não é logado).
    nlohmann::json j{
        {"client_id", req.client_id},
        {"client_secret", std::string(req.client_secret.view())},
        {"username", req.cpf},
        {"password", std::string(req.otp.view())},
        {"grant_type", "password"},
        {"scope", req.scope},
        {"lifetime", req.lifetime},
    };
    if (!req.provider.empty()) {
        j["provider"] = req.provider;
    }

    const std::string url = endpoint(base_url_, "/v0/oauth/pwd_authorize");
    const std::string body = j.dump();

    // Sem header de auth: as credenciais vão no corpo.
    auto res = http_->post_json(url, body);
    if (!res) {
        ApiError err = transport_error(res.error(), "pwd_authorize");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        ApiError err = http_status_error(resp, "pwd_authorize");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto parsed = bids::json::parse_safe(resp.body);
    if (!parsed) {
        ApiError err = malformed_body_error(resp.status_code, "pwd_authorize",
                                            parsed.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    const nlohmann::json& obj = *parsed;

    auto access_token = bids::json::get_string(obj, "access_token");
    if (!access_token) {
        ApiError err = malformed_body_error(resp.status_code, "pwd_authorize",
                                            access_token.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    auto expires_in = bids::json::get_int(obj, "expires_in");
    if (!expires_in) {
        ApiError err = malformed_body_error(resp.status_code, "pwd_authorize",
                                            expires_in.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // provider e Authorization são opcionais no contrato observado.
    std::string provider;
    if (auto p = bids::json::get_opt_string(obj, "provider"); p && *p) {
        provider = std::move(**p);
    }
    std::string authorization;
    if (auto a = bids::json::get_opt_string(obj, "Authorization"); a && *a) {
        authorization = std::move(**a);
    }

    // Persistência do token de sessão no keyring com expires_at (ADR-006). O OTP
    // NUNCA é persistido. Falha aqui é degradação não-fatal: o token já está na
    // resposta e o chamador pode prosseguir; apenas não sobrevive a reinício.
    if (store_ != nullptr) {
        const long long expires_at =
            static_cast<long long>(std::time(nullptr)) + *expires_in;
        nlohmann::json token_record{
            {"token", *access_token},
            {"expires_at", expires_at},
        };
        auto wrote = store_->write("access_token", token_record.dump());
        if (!wrote) {
            if (logger_) {
                logger_->warn(
                    "pwd_authorize: falha ao persistir token no keyring: " +
                    Redactor::sanitize(wrote.error().message));
            }
        }
    }

    PwdAuthorizeResponse out;
    out.access_token = bids::shared::SecureString(*access_token);
    out.expires_in = *expires_in;
    out.provider = std::move(provider);
    out.authorization = std::move(authorization);

    if (logger_) {
        logger_->info("pwd_authorize: sucesso, token salvo no keyring");
    }
    return out;
}

// ---------------------------------------------------------------------------
// sign_hash — POST /v0/oauth/signature
// ---------------------------------------------------------------------------
std::expected<SignHashResponse, ApiError>
BirdIdGateway::sign_hash(const SignHashRequest& req) {
    if (logger_) {
        logger_->info("sign_hash: assinando hash para certificado '" +
                      Redactor::sanitize(req.certificate_alias) + "'");
    }

    nlohmann::json hash_entry{
        {"id", "doc-1"},
        {"alias", "document"},
        {"hash", req.hash},
        {"hash_algorithm", req.hash_algorithm},
        {"signature_format", req.signature_format},
    };
    nlohmann::json j{
        {"certificate_alias", req.certificate_alias},
        {"include_chain", true},
        {"hashes", nlohmann::json::array({std::move(hash_entry)})},
    };

    const std::string url = endpoint(base_url_, "/v0/oauth/signature");
    const std::string body = j.dump();

    const std::string auth = make_bearer_header(req.access_token.view());
    std::array<std::string, 1> headers{auth};

    auto res = http_->post_json(url, body, std::span<const std::string>(headers));
    if (!res) {
        ApiError err = transport_error(res.error(), "sign_hash");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        ApiError err = http_status_error(resp, "sign_hash");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto parsed = bids::json::parse_safe(resp.body);
    if (!parsed) {
        ApiError err = malformed_body_error(resp.status_code, "sign_hash",
                                            parsed.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    const nlohmann::json& obj = *parsed;

    auto signatures = bids::json::get_array(obj, "signatures");
    if (!signatures) {
        ApiError err = malformed_body_error(resp.status_code, "sign_hash",
                                            signatures.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    if (signatures->empty()) {
        ApiError err = malformed_body_error(resp.status_code, "sign_hash",
                                            "array 'signatures' vazio", resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const nlohmann::json& first = signatures->front();
    auto raw_signature = bids::json::get_string(first, "raw_signature");
    if (!raw_signature) {
        ApiError err = malformed_body_error(resp.status_code, "sign_hash",
                                            raw_signature.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // certificate_alias ecoado é opcional; usa o do request como fallback.
    std::string cert_alias = req.certificate_alias;
    if (auto a = bids::json::get_opt_string(obj, "certificate_alias"); a && *a) {
        cert_alias = std::move(**a);
    }

    SignHashResponse out;
    out.certificate_alias = std::move(cert_alias);
    out.raw_signature = bids::shared::SecureString(*raw_signature);

    if (logger_) {
        logger_->info("sign_hash: sucesso, raw_signature recebida");
    }
    return out;
}

// ---------------------------------------------------------------------------
// user_discovery — POST /v0/oauth/user-discovery (read-only, sem sessão)
// ---------------------------------------------------------------------------
std::expected<UserDiscoveryResponse, ApiError>
BirdIdGateway::user_discovery(std::string_view cpf_cnpj) {
    if (logger_) {
        logger_->info("user_discovery: consultando provider para " +
                      Redactor::sanitize(std::string(cpf_cnpj)));
    }

    const std::string cpf{cpf_cnpj};
    nlohmann::json j{
        {"user_cpf_cnpj", cpf},
        {"val_cpf_cnpj", cpf},
    };

    const std::string url = endpoint(base_url_, "/v0/oauth/user-discovery");
    const std::string body = j.dump();

    auto res = http_->post_json(url, body);
    if (!res) {
        ApiError err = transport_error(res.error(), "user_discovery");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        ApiError err = http_status_error(resp, "user_discovery");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto parsed = bids::json::parse_safe(resp.body);
    if (!parsed) {
        ApiError err = malformed_body_error(resp.status_code, "user_discovery",
                                            parsed.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto slots = bids::json::get_array(*parsed, "slots");
    if (!slots) {
        ApiError err = malformed_body_error(resp.status_code, "user_discovery",
                                            slots.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    UserDiscoveryResponse out;
    out.slots.reserve(slots->size());
    for (const auto& item : *slots) {
        bids::core::UserSlot slot;
        if (auto a = bids::json::get_opt_string(item, "slot_alias"); a && *a) {
            slot.slot_alias = std::move(**a);
        }
        if (auto l = bids::json::get_opt_string(item, "label"); l && *l) {
            slot.label = std::move(**l);
        }
        out.slots.push_back(std::move(slot));
    }

    if (logger_) {
        logger_->info("user_discovery: sucesso, " +
                      std::to_string(out.slots.size()) + " slot(s)");
    }
    return out;
}

// ---------------------------------------------------------------------------
// certificate_discovery — GET /v0/oauth/certificate-discovery
// ---------------------------------------------------------------------------
std::expected<CertificateDiscoveryResponse, ApiError>
BirdIdGateway::certificate_discovery(
    const bids::shared::SecureString& access_token) {
    if (logger_) {
        logger_->info("certificate_discovery: listando certificados da sessão");
    }

    const std::string url = endpoint(base_url_, "/v0/oauth/certificate-discovery");
    const std::string auth = make_bearer_header(access_token.view());
    std::array<std::string, 1> headers{auth};

    auto res = http_->get(url, std::span<const std::string>(headers));
    if (!res) {
        ApiError err = transport_error(res.error(), "certificate_discovery");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        ApiError err = http_status_error(resp, "certificate_discovery");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto parsed = bids::json::parse_safe(resp.body);
    if (!parsed) {
        ApiError err = malformed_body_error(resp.status_code,
                                            "certificate_discovery",
                                            parsed.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    const nlohmann::json& obj = *parsed;

    // O contrato pode entregar um array direto OU um envelope
    // {"certificates":[...]}. Aceitamos ambos (defensivo; o formato observado
    // varia entre ambientes). Em outro formato, erro de contrato.
    const nlohmann::json* arr = nullptr;
    nlohmann::json envelope_holder;  // mantém vivo o array extraído do envelope
    if (obj.is_array()) {
        arr = &obj;
    } else if (auto certs = bids::json::get_array(obj, "certificates"); certs) {
        envelope_holder = std::move(*certs);
        arr = &envelope_holder;
    } else {
        ApiError err = malformed_body_error(
            resp.status_code, "certificate_discovery",
            "esperava array ou objeto com 'certificates'", resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    CertificateDiscoveryResponse out;
    out.certificates.reserve(arr->size());
    for (const auto& item : *arr) {
        bids::core::CertificateInfo cert;
        if (auto a = bids::json::get_opt_string(item, "alias"); a && *a) {
            cert.alias = std::move(**a);
        }
        if (auto p = bids::json::get_opt_string(item, "pem"); p && *p) {
            cert.pem = std::move(**p);
        }
        out.certificates.push_back(std::move(cert));
    }

    if (logger_) {
        logger_->info("certificate_discovery: sucesso, " +
                      std::to_string(out.certificates.size()) + " certificado(s)");
    }
    return out;
}

}  // namespace bids::platform
