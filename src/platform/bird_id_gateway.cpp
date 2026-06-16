// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A2 — BirdIdGateway (Foundation / ADR-001, ADR-006, ADR-008). Ver bird_id_gateway.h.

#include "platform/bird_id_gateway.h"

#include <array>
#include <cstddef>
#include <ctime>
#include <span>
#include <stop_token>  // cancelamento cooperativo ponta-a-ponta (ADR-004/S15)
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

// Teto de tamanho do corpo de resposta JSON do Bird-ID (defense-in-depth anti-DoS
// — S5). As respostas reais (token, lista de certificados com PEM, assinatura
// base64 com cadeia) ficam na ordem de KiB a dezenas de KiB; 8 MiB é folga
// absurda para qualquer resposta legítima e ainda recusa um corpo gigante de
// servidor comprometido ANTES de parsear (sem alocação/CPU à toa).
constexpr std::size_t kMaxJsonResponseBytes = 8u * 1024u * 1024u;

// Teto do corpo cru anexado a um erro para DIAGNÓSTICO (ApiError.body). Um body
// de erro existe só para ajudar a depurar; capá-lo ANTES do Redactor evita rodar
// regex sobre um corpo gigante (CPU-DoS via sanitização de um corpo de servidor
// comprometido) e mantém o erro enxuto. Ver S5(b).
constexpr std::size_t kMaxDiagBodyBytes = 4u * 1024u;

// Trunca o corpo cru a um teto de diagnóstico e SÓ ENTÃO sanitiza (ADR-006).
// Acima do teto, anexa um marcador de truncamento (metadado, não conteúdo).
// Nunca roda regex sobre mais que kMaxDiagBodyBytes — fail-secure sem CPU-DoS.
[[nodiscard]] std::string diag_body(std::string_view body) {
    if (body.size() <= kMaxDiagBodyBytes) {
        return Redactor::sanitize(body);
    }
    std::string out = Redactor::sanitize(body.substr(0, kMaxDiagBodyBytes));
    out += "...[corpo truncado para diagnostico: " +
           std::to_string(body.size()) + " bytes]";
    return out;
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

    if (auto j = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes); j) {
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
                    diag_body(resp.body)};
}

// Corpo de sucesso (2xx) que não casa o contrato esperado → ApiError. Preserva o
// status real e o motivo do parse; corpo sanitizado para diagnóstico.
[[nodiscard]] ApiError malformed_body_error(int status, std::string_view op,
                                            std::string_view reason,
                                            std::string_view body) {
    std::string msg = std::string(op) + ": resposta inválida (HTTP " +
                     std::to_string(status) + "): " + std::string(reason);
    return ApiError{status, Redactor::sanitize(msg), diag_body(body)};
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
BirdIdGateway::pwd_authorize(const PwdAuthorizeRequest& req, std::stop_token stop) {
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

    // Sem header de auth: as credenciais vão no corpo. S15: repassa o stop_token.
    auto res = http_->post_json(url, body, {}, std::move(stop));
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

    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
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
BirdIdGateway::sign_hash(const SignHashRequest& req, std::stop_token stop) {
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

    // S15: repassa o stop_token ao transporte (ADR-004).
    auto res = http_->post_json(url, body, std::span<const std::string>(headers),
                                std::move(stop));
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

    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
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
BirdIdGateway::user_discovery(std::string_view cpf_cnpj,
                              std::string_view client_id,
                              const bids::shared::SecureString& client_secret,
                              std::stop_token stop) {
    if (logger_) {
        logger_->info("user_discovery: consultando provider para " +
                      Redactor::sanitize(std::string(cpf_cnpj)));
    }

    const std::string cpf{cpf_cnpj};
    // Contrato VERIFICADO (S18a): o body exige client_id + client_secret
    // (credenciais da APLICACAO) alem do CPF. client_secret é SEGREDO: vira
    // std::string só aqui, no escopo minimo do dump (ADR-006); o JSON cru NUNCA
    // é logado e o Redactor cobre o caminho de erro.
    nlohmann::json j{
        {"user_cpf_cnpj", cpf},
        {"val_cpf_cnpj", cpf},
        {"client_id", std::string(client_id)},
        {"client_secret", std::string(client_secret.view())},
    };

    const std::string url = endpoint(base_url_, "/v0/oauth/user-discovery");
    const std::string body = j.dump();

    // S15: repassa o stop_token ao transporte (ADR-004).
    auto res = http_->post_json(url, body, {}, std::move(stop));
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

    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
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
    const bids::shared::SecureString& access_token, std::stop_token stop) {
    if (logger_) {
        logger_->info("certificate_discovery: listando certificados da sessão");
    }

    const std::string url = endpoint(base_url_, "/v0/oauth/certificate-discovery");
    const std::string auth = make_bearer_header(access_token.view());
    std::array<std::string, 1> headers{auth};

    // S15: repassa o stop_token ao transporte (ADR-004).
    auto res = http_->get(url, std::span<const std::string>(headers),
                          std::move(stop));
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

    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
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

// ---------------------------------------------------------------------------
// start_push — POST /v0/oauth/start (Push/QR; sem OTP digitado)
// ---------------------------------------------------------------------------
std::expected<StartPushResponse, ApiError>
BirdIdGateway::start_push(const StartPushRequest& req, std::stop_token stop) {
    if (logger_) {
        // CPF é PII e opcional aqui; mascarado. challenge/short_token NUNCA logam.
        logger_->info("start_push: iniciando desafio Push/QR" +
                      (req.cpf_cnpj.empty()
                           ? std::string{}
                           : " para CPF " + Redactor::sanitize(req.cpf_cnpj)));
    }

    // Corpo do request. client_secret só vira std::string aqui (escopo mínimo);
    // o JSON `body` carrega o segredo e é descartado ao fim — nunca é logado.
    nlohmann::json j{
        {"client_id", req.client_id},
        {"client_secret", std::string(req.client_secret.view())},
        {"grant_type", "password"},
        {"scope", req.scope},
        {"lifetime", req.lifetime},
    };
    if (!req.cpf_cnpj.empty()) {
        j["username"] = req.cpf_cnpj;
    }
    if (!req.provider.empty()) {
        j["provider"] = req.provider;
    }

    const std::string url = endpoint(base_url_, "/v0/oauth/start");
    const std::string body = j.dump();

    // Sem header de auth: as credenciais vão no corpo. S15: repassa o stop_token.
    auto res = http_->post_json(url, body, {}, std::move(stop));
    if (!res) {
        ApiError err = transport_error(res.error(), "start_push");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        ApiError err = http_status_error(resp, "start_push");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
    if (!parsed) {
        ApiError err = malformed_body_error(resp.status_code, "start_push",
                                            parsed.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    const nlohmann::json& obj = *parsed;

    // challenge e short_token são obrigatórios — sem eles não há como pollar.
    auto challenge = bids::json::get_string(obj, "challenge");
    if (!challenge) {
        ApiError err = malformed_body_error(resp.status_code, "start_push",
                                            challenge.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    auto short_token = bids::json::get_string(obj, "short_token");
    if (!short_token) {
        ApiError err = malformed_body_error(resp.status_code, "start_push",
                                            short_token.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    StartPushResponse out;
    out.challenge = std::move(*challenge);
    out.short_token = std::move(*short_token);

    // qr_code é o que se exibe ao usuário; opcional defensivo (pode haver fluxo
    // só-push sem QR). auth_ttl e notified são opcionais com default sensato.
    if (auto q = bids::json::get_opt_string(obj, "qr_code"); q && *q) {
        out.qr_code = std::move(**q);
    }
    if (auto ttl = bids::json::get_int(obj, "auth_ttl"); ttl) {
        out.auth_ttl = *ttl;
    }
    if (auto n = bids::json::get_bool(obj, "notified"); n) {
        out.notified = *n;
    }

    if (logger_) {
        // NUNCA logar challenge/short_token (dados de sessão). Só metadado.
        logger_->info("start_push: desafio criado (ttl=" +
                      std::to_string(out.auth_ttl) +
                      "s, notified=" + (out.notified ? "true" : "false") + ")");
    }
    return out;
}

// ---------------------------------------------------------------------------
// poll_push_token — GET /v0/oauth/token (polling com short_token como Bearer)
//
// Semântica de polling: 2xx = aprovado (devolve access_token). 4xx = ainda
// pendente — devolvemos ApiError{status, "aguardando aprovação"} que o caller
// interpreta como "tente de novo" até auth_ttl expirar. 5xx/transporte = erro
// real (ApiError padrão, sem ocultar a causa raiz).
// ---------------------------------------------------------------------------
std::expected<PollPushResponse, ApiError>
BirdIdGateway::poll_push_token(std::string_view short_token, std::stop_token stop) {
    if (logger_) {
        // short_token NUNCA é logado (é credencial de polling — ADR-006).
        logger_->debug("poll_push_token: consultando aprovação do desafio");
    }

    const std::string url = endpoint(base_url_, "/v0/oauth/token");
    const std::string auth = make_bearer_header(short_token);
    std::array<std::string, 1> headers{auth};

    // S15: repassa o stop_token ao transporte (ADR-004).
    auto res = http_->get(url, std::span<const std::string>(headers),
                          std::move(stop));
    if (!res) {
        ApiError err = transport_error(res.error(), "poll_push_token");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        // 4xx = pendente (esperado durante o polling): não é falha — é "ainda
        // não aprovado". Não logamos como erro para não poluir o log de cada
        // tick. 5xx = falha real do servidor: erro padrão sanitizado e logado.
        if (resp.status_code >= 400 && resp.status_code < 500) {
            return std::unexpected(ApiError{
                resp.status_code, "poll_push_token: aguardando aprovação", {}});
        }
        ApiError err = http_status_error(resp, "poll_push_token");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
    if (!parsed) {
        ApiError err = malformed_body_error(resp.status_code, "poll_push_token",
                                            parsed.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    const nlohmann::json& obj = *parsed;

    auto access_token = bids::json::get_string(obj, "access_token");
    if (!access_token) {
        ApiError err = malformed_body_error(resp.status_code, "poll_push_token",
                                            access_token.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    auto expires_in = bids::json::get_int(obj, "expires_in");
    if (!expires_in) {
        ApiError err = malformed_body_error(resp.status_code, "poll_push_token",
                                            expires_in.error(), resp.body);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // scope e username são opcionais no contrato observado.
    std::string scope;
    if (auto s = bids::json::get_opt_string(obj, "scope"); s && *s) {
        scope = std::move(**s);
    }
    std::string username;
    if (auto u = bids::json::get_opt_string(obj, "username"); u && *u) {
        username = std::move(**u);
    }

    // Persistência do token de sessão no keyring com expires_at (ADR-006), mesma
    // lógica do pwd_authorize. Falha de persistência é degradação não-fatal: o
    // token já está na resposta; apenas não sobrevive a reinício.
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
                    "poll_push_token: falha ao persistir token no keyring: " +
                    Redactor::sanitize(wrote.error().message));
            }
        }
    }

    PollPushResponse out;
    out.access_token = bids::shared::SecureString(*access_token);
    out.expires_in = *expires_in;
    out.scope = std::move(scope);
    out.username = std::move(username);

    if (logger_) {
        logger_->info("poll_push_token: aprovado, token salvo no keyring");
    }
    return out;
}

}  // namespace bids::platform
