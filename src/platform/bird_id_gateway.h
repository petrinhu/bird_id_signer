// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A2 — BirdIdGateway (Foundation / ADR-001, ADR-006, ADR-008).
//
// Implementação concreta de bids::core::IBirdIdGateway sobre IHttpClient (F2) e
// ISecretStore (F6). Fala com o Bird-ID Cloud API (https://api.birdid.com.br):
//   - pwd_authorize ............ POST /v0/oauth/pwd_authorize     (CPF+OTP → token)
//   - sign_hash ................ POST /v0/oauth/signature         (hash → raw_signature)
//   - user_discovery ........... POST /v0/oauth/user-discovery    (CPF → provider/slots)
//   - certificate_discovery .... GET  /v0/oauth/certificate-discovery (lista certs)
//   - start_push ............... POST /v0/oauth/start             (Push/QR → qr_code/short_token)
//   - poll_push_token .......... GET  /v0/oauth/token             (polling → access_token)
//
// Responsabilidades (mecanismo, sem regra de negócio — ADR-001):
//   - Serializar o request em JSON (nlohmann), montar os headers (Bearer quando
//     aplicável) e despachar via IHttpClient.
//   - Tratar a família 2xx INTEIRA como sucesso de transporte (o CESS e mesmo o
//     Bird-ID podem responder 201; ver i_http_client.h / C3) e parsear o corpo
//     de forma defensiva (bids::json::parse_safe + get_* — fail-secure).
//   - Traduzir HttpError (rede/TLS/timeout/cancel) e respostas >= 400 em ApiError
//     com message/body SEMPRE sanitizados por Redactor::sanitize (ADR-006).
//   - Em pwd_authorize: persistir o access_token de sessão no keyring com
//     expires_at (ADR-006). Falha de persistência é degradação não-fatal (warn);
//     o OTP NUNCA é persistido.
//
// Segurança de log (ADR-006): nenhum método loga access_token, client_secret,
// otp, raw_signature ou PEM em claro — toda string de erro/corpo passa pelo
// Redactor antes de virar ApiError.message/body ou linha de log.

#ifndef BIDS_PLATFORM_BIRD_ID_GATEWAY_H
#define BIDS_PLATFORM_BIRD_ID_GATEWAY_H

#include <expected>
#include <memory>
#include <stop_token>
#include <string>
#include <string_view>

#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_http_client.h"
#include "core/interfaces/i_secret_store.h"
#include "platform/logger.h"
#include "shared/secure_string.h"

namespace bids::platform {

using bids::core::ApiError;
using bids::core::CertificateDiscoveryResponse;
using bids::core::IBirdIdGateway;
using bids::core::PollPushResponse;
using bids::core::PwdAuthorizeRequest;
using bids::core::PwdAuthorizeResponse;
using bids::core::SignHashRequest;
using bids::core::SignHashResponse;
using bids::core::StartPushRequest;
using bids::core::StartPushResponse;
using bids::core::UserDiscoveryResponse;

class BirdIdGateway : public bids::core::IBirdIdGateway {
public:
    // http: cliente HTTP compartilhado (mesmo handle libcurl pode servir CESS e
    //       Bird-ID; ownership compartilhado via shared_ptr).
    // store: keyring para persistir o access_token de sessão (não-owning; o dono
    //        é o compositor da aplicação). Pode ser nullptr — nesse caso
    //        pwd_authorize não persiste (apenas devolve o token na resposta).
    // logger: sink único de logs (não-owning). Pode ser nullptr (no-op).
    // base_url: raiz da API SEM a barra final (o "/v0/..." é anexado aqui).
    explicit BirdIdGateway(
        std::shared_ptr<bids::core::IHttpClient> http,
        bids::core::ISecretStore* store,
        bids::platform::ILogger* logger,
        std::string base_url = "https://api.birdid.com.br");

    ~BirdIdGateway() override = default;

    BirdIdGateway(const BirdIdGateway&) = delete;
    BirdIdGateway& operator=(const BirdIdGateway&) = delete;
    BirdIdGateway(BirdIdGateway&&) noexcept = default;
    BirdIdGateway& operator=(BirdIdGateway&&) noexcept = default;

    // stop: cancelamento cooperativo repassado ao IHttpClient (ADR-004/S15).
    [[nodiscard]] std::expected<PwdAuthorizeResponse, ApiError>
    pwd_authorize(const PwdAuthorizeRequest& req, std::stop_token stop = {}) override;

    [[nodiscard]] std::expected<SignHashResponse, ApiError>
    sign_hash(const SignHashRequest& req, std::stop_token stop = {}) override;

    [[nodiscard]] std::expected<UserDiscoveryResponse, ApiError>
    user_discovery(std::string_view cpf_cnpj, std::string_view client_id,
                   const bids::shared::SecureString& client_secret,
                   std::stop_token stop = {}) override;

    [[nodiscard]] std::expected<CertificateDiscoveryResponse, ApiError>
    certificate_discovery(const bids::shared::SecureString& access_token,
                          std::stop_token stop = {}) override;

    [[nodiscard]] std::expected<StartPushResponse, ApiError>
    start_push(const StartPushRequest& req, std::stop_token stop = {}) override;

    [[nodiscard]] std::expected<PollPushResponse, ApiError>
    poll_push_token(std::string_view short_token, std::stop_token stop = {}) override;

private:
    std::shared_ptr<bids::core::IHttpClient> http_;
    bids::core::ISecretStore* store_;
    bids::platform::ILogger* logger_;
    std::string base_url_;
};

}  // namespace bids::platform

#endif  // BIDS_PLATFORM_BIRD_ID_GATEWAY_H
