// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// FakeBirdIdGateway — test double para IBirdIdGateway (F4b).
//
// Cada método retorna um valor configurável via setter correspondente.
// Se o valor configurável não for definido (optional vazio), retorna
// ApiError{0, "FakeBirdIdGateway: not configured"} como sentinela de teste.
// Registra o número de chamadas feitas a cada método.
//
// PwdAuthorizeResponse e SignHashResponse são move-only (SecureString dentro).
// O fake armazena internamente structs espelho (StoredPwdResponse,
// StoredSignResponse) e reconstrói o tipo concreto na entrega para que o fake
// possa responder múltiplas vezes à mesma configuração.

#include <expected>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

#include "core/interfaces/i_bird_id_gateway.h"
#include "shared/secure_string.h"

namespace bids::platform::test_doubles {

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
using bids::shared::SecureString;

class FakeBirdIdGateway : public IBirdIdGateway {
    // Internos: guardam os campos dos tipos move-only para permitir re-entrega.
    struct StoredPwdResponse {
        std::string access_token;   // valor do SecureString armazenado como string
        int         expires_in{0};
        std::string provider;
        std::string authorization;
    };

    struct StoredSignResponse {
        std::string certificate_alias;
        std::string raw_signature;  // valor do SecureString armazenado como string
    };

    // PollPushResponse é move-only (SecureString dentro). Espelho em strings
    // para permitir re-entrega — mesma estratégia de StoredPwdResponse.
    struct StoredPollResponse {
        std::string access_token;
        int         expires_in{0};
        std::string scope;
        std::string username;
    };

public:
    // Captura dos campos NÃO-SECRETOS do último pwd_authorize recebido, para o
    // teste assertar que o caller (I1/A2) montou o request corretamente.
    // ADR-006: NUNCA copiamos client_secret/otp aqui — só registramos se estavam
    // presentes (flag booleana). O segredo permanece no SecureString do request.
    struct CapturedPwdRequest {
        std::string client_id;
        std::string cpf;
        std::string scope;
        std::string provider;
        int         lifetime{0};
        bool        had_client_secret{false};  // client_secret não-vazio?
        bool        had_otp{false};             // otp não-vazio?
    };

    // ---- Setters de resposta ------------------------------------------------

    // Configura resposta de sucesso para pwd_authorize.
    // Aceita PwdAuthorizeResponse por move; extrai campos internos.
    void set_pwd_authorize_response(PwdAuthorizeResponse r) {
        StoredPwdResponse s;
        s.access_token  = std::string(r.access_token.view());
        s.expires_in    = r.expires_in;
        s.provider      = std::move(r.provider);
        s.authorization = std::move(r.authorization);
        pwd_authorize_response_ = std::move(s);
        pwd_authorize_error_.reset();
    }

    void set_pwd_authorize_error(ApiError e) {
        pwd_authorize_error_ = std::move(e);
        pwd_authorize_response_.reset();
    }

    // Configura resposta de sucesso para sign_hash.
    void set_sign_hash_response(SignHashResponse r) {
        StoredSignResponse s;
        s.certificate_alias = std::move(r.certificate_alias);
        s.raw_signature     = std::string(r.raw_signature.view());
        sign_hash_response_ = std::move(s);
        sign_hash_error_.reset();
    }

    void set_sign_hash_error(ApiError e) {
        sign_hash_error_ = std::move(e);
        sign_hash_response_.reset();
    }

    void set_user_discovery_response(UserDiscoveryResponse r) {
        user_discovery_response_ = std::move(r);
        user_discovery_error_.reset();
    }

    void set_user_discovery_error(ApiError e) {
        user_discovery_error_ = std::move(e);
        user_discovery_response_.reset();
    }

    void set_certificate_discovery_response(CertificateDiscoveryResponse r) {
        certificate_discovery_response_ = std::move(r);
        certificate_discovery_error_.reset();
    }

    void set_certificate_discovery_error(ApiError e) {
        certificate_discovery_error_ = std::move(e);
        certificate_discovery_response_.reset();
    }

    // StartPushResponse é copiável (sem SecureString) — armazenado direto.
    void set_start_push_response(StartPushResponse r) {
        start_push_response_ = std::move(r);
        start_push_error_.reset();
    }

    void set_start_push_error(ApiError e) {
        start_push_error_ = std::move(e);
        start_push_response_.reset();
    }

    // PollPushResponse é move-only — extrai campos para o espelho em strings.
    void set_poll_push_response(PollPushResponse r) {
        StoredPollResponse s;
        s.access_token = std::string(r.access_token.view());
        s.expires_in   = r.expires_in;
        s.scope        = std::move(r.scope);
        s.username     = std::move(r.username);
        poll_push_response_ = std::move(s);
        poll_push_error_.reset();
    }

    void set_poll_push_error(ApiError e) {
        poll_push_error_ = std::move(e);
        poll_push_response_.reset();
    }

    // ---- Contadores de chamadas ---------------------------------------------

    [[nodiscard]] int pwd_authorize_call_count() const noexcept {
        return pwd_authorize_calls_;
    }
    // Campos não-secretos do último pwd_authorize recebido (vazio se nunca
    // chamado). Para o teste verificar o request montado pelo caller.
    [[nodiscard]] const std::optional<CapturedPwdRequest>&
    last_pwd_request() const noexcept {
        return last_pwd_request_;
    }
    [[nodiscard]] int sign_hash_call_count() const noexcept {
        return sign_hash_calls_;
    }
    [[nodiscard]] int user_discovery_call_count() const noexcept {
        return user_discovery_calls_;
    }
    [[nodiscard]] int certificate_discovery_call_count() const noexcept {
        return certificate_discovery_calls_;
    }
    [[nodiscard]] int start_push_call_count() const noexcept {
        return start_push_calls_;
    }
    [[nodiscard]] int poll_push_call_count() const noexcept {
        return poll_push_calls_;
    }

    // Zera contadores e respostas configuradas.
    void reset() {
        pwd_authorize_response_.reset();
        pwd_authorize_error_.reset();
        sign_hash_response_.reset();
        sign_hash_error_.reset();
        user_discovery_response_.reset();
        user_discovery_error_.reset();
        certificate_discovery_response_.reset();
        certificate_discovery_error_.reset();
        start_push_response_.reset();
        start_push_error_.reset();
        poll_push_response_.reset();
        poll_push_error_.reset();
        last_pwd_request_.reset();
        pwd_authorize_calls_          = 0;
        sign_hash_calls_              = 0;
        user_discovery_calls_         = 0;
        certificate_discovery_calls_  = 0;
        start_push_calls_             = 0;
        poll_push_calls_              = 0;
    }

    // ---- IBirdIdGateway -----------------------------------------------------

    [[nodiscard]] std::expected<PwdAuthorizeResponse, ApiError>
    pwd_authorize(const PwdAuthorizeRequest& request,
                  std::stop_token /*stop*/ = {}) override {
        ++pwd_authorize_calls_;
        // Captura só os campos não-secretos (ADR-006: não copia client_secret/otp).
        CapturedPwdRequest cap;
        cap.client_id         = request.client_id;
        cap.cpf               = request.cpf;
        cap.scope             = request.scope;
        cap.provider          = request.provider;
        cap.lifetime          = request.lifetime;
        cap.had_client_secret = !request.client_secret.empty();
        cap.had_otp           = !request.otp.empty();
        last_pwd_request_ = std::move(cap);
        if (pwd_authorize_error_) {
            return std::unexpected(*pwd_authorize_error_);
        }
        if (pwd_authorize_response_) {
            const auto& s = *pwd_authorize_response_;
            PwdAuthorizeResponse r;
            r.access_token  = SecureString(s.access_token);
            r.expires_in    = s.expires_in;
            r.provider      = s.provider;
            r.authorization = s.authorization;
            return r;
        }
        return std::unexpected(
            ApiError{0, "FakeBirdIdGateway: pwd_authorize not configured", {}});
    }

    [[nodiscard]] std::expected<SignHashResponse, ApiError>
    sign_hash(const SignHashRequest& /*request*/,
              std::stop_token /*stop*/ = {}) override {
        ++sign_hash_calls_;
        if (sign_hash_error_) {
            return std::unexpected(*sign_hash_error_);
        }
        if (sign_hash_response_) {
            const auto& s = *sign_hash_response_;
            SignHashResponse r;
            r.certificate_alias = s.certificate_alias;
            r.raw_signature     = SecureString(s.raw_signature);
            return r;
        }
        return std::unexpected(
            ApiError{0, "FakeBirdIdGateway: sign_hash not configured", {}});
    }

    [[nodiscard]] std::expected<UserDiscoveryResponse, ApiError>
    user_discovery(std::string_view /*cpf_cnpj*/,
                   std::string_view /*client_id*/,
                   const SecureString& /*client_secret*/,
                   std::stop_token /*stop*/ = {}) override {
        ++user_discovery_calls_;
        if (user_discovery_error_) {
            return std::unexpected(*user_discovery_error_);
        }
        if (user_discovery_response_) {
            return *user_discovery_response_;
        }
        return std::unexpected(
            ApiError{0, "FakeBirdIdGateway: user_discovery not configured", {}});
    }

    [[nodiscard]] std::expected<CertificateDiscoveryResponse, ApiError>
    certificate_discovery(const SecureString& /*access_token*/,
                          std::stop_token /*stop*/ = {}) override {
        ++certificate_discovery_calls_;
        if (certificate_discovery_error_) {
            return std::unexpected(*certificate_discovery_error_);
        }
        if (certificate_discovery_response_) {
            return *certificate_discovery_response_;
        }
        return std::unexpected(
            ApiError{0, "FakeBirdIdGateway: certificate_discovery not configured", {}});
    }

    [[nodiscard]] std::expected<StartPushResponse, ApiError>
    start_push(const StartPushRequest& /*request*/,
               std::stop_token /*stop*/ = {}) override {
        ++start_push_calls_;
        if (start_push_error_) {
            return std::unexpected(*start_push_error_);
        }
        if (start_push_response_) {
            return *start_push_response_;
        }
        return std::unexpected(
            ApiError{0, "FakeBirdIdGateway: start_push not configured", {}});
    }

    [[nodiscard]] std::expected<PollPushResponse, ApiError>
    poll_push_token(std::string_view /*short_token*/,
                    std::stop_token /*stop*/ = {}) override {
        ++poll_push_calls_;
        if (poll_push_error_) {
            return std::unexpected(*poll_push_error_);
        }
        if (poll_push_response_) {
            const auto& s = *poll_push_response_;
            PollPushResponse r;
            r.access_token = SecureString(s.access_token);
            r.expires_in   = s.expires_in;
            r.scope        = s.scope;
            r.username     = s.username;
            return r;
        }
        return std::unexpected(
            ApiError{0, "FakeBirdIdGateway: poll_push_token not configured", {}});
    }

private:
    std::optional<StoredPwdResponse>            pwd_authorize_response_;
    std::optional<ApiError>                     pwd_authorize_error_;
    std::optional<StoredSignResponse>           sign_hash_response_;
    std::optional<ApiError>                     sign_hash_error_;
    std::optional<UserDiscoveryResponse>        user_discovery_response_;
    std::optional<ApiError>                     user_discovery_error_;
    std::optional<CertificateDiscoveryResponse> certificate_discovery_response_;
    std::optional<ApiError>                     certificate_discovery_error_;
    std::optional<StartPushResponse>            start_push_response_;
    std::optional<ApiError>                     start_push_error_;
    std::optional<StoredPollResponse>           poll_push_response_;
    std::optional<ApiError>                     poll_push_error_;
    std::optional<CapturedPwdRequest>           last_pwd_request_;

    int pwd_authorize_calls_         {0};
    int sign_hash_calls_             {0};
    int user_discovery_calls_        {0};
    int certificate_discovery_calls_ {0};
    int start_push_calls_            {0};
    int poll_push_calls_             {0};
};

}  // namespace bids::platform::test_doubles
