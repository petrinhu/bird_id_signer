// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// IBirdIdGateway — porta para o Bird-ID Cloud API (Back / ADR-001).
//
// Cobre as operações do fluxo principal contra https://api.birdid.com.br/v0:
//   - pwd_authorize ............ POST /v0/oauth/pwd_authorize     (CPF+OTP → token)
//   - sign_hash ................ POST /v0/oauth/signature         (hash → raw_signature)
//   - user_discovery ........... POST /v0/oauth/user-discovery    (CPF → provider/slots)
//   - certificate_discovery .... GET  /v0/oauth/certificate-discovery (lista certs)
//
// Implementação concreta: A2/A4/A5 na Foundation, herdando IHttpClient (F2).
// Test double: BirdIdGatewayFake (F4b), sem rede.
//
// --- ADR-001 (resolvido) ----------------------------------------------------
// SecureString reside em src/shared/ (camada neutra — acessível por todos os
// layers sem criar ciclo de dependência). Back inclui "shared/secure_string.h"
// diretamente — sem violar ADR-001.
// ---------------------------------------------------------------------------

#include <expected>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include "shared/secure_string.h"

namespace bids::core {

using bids::shared::SecureString;

// Erro de aplicação do Bird-ID Cloud (HTTP completou, mas a resposta indica
// falha de negócio/autorização). Falhas de transporte (rede/TLS/timeout) chegam
// como HttpError no IHttpClient e são traduzidas para ApiError pela
// implementação. message/body são sanitizáveis: NUNCA devem conter access_token,
// client_secret, otp, raw_signature ou PEM em claro (ADR-006).
struct ApiError {
    int status_code{0};   // status HTTP observado (0 = pré-transporte)
    std::string message;  // resumo humano e acionável
    std::string body;     // corpo bruto (ou trecho) para diagnóstico, já sanitizado
};

// ---- pwd_authorize --------------------------------------------------------

struct PwdAuthorizeRequest {
    std::string client_id;          // id da aplicação (não secreto)
    SecureString client_secret;     // secret da aplicação (ADR-006)
    std::string cpf;                 // CPF (11) ou CNPJ (14) dígitos; PII → mascarar em log
    SecureString otp;                // OTP do Bird-ID; NUNCA persiste (ADR-006)
    std::string scope{"signature_session"};  // ADR-008: reutilizável p/ desktop
    int lifetime{604800};            // segundos (máx 7d PF / 30d PJ); default 7d
    std::string provider;            // alias do provider (opcional; via user_discovery)

    // Move-only: contém SecureString (move-only). Impede cópia acidental de
    // segredos; o chamador constrói e move o request para o gateway.
    PwdAuthorizeRequest() = default;
    PwdAuthorizeRequest(PwdAuthorizeRequest&&) noexcept = default;
    PwdAuthorizeRequest& operator=(PwdAuthorizeRequest&&) noexcept = default;
    PwdAuthorizeRequest(const PwdAuthorizeRequest&) = delete;
    PwdAuthorizeRequest& operator=(const PwdAuthorizeRequest&) = delete;
};

struct PwdAuthorizeResponse {
    SecureString access_token;     // bearer de sessão (ADR-006: vai p/ keyring)
    int expires_in{0};             // validade em segundos (compõe expires_at)
    std::string provider;          // provider efetivamente resolvido
    std::string authorization;     // header "VCSchema ..." p/ falar com o CESS

    PwdAuthorizeResponse() = default;
    PwdAuthorizeResponse(PwdAuthorizeResponse&&) noexcept = default;
    PwdAuthorizeResponse& operator=(PwdAuthorizeResponse&&) noexcept = default;
    PwdAuthorizeResponse(const PwdAuthorizeResponse&) = delete;
    PwdAuthorizeResponse& operator=(const PwdAuthorizeResponse&) = delete;
};

// ---- sign_hash ------------------------------------------------------------

// OID do algoritmo de hash SHA-256 (default usado no fluxo).
inline constexpr std::string_view kOidSha256 = "2.16.840.1.101.3.4.2.1";

struct SignHashRequest {
    SecureString access_token;       // bearer da sessão ativa (ADR-006)
    std::string certificate_alias;   // alias do certificado (de certificate_discovery)
    std::string hash;                // hex do prepared_hash vindo do CESS (C3)
    std::string hash_algorithm{std::string(kOidSha256)};  // OID; default SHA-256
    std::string signature_format{"CMS"};  // "CMS" (detached, p/ join) ou "RAW"

    SignHashRequest() = default;
    SignHashRequest(SignHashRequest&&) noexcept = default;
    SignHashRequest& operator=(SignHashRequest&&) noexcept = default;
    SignHashRequest(const SignHashRequest&) = delete;
    SignHashRequest& operator=(const SignHashRequest&) = delete;
};

struct SignHashResponse {
    std::string certificate_alias;  // alias ecoado pelo Bird-ID
    SecureString raw_signature;     // base64 da assinatura (ADR-006: segredo)

    SignHashResponse() = default;
    SignHashResponse(SignHashResponse&&) noexcept = default;
    SignHashResponse& operator=(SignHashResponse&&) noexcept = default;
    SignHashResponse(const SignHashResponse&) = delete;
    SignHashResponse& operator=(const SignHashResponse&) = delete;
};

// ---- user_discovery -------------------------------------------------------

struct UserSlot {
    std::string slot_alias;   // alias do provider/slot p/ preencher provider no login
    std::string label;        // rótulo legível do certificado
};

struct UserDiscoveryResponse {
    std::vector<UserSlot> slots;
};

// ---- certificate_discovery ------------------------------------------------

struct CertificateInfo {
    std::string alias;  // alias do certificado (entra em sign_hash/CESS)
    std::string pem;    // PEM do certificado/cadeia (ADR-006: mascarar em log)
};

struct CertificateDiscoveryResponse {
    std::vector<CertificateInfo> certificates;
};

// ---- start_push -----------------------------------------------------------
// Inicia autenticação via Push Notification ou QR Code. Não requer OTP
// digitado — o usuário aprova no app Bird-ID no celular.

struct StartPushRequest {
    std::string client_id;
    SecureString client_secret;    // move-only por herança
    std::string cpf_cnpj;          // opcional — se fornecido, envia push notification
    std::string scope{"signature_session"};
    int lifetime{604800};
    std::string provider;          // opcional

    StartPushRequest() = default;
    StartPushRequest(StartPushRequest&&) noexcept = default;
    StartPushRequest& operator=(StartPushRequest&&) noexcept = default;
    StartPushRequest(const StartPushRequest&) = delete;
    StartPushRequest& operator=(const StartPushRequest&) = delete;
};

struct StartPushResponse {
    std::string challenge;      // identificador único do desafio
    std::string short_token;    // token de polling curto
    std::string qr_code;        // base64 ou URL do QR code para exibir
    int auth_ttl{120};          // segundos até o QR expirar
    bool notified{false};       // push enviada ao app do usuário
};

// poll_push_token: resultado do polling. 200 = autenticado. 4xx = aguardar.
struct PollPushResponse {
    SecureString access_token;   // bearer da sessão (move-only)
    int expires_in{0};
    std::string scope;
    std::string username;        // CPF autenticado

    PollPushResponse() = default;
    PollPushResponse(PollPushResponse&&) noexcept = default;
    PollPushResponse& operator=(PollPushResponse&&) noexcept = default;
    PollPushResponse(const PollPushResponse&) = delete;
    PollPushResponse& operator=(const PollPushResponse&) = delete;
};

// ---------------------------------------------------------------------------

class IBirdIdGateway {
public:
    virtual ~IBirdIdGateway() = default;

    // --- CANCELAMENTO COOPERATIVO (ADR-004, S15) ---------------------------
    // Cada método de rede recebe um std::stop_token como ÚLTIMO parâmetro
    // (defaulted {}); a implementação concreta o repassa ao IHttpClient
    // (CURLOPT_XFERINFOFUNCTION). Sinalizar o stop_source aborta a transferência
    // EM CURSO dentro da etapa. Default {} = sem cancelamento (call-sites antigos
    // seguem inalterados).

    // POST /v0/oauth/pwd_authorize. Autentica CPF+OTP e abre a sessão.
    [[nodiscard]] virtual std::expected<PwdAuthorizeResponse, ApiError>
    pwd_authorize(const PwdAuthorizeRequest& request, std::stop_token stop = {}) = 0;

    // POST /v0/oauth/signature. Assina o prepared_hash do documento.
    [[nodiscard]] virtual std::expected<SignHashResponse, ApiError>
    sign_hash(const SignHashRequest& request, std::stop_token stop = {}) = 0;

    // POST /v0/oauth/user-discovery. Descobre o provider/slots de um CPF/CNPJ.
    // Operação read-only; não exige sessão de usuário, MAS o contrato VERIFICADO
    // (S18a) exige client_id + client_secret no body (credenciais da APLICACAO).
    // O client_secret é SEGREDO: por const& SecureString (ADR-006 — sem cópia em
    // claro; nunca logado).
    [[nodiscard]] virtual std::expected<UserDiscoveryResponse, ApiError>
    user_discovery(std::string_view cpf_cnpj, std::string_view client_id,
                   const SecureString& client_secret,
                   std::stop_token stop = {}) = 0;

    // GET /v0/oauth/certificate-discovery. Lista certificados da sessão ativa.
    // access_token por const& (a sessão segue de posse do chamador).
    [[nodiscard]] virtual std::expected<CertificateDiscoveryResponse, ApiError>
    certificate_discovery(const SecureString& access_token,
                          std::stop_token stop = {}) = 0;

    // POST /v0/oauth/start. Inicia autenticação Push/QR sem OTP digitado.
    // Devolve o qr_code (exibir na UI) e o short_token (polling).
    [[nodiscard]] virtual std::expected<StartPushResponse, ApiError>
    start_push(const StartPushRequest& request, std::stop_token stop = {}) = 0;

    // GET /v0/oauth/token (polling). Passa o short_token como Bearer.
    // Retorna access_token quando aprovado; ApiError{202,...} se ainda pendente.
    // O caller faz polling com intervalo crescente até auth_ttl expirar.
    [[nodiscard]] virtual std::expected<PollPushResponse, ApiError>
    poll_push_token(std::string_view short_token, std::stop_token stop = {}) = 0;

protected:
    IBirdIdGateway() = default;
    IBirdIdGateway(const IBirdIdGateway&) = default;
    IBirdIdGateway(IBirdIdGateway&&) = default;
    IBirdIdGateway& operator=(const IBirdIdGateway&) = default;
    IBirdIdGateway& operator=(IBirdIdGateway&&) = default;
};

}  // namespace bids::core
