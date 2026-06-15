// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F2/F2b/S2 — CurlHttpClient (Foundation / ADR-004, ADR-005, ADR-006).
//
// Wrapper libcurl para as chamadas Bird-ID Cloud e CESS. Implementa (e herda —
// fechado em W3) a porta bids::core::IHttpClient. Reutilizamos os tipos
// HttpResponse/HttpError/HttpErrorKind da própria interface para que sejam
// idênticos — nada de redefinir e arriscar incompatibilidade.
//
// Garantias de segurança fixas (ADR-006), sem toggle de desligar:
//   - TLS: VERIFYPEER=1, VERIFYHOST=2, mínimo TLS 1.2.
//   - CAINFO configurável (set_ca_info) só TROCA a âncora de confiança (CA
//     interna do CESS homolog), nunca relaxa a verificação.
//   - Public-key pinning opcional (S2): set_pinned_pubkey() liga
//     CURLOPT_PINNEDPUBLICKEY. Rotação documentada em docs/security-pinning.md.
//   - Timeouts de connect (10s) e total (60s) — sem espera infinita (ADR-004).
//   - VERBOSE proibido em release (default 0; só liga sob -DBIDS_CURL_VERBOSE).
//   - Cancelamento cooperativo via XFERINFOFUNCTION + stop_token (ADR-004).
//
// Resiliência (F2b / ADR-005): retry com backoff exponencial + jitter APENAS em
// GET (idempotente) e APENAS para erros transientes de transporte (Network /
// Timeout). 4xx/5xx são RESPOSTAS válidas do servidor (HttpResponse) e nunca
// disparam retry aqui; POST nunca tem retry automático (não idempotente).
//
// Semântica de retorno (igual ao contrato da porta): 2xx/4xx/5xx => HttpResponse
// com o status cru (o gateway interpreta o corpo; CESS retorna 201 em GET — C3).
// HttpError fica para falhas ABAIXO do HTTP: rede, TLS, timeout, cancelamento.

#ifndef BIDS_PLATFORM_HTTP_CLIENT_H
#define BIDS_PLATFORM_HTTP_CLIENT_H

#include <expected>
#include <filesystem>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>

// Tipos do contrato (HttpResponse/HttpError/HttpErrorKind/IHttpClient).
// Incluído por caminho relativo a src/ (o target adiciona ${CMAKE_SOURCE_DIR}/src
// ao include path). Não redefinimos esses tipos: usamos os mesmos da porta.
#include "core/interfaces/i_http_client.h"

namespace bids::platform {

// Reexporta os tipos da porta no namespace da Foundation por conveniência de
// uso interno. São aliases — o tipo subjacente é exatamente bids::core::*.
using bids::core::HttpError;
using bids::core::HttpErrorKind;
using bids::core::HttpResponse;

// Monta uma linha de header "Authorization: Bearer <token>" pronta para o span
// de extra_headers. Helper utilitário (o token vem de SecureString::view() no
// call site; aqui só formata a linha).
[[nodiscard]] std::string make_bearer_header(std::string_view token);

// F2b — Política de retry para GET idempotente (ADR-005). O delay da tentativa
// `n` (0-based) é: min(initial_delay_ms * 2^n + jitter(0..initial_delay_ms),
// max_delay_ms). max_retries = tentativas ADICIONAIS após a primeira.
struct RetryPolicy {
    int max_retries{3};
    int initial_delay_ms{200};
    int max_delay_ms{5000};
};

class CurlHttpClient : public core::IHttpClient {
public:
    // Inicializa o ambiente libcurl (curl_global_init) na primeira instância e
    // um handle easy próprio. Lança std::runtime_error se a inicialização do
    // libcurl falhar (defeito de ambiente que o caller deve tratar).
    CurlHttpClient();
    ~CurlHttpClient() override;

    // Move-only: o handle libcurl é um recurso único e não copiável.
    CurlHttpClient(CurlHttpClient&&) noexcept;
    CurlHttpClient& operator=(CurlHttpClient&&) noexcept;
    CurlHttpClient(const CurlHttpClient&) = delete;
    CurlHttpClient& operator=(const CurlHttpClient&) = delete;

    // --- Contrato IHttpClient (assinaturas EXATAS — ver i_http_client.h) ---

    [[nodiscard]] std::expected<HttpResponse, HttpError> get(
        std::string_view url,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {}) override;

    [[nodiscard]] std::expected<HttpResponse, HttpError> post_json(
        std::string_view url,
        std::string_view body,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {}) override;

    [[nodiscard]] std::expected<HttpResponse, HttpError> post_multipart(
        std::string_view url,
        const std::filesystem::path& file_path,
        std::string_view field_name,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {}) override;

    [[nodiscard]] std::expected<HttpResponse, HttpError> post_multipart_form(
        std::string_view url,
        std::span<const core::MultipartPart> parts,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {}) override;

    void set_ca_info(std::string_view ca_path) override;

    // F2b — Substitui a política de retry padrão. Aplica-se apenas a GET;
    // POST nunca tem retry automático (não idempotente — ADR-005).
    void set_retry_policy(RetryPolicy p) noexcept;

    // S2 — Public-key pinning. Ver IHttpClient::set_pinned_pubkey.
    void set_pinned_pubkey(std::string_view sha256_b64) override;

private:
    RetryPolicy retry_policy_{};  // F2b — política ativa (padrão: 3 retries, 200/5000ms)
    // Implementação opaca (pimpl): isola <curl/curl.h> e o estado do handle do
    // header público, mantendo a Foundation desacoplada do tipo CURL*.
    struct Impl;
    Impl* impl_{nullptr};  // deve aparecer DEPOIS de retry_policy_ no layout (ordem de declaração)
};

}  // namespace bids::platform

#endif  // BIDS_PLATFORM_HTTP_CLIENT_H
