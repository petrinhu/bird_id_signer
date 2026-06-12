// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F2 — CurlHttpClient (Foundation / ADR-004, ADR-006).
//
// Wrapper libcurl para as chamadas Bird-ID Cloud e CESS. Implementa o contrato
// da porta bids::core::IHttpClient SEM herdá-la aqui (a herança é fechada em W3:
// `class CurlHttpClient : public core::IHttpClient`). Reutilizamos os tipos
// HttpResponse/HttpError/HttpErrorKind da própria interface para que sejam
// idênticos — nada de redefinir e arriscar incompatibilidade.
//
// Garantias de segurança fixas (ADR-006), sem toggle de desligar:
//   - TLS: VERIFYPEER=1, VERIFYHOST=2, mínimo TLS 1.2.
//   - CAINFO configurável (set_ca_info) só TROCA a âncora de confiança (CA
//     interna do CESS homolog), nunca relaxa a verificação.
//   - Timeouts de connect (10s) e total (60s) — sem espera infinita (ADR-004).
//   - VERBOSE proibido em release (default 0; só liga sob -DBIDS_CURL_VERBOSE).
//   - Cancelamento cooperativo via XFERINFOFUNCTION + stop_token (ADR-004).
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

class CurlHttpClient {
public:
    // Inicializa o ambiente libcurl (curl_global_init) na primeira instância e
    // um handle easy próprio. Lança std::runtime_error se a inicialização do
    // libcurl falhar (defeito de ambiente que o caller deve tratar).
    CurlHttpClient();
    ~CurlHttpClient();

    // Move-only: o handle libcurl é um recurso único e não copiável.
    CurlHttpClient(CurlHttpClient&&) noexcept;
    CurlHttpClient& operator=(CurlHttpClient&&) noexcept;
    CurlHttpClient(const CurlHttpClient&) = delete;
    CurlHttpClient& operator=(const CurlHttpClient&) = delete;

    // --- Contrato IHttpClient (assinaturas EXATAS — ver i_http_client.h) ---

    [[nodiscard]] std::expected<HttpResponse, HttpError> get(
        std::string_view url,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {});

    [[nodiscard]] std::expected<HttpResponse, HttpError> post_json(
        std::string_view url,
        std::string_view body,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {});

    [[nodiscard]] std::expected<HttpResponse, HttpError> post_multipart(
        std::string_view url,
        const std::filesystem::path& file_path,
        std::string_view field_name,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {});

    void set_ca_info(std::string_view ca_path);

private:
    // Implementação opaca (pimpl): isola <curl/curl.h> e o estado do handle do
    // header público, mantendo a Foundation desacoplada do tipo CURL*.
    struct Impl;
    Impl* impl_{nullptr};
};

}  // namespace bids::platform

#endif  // BIDS_PLATFORM_HTTP_CLIENT_H
