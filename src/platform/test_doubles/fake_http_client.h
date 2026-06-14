// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// FakeHttpClient — test double para IHttpClient (F4b).
//
// Permite configurar filas de respostas (HttpResponse) e erros (HttpError).
// Cada chamada a get/post_json/post_multipart consome um item da fila FIFO.
// Se a fila estiver vazia, retorna HttpError{HttpErrorKind::Other, "queue empty"}.
// Registra todas as chamadas em calls() para asserts nos testes (POST_MULTIPART
// grava file_path.string() em body e o field_name do formulário em field).
//
// set_pinned_pubkey() é no-op: antecipa a interface do S2 sem quebrar testes atuais.

#include <deque>
#include <expected>
#include <filesystem>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "core/interfaces/i_http_client.h"

namespace bids::platform::test_doubles {

class FakeHttpClient : public bids::core::IHttpClient {
public:
    // Registro de uma chamada realizada ao fake.
    struct Call {
        std::string method;  // "GET", "POST_JSON", "POST_MULTIPART"
        std::string url;
        std::string body;    // preenchido em POST_JSON (body JSON serializado)
        // POST_MULTIPART: file_path.string() gravado em body por conveniência
        std::string field;   // POST_MULTIPART: field_name do formulário (ex.: "document")
        // Cópia dos extra_headers passados (linha-a-linha, ex.: "Authorization: ...").
        // Aditivo (S13): permite asserir o header escolhido sem refatorar o fake; os
        // casos antigos que não inspecionam headers seguem inalterados.
        std::vector<std::string> headers;

        // true se ALGUM header capturado contém `needle` como substring. Conveniência
        // p/ testes do header de auth (S13) — evita varrer o vetor no caso de uso.
        [[nodiscard]] bool has_header_containing(std::string_view needle) const {
            for (const auto& h : headers) {
                if (h.find(needle) != std::string::npos) {
                    return true;
                }
            }
            return false;
        }
    };

    // Enfileira uma resposta bem-sucedida para a próxima chamada.
    void push_response(bids::core::HttpResponse r) {
        queue_.push_back(std::move(r));
    }

    // Enfileira um erro de transporte para a próxima chamada.
    void push_error(bids::core::HttpError e) {
        queue_.push_back(std::move(e));
    }

    // Retorna todas as chamadas feitas até o momento (na ordem).
    [[nodiscard]] const std::vector<Call>& calls() const noexcept {
        return calls_;
    }

    // Limpa filas e histórico de chamadas (útil para reutilizar o fake entre casos).
    void reset() {
        queue_.clear();
        calls_.clear();
    }

    // ---- IHttpClient --------------------------------------------------------

    [[nodiscard]] std::expected<bids::core::HttpResponse, bids::core::HttpError>
    get(std::string_view url,
        std::span<const std::string> extra_headers = {},
        std::stop_token /*stop*/ = {}) override {
        calls_.push_back(Call{"GET", std::string(url), {}, {},
                              copy_headers(extra_headers)});
        return dequeue();
    }

    [[nodiscard]] std::expected<bids::core::HttpResponse, bids::core::HttpError>
    post_json(std::string_view url,
              std::string_view body,
              std::span<const std::string> extra_headers = {},
              std::stop_token /*stop*/ = {}) override {
        calls_.push_back(Call{"POST_JSON", std::string(url), std::string(body),
                              {}, copy_headers(extra_headers)});
        return dequeue();
    }

    [[nodiscard]] std::expected<bids::core::HttpResponse, bids::core::HttpError>
    post_multipart(std::string_view url,
                   const std::filesystem::path& file_path,
                   std::string_view field_name,
                   std::span<const std::string> extra_headers = {},
                   std::stop_token /*stop*/ = {}) override {
        calls_.push_back(Call{"POST_MULTIPART", std::string(url),
                              file_path.string(), std::string(field_name),
                              copy_headers(extra_headers)});
        return dequeue();
    }

    // No-op: configura CA de âncora; sem efeito no fake.
    void set_ca_info(std::string_view /*ca_path*/) override {}

    // No-op: antecipa interface do S2 (public-key pinning); sem efeito no fake.
    void set_pinned_pubkey(std::string_view /*pubkey*/) override {}

private:
    // Copia o span de headers para um vetor próprio (o span aponta p/ buffer do
    // chamador, efêmero; o registro de Call precisa de cópia própria).
    [[nodiscard]] static std::vector<std::string> copy_headers(
        std::span<const std::string> hs) {
        return std::vector<std::string>(hs.begin(), hs.end());
    }

    using QueueItem =
        std::variant<bids::core::HttpResponse, bids::core::HttpError>;

    std::deque<QueueItem> queue_;
    std::vector<Call> calls_;

    std::expected<bids::core::HttpResponse, bids::core::HttpError> dequeue() {
        if (queue_.empty()) {
            return std::unexpected(bids::core::HttpError{
                bids::core::HttpErrorKind::Other, "FakeHttpClient: queue empty", 0});
        }
        QueueItem item = std::move(queue_.front());
        queue_.pop_front();
        if (std::holds_alternative<bids::core::HttpResponse>(item)) {
            return std::get<bids::core::HttpResponse>(std::move(item));
        }
        return std::unexpected(std::get<bids::core::HttpError>(std::move(item)));
    }
};

}  // namespace bids::platform::test_doubles
