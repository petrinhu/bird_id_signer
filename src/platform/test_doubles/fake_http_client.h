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
        std::string method;  // "GET","POST_JSON","POST_MULTIPART","POST_MULTIPART_FORM"
        std::string url;
        std::string body;    // preenchido em POST_JSON (body JSON serializado)
        // POST_MULTIPART: file_path.string() gravado em body por conveniência
        std::string field;   // POST_MULTIPART: field_name do formulário (ex.: "document")
        // POST_MULTIPART_FORM (C7): uma entrada por parte, em forma asserível —
        // texto vira "<nome>=<valor>" (ex.: "type=CMS"); arquivo vira
        // "<nome>@<path>" (ex.: "signature@/tmp/sig.p7s"). Mantém o teste capaz de
        // verificar nomes/valores/paths sem expor o std::variant interno.
        std::vector<std::string> form_parts;
        // Cópia dos extra_headers passados (linha-a-linha, ex.: "Authorization: ...").
        // Aditivo (S13): permite asserir o header escolhido sem refatorar o fake; os
        // casos antigos que não inspecionam headers seguem inalterados.
        std::vector<std::string> headers;

        // Cópia do stop_token recebido NO MOMENTO da chamada (Q5b / ACHADO-Q2-FAKE-1).
        // std::stop_token é barato de copiar (referência contada ao stop_state) e
        // compartilha o mesmo estado do source — observar stop_requested() aqui
        // reflete o source original. Capturamos o token (e não só um bool) para que
        // o teste prove a PROPAGAÇÃO do cancelamento cooperativo ponta-a-ponta
        // (ADR-004): o stop_token que o chamador passou é o MESMO que chega à
        // camada HTTP. Default {} (sem stop associado) ⇒ stop_possible()==false.
        std::stop_token stop;

        // true se a chamada recebeu um stop_token ASSOCIADO a um stop_source (i.e.,
        // o cancelamento cooperativo está cabeado até aqui). Com o default {} do
        // contrato, não há source associado ⇒ false. É a asserção central de "o
        // token chegou à camada HTTP" (distingue "token propagado" de "default").
        [[nodiscard]] bool stop_possible() const noexcept {
            return stop.stop_possible();
        }

        // true se, no instante da chamada, o cancelamento JÁ havia sido pedido no
        // source. Como o token compartilha o estado do source, isto continua válido
        // mesmo se inspecionado depois — mas o caso de uso típico é checar logo
        // após a chamada que abortou cedo.
        [[nodiscard]] bool stop_requested() const noexcept {
            return stop.stop_requested();
        }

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

        // true se ALGUMA parte do multipart-form capturada é EXATAMENTE `part`
        // (ex.: "type=CMS", "signature@/tmp/x.p7s"). Conveniência p/ os testes do
        // C7 (validate_signature) asserirem nomes/valores/paths das partes.
        [[nodiscard]] bool has_form_part(std::string_view part) const {
            for (const auto& fp : form_parts) {
                if (fp == part) {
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
        std::stop_token stop = {}) override {
        calls_.push_back(Call{"GET", std::string(url), {}, {}, {},
                              copy_headers(extra_headers), std::move(stop)});
        return dequeue();
    }

    [[nodiscard]] std::expected<bids::core::HttpResponse, bids::core::HttpError>
    post_json(std::string_view url,
              std::string_view body,
              std::span<const std::string> extra_headers = {},
              std::stop_token stop = {}) override {
        calls_.push_back(Call{"POST_JSON", std::string(url), std::string(body),
                              {}, {}, copy_headers(extra_headers),
                              std::move(stop)});
        return dequeue();
    }

    [[nodiscard]] std::expected<bids::core::HttpResponse, bids::core::HttpError>
    post_multipart(std::string_view url,
                   const std::filesystem::path& file_path,
                   std::string_view field_name,
                   std::span<const std::string> extra_headers = {},
                   std::stop_token stop = {}) override {
        calls_.push_back(Call{"POST_MULTIPART", std::string(url),
                              file_path.string(), std::string(field_name), {},
                              copy_headers(extra_headers), std::move(stop)});
        return dequeue();
    }

    [[nodiscard]] std::expected<bids::core::HttpResponse, bids::core::HttpError>
    post_multipart_form(std::string_view url,
                        std::span<const bids::core::MultipartPart> parts,
                        std::span<const std::string> extra_headers = {},
                        std::stop_token stop = {}) override {
        Call c{"POST_MULTIPART_FORM", std::string(url), {}, {}, {},
               copy_headers(extra_headers), std::move(stop)};
        // Serializa cada parte em forma asserível (texto "nome=valor"; arquivo
        // "nome@path"). O fake não envia nada — só registra o que receberia.
        for (const bids::core::MultipartPart& p : parts) {
            if (const auto* txt =
                    std::get_if<bids::core::MultipartPart::Text>(&p.content)) {
                c.form_parts.push_back(p.name + "=" + txt->value);
            } else {
                const auto& file =
                    std::get<bids::core::MultipartPart::File>(p.content);
                c.form_parts.push_back(p.name + "@" + file.path.string());
            }
        }
        calls_.push_back(std::move(c));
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
