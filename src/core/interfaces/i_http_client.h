// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// IHttpClient — porta para chamadas HTTP (Back / ADR-001).
//
// Contrato implementado pela Foundation com CurlHttpClient (F2), sobre libcurl.
// As assinaturas abaixo são EXATAS por contrato: o CurlHttpClient em
// src/platform/ foi escrito em paralelo com elas, e em W3 basta declarar
//     class CurlHttpClient : public IHttpClient
// sem alterar nenhuma assinatura. Não mudar tipos/ordem/defaults sem alinhar a
// Foundation.
//
// Garantias que a IMPLEMENTAÇÃO concreta deve honrar (documentadas aqui porque
// fazem parte do contrato observável da porta — ADR-006 / ADR-004 / F2):
//   - TLS hardened SEMPRE: VERIFYPEER=1 + VERIFYHOST=2, sem toggle de desligar;
//     TLS 1.2 mínimo; CA configurável via set_ca_info (CESS homolog usa CA
//     interna). Falha de verificação ⇒ HttpError{TlsError}.
//   - Timeouts de connect e read configurados (sem espera infinita).
//   - Cancelamento cooperativo: o stop_token é ligado ao CURLOPT_XFERINFOFUNCTION;
//     ao ser sinalizado, a transferência em curso aborta ⇒ HttpError{Cancelled}.
//   - Família 2xx INTEIRA é "sucesso de transporte": o CESS retorna 201 em
//     alguns GET (ver C3). Esta porta NÃO interpreta o corpo — devolve o
//     status_code cru em HttpResponse e deixa o gateway decidir. Um 4xx/5xx
//     ainda é HttpResponse (não HttpError): erro de transporte ≠ erro de
//     aplicação. HttpError fica reservado para falhas abaixo do HTTP (rede, TLS,
//     timeout, cancelamento).
//
// O método set_ca_info NÃO é thread-safe em relação a chamadas concorrentes; o
// padrão de uso é configurar a CA uma vez na construção/inicialização, antes de
// emitir requisições.

#include <expected>
#include <filesystem>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <variant>

namespace bids::core {

// Resposta de transporte bem-sucedido (a conexão completou e houve resposta
// HTTP). status_code pode ser 2xx/4xx/5xx — interpretação é do gateway.
struct HttpResponse {
    int status_code{0};  // value-init (defensivo; cppcheck uninitMemberVarNoCtor)
    std::string body;
};

// Classe de falha ABAIXO da camada de aplicação HTTP.
enum class HttpErrorKind {
    Network,   // DNS, recusa de conexão, reset, host inalcançável
    Timeout,   // estourou connect/read timeout
    TlsError,  // verificação de certificado/host/cadeia falhou (ADR-006)
    Cancelled, // stop_token sinalizado durante a transferência (ADR-004)
    Other,
};

struct HttpError {
    HttpErrorKind kind{};  // value-init (defensivo; cppcheck uninitMemberVarNoCtor)
    std::string message;  // detalhe sanitizável; sem segredos/PII (ADR-006)
    int curl_code{0};     // CURLcode bruto para diagnóstico (0 = não aplicável)
};

// Parte de um formulário multipart/form-data GENÉRICO (C7 — validator-service).
// O post_multipart de arquivo único (C2/upload) não cobre o /validator-service,
// que combina um campo de TEXTO (type) com um ou DOIS arquivos (signature, e
// document só em detached). Em vez de relaxar post_multipart, modelamos cada
// parte como um sum type explícito (texto OU arquivo), sem flag mágica:
//   - Text:  campo de formulário com valor inline (ex.: type="CMS"). NÃO é
//            segredo no caso do validator (só "CMS"/"CAdES"); a implementação
//            ainda assim não o loga.
//   - File:  campo de formulário cujo conteúdo é STREAMING de um arquivo do
//            disco (curl_mime_filedata) — não carrega em RAM (igual ao C2).
// O `name` é o nome do campo do formulário (ex.: "type", "signature", "document").
struct MultipartPart {
    // Conteúdo textual inline da parte (campo de formulário simples).
    struct Text {
        std::string value;
    };
    // Caminho de um arquivo do disco a ser anexado (streaming, sem carregar em RAM).
    struct File {
        std::filesystem::path path;
    };

    std::string name;                       // nome do campo do formulário
    std::variant<Text, File> content;       // texto inline OU arquivo (sum type)

    [[nodiscard]] static MultipartPart text(std::string name, std::string value) {
        return MultipartPart{std::move(name), Text{std::move(value)}};
    }
    [[nodiscard]] static MultipartPart file(std::string name,
                                            std::filesystem::path path) {
        return MultipartPart{std::move(name), File{std::move(path)}};
    }
};

class IHttpClient {
public:
    virtual ~IHttpClient() = default;

    // GET idempotente. extra_headers são linhas completas "Nome: valor"
    // (ex.: "Authorization: Bearer ...") — a porta não as interpreta.
    [[nodiscard]] virtual std::expected<HttpResponse, HttpError> get(
        std::string_view url,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {}) = 0;

    // POST com corpo JSON. A implementação envia Content-Type: application/json;
    // body é o JSON já serializado (F3). Não idempotente em geral — sem retry
    // automático (ADR-005: retry só em GET idempotente).
    [[nodiscard]] virtual std::expected<HttpResponse, HttpError> post_json(
        std::string_view url,
        std::string_view body,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {}) = 0;

    // POST multipart/form-data com um arquivo (upload ao CESS — C2). field_name
    // é o nome do campo do formulário (ex.: "document"). A implementação faz
    // streaming do arquivo (não carrega tudo em RAM) e respeita o stop_token.
    [[nodiscard]] virtual std::expected<HttpResponse, HttpError> post_multipart(
        std::string_view url,
        const std::filesystem::path& file_path,
        std::string_view field_name,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {}) = 0;

    // POST multipart/form-data GENÉRICO com N partes (texto e/ou arquivo) —
    // validação ao CESS (C7 / /validator-service). Generaliza post_multipart (que
    // é o caso especial de uma única parte File): aqui o caller combina campos de
    // texto (ex.: type="CMS") com um ou dois arquivos (signature, document). A
    // implementação faz STREAMING das partes File (não carrega em RAM) e respeita
    // o stop_token, idêntico ao post_multipart. As partes são apontadas por um
    // span (vivem na stack do caller durante a chamada).
    [[nodiscard]] virtual std::expected<HttpResponse, HttpError> post_multipart_form(
        std::string_view url,
        std::span<const MultipartPart> parts,
        std::span<const std::string> extra_headers = {},
        std::stop_token stop = {}) = 0;

    // Define o caminho do bundle de CA (CURLOPT_CAINFO) para o handshake TLS.
    // Necessário para a CA interna do CESS de homologação. NÃO desliga
    // verificação — apenas troca a âncora de confiança (ADR-006).
    virtual void set_ca_info(std::string_view ca_path) = 0;

    // S2 — Public-key pinning (ADR-006). sha256_b64 é o fingerprint SHA-256 do
    // Subject Public Key Info (SPKI) do servidor, codificado em base64 padrão
    // (ex.: "abc123=="). A implementação antepõe "sha256//" e configura
    // CURLOPT_PINNEDPUBLICKEY no libcurl. Uma falha de pinning resulta em
    // HttpError{TlsError} (CURLE_SSL_PINNEDPUBKEYNOTMATCH).
    //
    // String vazia desabilita o pinning (estado padrão — verificação TLS
    // convencional segue ativa). Chamar antes de emitir requests; não é
    // thread-safe em relação a calls concorrentes.
    virtual void set_pinned_pubkey(std::string_view sha256_b64) = 0;

protected:
    IHttpClient() = default;
    IHttpClient(const IHttpClient&) = default;
    IHttpClient(IHttpClient&&) = default;
    IHttpClient& operator=(const IHttpClient&) = default;
    IHttpClient& operator=(IHttpClient&&) = default;
};

}  // namespace bids::core
