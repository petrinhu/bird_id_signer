// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A3 — CessGateway (Foundation / ADR-001, ADR-006). Ver cess_gateway.h.
//
// W5: infraestrutura de auth (Bearer/VCSchema/Basic), revoke_session() e stubs
// 501 para os 5 métodos restantes (create/upload/get/join/download → C1-C6).

#include "platform/cess_gateway.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <system_error>
#include <utility>

#include <nlohmann/json.hpp>

#include "platform/json_utils.h"
#include "platform/redactor.h"

namespace bids::platform {

namespace {

using bids::core::CessError;
using bids::core::HttpError;
using bids::core::HttpErrorKind;
using bids::core::HttpResponse;

// 2xx INTEIRO é sucesso de transporte. O CESS responde 201 em vários endpoints
// (anomalia de contrato — ver i_cess_gateway.h / i_http_client.h / C3); por isso
// NUNCA comparar status == 200. Interpretação do corpo fica para cada método.
[[nodiscard]] bool is_success(int status) noexcept {
    return status >= 200 && status < 300;
}

// Monta "{base_url}{path}" com path começando por '/'. Remove uma barra final
// defensiva do base_url para tolerar configuração com barra
// ("http://cess.local/" + "/revoke").
[[nodiscard]] std::string endpoint(std::string_view base, std::string_view path) {
    std::string url{base};
    if (!url.empty() && url.back() == '/') {
        url.pop_back();
    }
    url.append(path);
    return url;
}

// base64 padrão (RFC 4648, charset A-Z a-z 0-9 + /). Usado para os headers de
// autorização Basic/VCSchema. Padding com '='. Sem variante URL-safe (Bearer e
// VCSchema do CESS usam base64 padrão).
[[nodiscard]] std::string base64_encode(std::string_view input) {
    static constexpr std::string_view kTable =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((input.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < input.size(); i += 3) {
        unsigned char b0 = static_cast<unsigned char>(input[i]);
        unsigned char b1 =
            (i + 1 < input.size()) ? static_cast<unsigned char>(input[i + 1]) : 0;
        unsigned char b2 =
            (i + 2 < input.size()) ? static_cast<unsigned char>(input[i + 2]) : 0;
        out += kTable[(b0 >> 2) & 0x3F];
        out += kTable[((b0 << 4) | (b1 >> 4)) & 0x3F];
        out += (i + 1 < input.size()) ? kTable[((b1 << 2) | (b2 >> 6)) & 0x3F] : '=';
        out += (i + 2 < input.size()) ? kTable[b2 & 0x3F] : '=';
    }
    return out;
}

// DocumentType -> campo "type" do CESS. Sum type do domínio mapeado aqui na
// borda; o resto do código nunca lida com a string mágica (ver i_cess_gateway.h).
[[nodiscard]] std::string_view
document_type_string(bids::core::DocumentType type) noexcept {
    using bids::core::DocumentType;
    switch (type) {
        case DocumentType::PdfSignature:  return "PDFSignature";
        case DocumentType::CmsAttached:   return "CMS-attached";
        case DocumentType::CmsDetached:   return "CMS-detached";
        case DocumentType::CAdESAttached: return "CAdES-attached";
        case DocumentType::CAdESDetached: return "CAdES-detached";
        case DocumentType::PAdES:         return "PAdES";
        case DocumentType::XAdES:         return "XAdES";
    }
    // Inalcançável: enum fechado e switch exaustivo (sem default, p/ o compilador
    // alertar se um membro novo for adicionado). Fallback defensivo mesmo assim.
    return "PDFSignature";
}

// signature_settings só é honrado pelo CESS em assinatura visível de PDF
// (PDFSignature/PAdES). Para os demais tipos o campo é omitido inteiramente.
[[nodiscard]] bool supports_visible_signature(
    bids::core::DocumentType type) noexcept {
    using bids::core::DocumentType;
    return type == DocumentType::PdfSignature || type == DocumentType::PAdES;
}

}  // namespace

// ---------------------------------------------------------------------------

CessGateway::CessGateway(std::shared_ptr<bids::core::IHttpClient> http,
                         bids::platform::ILogger* logger,
                         std::string base_url,
                         std::uint64_t max_upload_bytes)
    : http_(std::move(http)),
      logger_(logger),
      base_url_(std::move(base_url)),
      max_upload_bytes_(max_upload_bytes) {}

// ---- auth state -----------------------------------------------------------

void CessGateway::set_access_token(bids::shared::SecureString token) {
    access_token_ = std::move(token);
}

void CessGateway::clear_access_token() {
    access_token_.clear();
}

// ---- auth header builders -------------------------------------------------

std::string CessGateway::bearer_header() const {
    // SecureString::view() é estável enquanto o objeto vive; a string montada
    // aqui contém o segredo e é efêmera (vai para o array de headers do request,
    // nunca para log).
    return "Authorization: Bearer " + std::string(access_token_.view());
}

std::string CessGateway::vcschema_header(std::string_view username,
                                         const bids::shared::SecureString& token) {
    std::string payload;
    payload.reserve(username.size() + 1 + token.size());
    payload.append(username);
    payload.push_back('|');
    payload.append(token.view());
    return "Authorization: VCSchema " + base64_encode(payload);
}

std::string CessGateway::basic_header(std::string_view username,
                                      std::string_view otp) {
    std::string payload;
    payload.reserve(username.size() + 1 + otp.size());
    payload.append(username);
    payload.push_back(':');
    payload.append(otp);
    return "Authorization: Basic " + base64_encode(payload);
}

// ---- error mappers --------------------------------------------------------

CessError CessGateway::transport_error(const HttpError& err,
                                       std::string_view context) {
    std::string kind;
    switch (err.kind) {
        case HttpErrorKind::Network:   kind = "rede indisponível";        break;
        case HttpErrorKind::Timeout:   kind = "tempo de espera esgotado"; break;
        case HttpErrorKind::TlsError:  kind = "falha de verificação TLS"; break;
        case HttpErrorKind::Cancelled: kind = "operação cancelada";       break;
        case HttpErrorKind::Other:     kind = "falha de transporte";      break;
    }
    std::string msg =
        "CESS " + std::string(context) + ": " + kind + ": " + err.message;
    return CessError{0, Redactor::sanitize(msg), {}};
}

CessError CessGateway::http_status_error(const HttpResponse& resp,
                                         std::string_view context) {
    return CessError{
        resp.status_code,
        Redactor::sanitize("CESS " + std::string(context) + ": HTTP " +
                           std::to_string(resp.status_code)),
        Redactor::sanitize(resp.body),
    };
}

CessError CessGateway::local_error(std::string_view context,
                                   std::string_view reason) {
    std::string msg =
        "CESS " + std::string(context) + ": " + std::string(reason);
    return CessError{0, Redactor::sanitize(msg), {}};
}

CessError CessGateway::not_implemented(std::string_view method) {
    return CessError{501,
                     "CessGateway::" + std::string(method) +
                         " not yet implemented (W5 stub)",
                     {}};
}

// ---------------------------------------------------------------------------
// revoke_session — POST /revoke
// ---------------------------------------------------------------------------
std::expected<void, CessError>
CessGateway::revoke_session(const bids::shared::SecureString& access_token) {
    if (logger_) {
        logger_->info("revoke_session: revogando sessão no CESS");
    }

    // Corpo: {"token": "<access_token>"}. Contém o segredo e é descartado ao fim
    // do método (nunca logado).
    nlohmann::json j{{"token", std::string(access_token.view())}};
    const std::string url = endpoint(base_url_, "/revoke");
    const std::string body = j.dump();

    // Header de auth Bearer com o mesmo token (efêmero, fora de log).
    const std::string auth =
        "Authorization: Bearer " + std::string(access_token.view());
    std::array<std::string, 1> headers{auth};

    auto res = http_->post_json(url, body, std::span<const std::string>(headers));
    if (!res) {
        CessError err = transport_error(res.error(), "revoke_session");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        CessError err = http_status_error(resp, "revoke_session");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // Sucesso de transporte. Confirma o corpo {"revoked": true} quando presente;
    // alguns ambientes podem responder 2xx sem corpo estruturado — nesse caso o
    // 2xx já basta (o CESS efetivou o revoke), mas um corpo explícito
    // {"revoked": false} é tratado como falha de aplicação.
    if (auto parsed = bids::json::parse_safe(resp.body); parsed) {
        if (auto revoked = bids::json::get_bool(*parsed, "revoked"); revoked) {
            if (!*revoked) {
                CessError err{resp.status_code,
                              Redactor::sanitize(
                                  "revoke_session: CESS retornou revoked=false"),
                              Redactor::sanitize(resp.body)};
                if (logger_) logger_->error(err.message);
                return std::unexpected(std::move(err));
            }
        }
        // Campo ausente em 2xx: aceitar (revoke efetivado pelo status).
    }

    if (logger_) {
        logger_->info("revoke_session: sessão revogada");
    }
    return {};
}

// ---------------------------------------------------------------------------
// create_transaction — POST /signature-service  (C1)
// ---------------------------------------------------------------------------
std::expected<bids::core::CreateTransactionResponse, CessError>
CessGateway::create_transaction(
    const bids::core::CreateTransactionRequest& request) {
    if (logger_) {
        // type é metadado de contrato (não-segredo); alias real fica fora do log.
        logger_->info(Redactor::sanitize(
            "create_transaction: criando transação no CESS (type=" +
            std::string(document_type_string(request.type)) + ")"));
    }

    // Corpo fixo da transação. documents_source=UPLOAD_REFERENCE: o documento
    // chega depois via file-transfer (C2). mode=async: o CESS prepara o hash de
    // forma assíncrona; get_transaction (C3) faz o polling do prepared_hash.
    nlohmann::json body{
        {"certificate_alias", request.certificate_alias},
        {"type", document_type_string(request.type)},
        {"hash_algorithm", request.hash_algorithm},
        {"mode", "async"},
        {"documents_source", "UPLOAD_REFERENCE"},
        {"policy", request.policy},
        {"auto_fix_document", true},
    };

    // signature_settings só vai no payload em PDF visível (PDFSignature/PAdES) E
    // quando o caller forneceu opções. Demais tipos: campo omitido (nem null).
    if (request.signature_settings && supports_visible_signature(request.type)) {
        const bids::core::SignatureSettings& s = *request.signature_settings;
        nlohmann::json setting{
            {"id", s.id},
            {"contact", s.contact},
            {"location", s.location},
            {"reason", s.reason},
            {"visible_signature", s.visible},
            {"visible_sign_page", s.sign_page},
            {"visible_sign_x", s.sign_x},
            {"visible_sign_y", s.sign_y},
            {"visible_sign_width", s.sign_width},
            {"visible_sign_height", s.sign_height},
        };
        // Rubrica é opcional: só emite o campo quando há data URI (evita string
        // vazia que o CESS poderia interpretar como imagem inválida).
        if (!s.image_data_uri.empty()) {
            setting["visible_sign_img"] = s.image_data_uri;
        }
        body["signature_settings"] = nlohmann::json::array({std::move(setting)});
    }

    const std::string url = endpoint(base_url_, "/signature-service");
    const std::string payload = body.dump();

    // Bearer com o token de sessão (efêmero, nunca logado — ADR-006). Accept
    // explícito; Content-Type é injetado pelo post_json.
    std::array<std::string, 2> headers{bearer_header(),
                                       "Accept: application/json"};

    auto res = http_->post_json(url, payload,
                                std::span<const std::string>(headers));
    if (!res) {
        CessError err = transport_error(res.error(), "create_transaction");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        CessError err = http_status_error(resp, "create_transaction");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto parsed = bids::json::parse_safe(resp.body);
    if (!parsed) {
        CessError err{resp.status_code,
                      Redactor::sanitize("create_transaction: resposta JSON "
                                         "inválida: " + parsed.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // tcn e certificate_alias são obrigatórios: sem o tcn não há como seguir o
    // pipeline (upload/get/join). Ausência => contrato quebrado, falha cedo.
    auto tcn = bids::json::get_string(*parsed, "tcn");
    if (!tcn) {
        CessError err{resp.status_code,
                      Redactor::sanitize("create_transaction: " + tcn.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto cert_alias = bids::json::get_string(*parsed, "certificate_alias");
    if (!cert_alias) {
        CessError err{resp.status_code,
                      Redactor::sanitize("create_transaction: " +
                                         cert_alias.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    if (logger_) {
        // tcn é UUID (não-segredo, identifica a transação no log p/ correlação);
        // certificate_alias carrega CPF/CN — fica fora do log (ADR-006).
        logger_->info(Redactor::sanitize(
            "create_transaction: transação criada (tcn=" + *tcn + ")"));
    }

    return bids::core::CreateTransactionResponse{
        .tcn = std::move(*tcn),
        .certificate_alias = std::move(*cert_alias),
    };
}

// ---------------------------------------------------------------------------
// upload_document — POST /file-transfer/<tcn>/eot/<sig_id>  (C2)
// ---------------------------------------------------------------------------
std::expected<bids::core::UploadResult, CessError>
CessGateway::upload_document(std::string_view tcn,
                             std::string_view file_path,
                             std::string_view sig_id) {
    // --- Validação de borda (fail-fast, ANTES de qualquer HTTP) --------------
    // O conteúdo pode ser PII (doc médico): NUNCA logamos o path nem o conteúdo
    // (um caminho pode conter nome de paciente). Logamos só metadados de
    // contrato (tcn/sig_id), sanitizados (ADR-006).
    if (file_path.empty()) {
        CessError err = local_error("upload_document", "caminho de arquivo vazio");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const std::filesystem::path path{file_path};

    // status()/file_size() podem falhar (permissão, race); usamos a sobrecarga
    // com error_code para nunca lançar — tratamos a falha como "ilegível".
    std::error_code ec;
    const auto st = std::filesystem::status(path, ec);
    if (ec || !std::filesystem::exists(st)) {
        CessError err =
            local_error("upload_document", "arquivo inexistente ou inacessível");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    if (!std::filesystem::is_regular_file(st)) {
        CessError err =
            local_error("upload_document", "caminho não é um arquivo regular");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const std::uintmax_t size = std::filesystem::file_size(path, ec);
    if (ec) {
        CessError err = local_error("upload_document",
                                    "não foi possível ler o tamanho do arquivo");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    if (size == 0) {
        CessError err = local_error("upload_document", "arquivo vazio (0 bytes)");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }
    // Teto de tamanho (defense-in-depth anti-DoS — C2/S5). Limite inclusivo:
    // tamanho == teto é aceito; só estritamente acima é recusado. Comparamos em
    // uint64 (file_size é uintmax_t) para não estourar.
    if (static_cast<std::uint64_t>(size) > max_upload_bytes_) {
        CessError err = local_error(
            "upload_document",
            "arquivo excede o teto de tamanho permitido (" +
                std::to_string(static_cast<std::uint64_t>(size)) + " > " +
                std::to_string(max_upload_bytes_) + " bytes)");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    if (logger_) {
        // tcn é UUID (não-segredo); sig_id é id de signature_setting (não-PII).
        // O path/conteúdo NÃO entra no log (pode ser PII de doc médico).
        logger_->info(Redactor::sanitize(
            "upload_document: enviando documento ao CESS (tcn=" +
            std::string(tcn) + ", sig_id=" + std::string(sig_id) + ")"));
    }

    // --- Monta a chamada -----------------------------------------------------
    // URL: /file-transfer/<tcn>/eot/<sig_id>. <eot>="eot": último (e único)
    // batch deste transfer (o app envia um arquivo por transação — C2).
    const std::string url =
        endpoint(base_url_, "/file-transfer/" + std::string(tcn) + "/eot/" +
                                std::string(sig_id));

    // Bearer com o token de sessão (efêmero, nunca logado — ADR-006). O
    // CurlHttpClient injeta "Accept: application/json" e Content-Type do
    // multipart por conta própria; aqui só o Authorization.
    std::array<std::string, 1> headers{bearer_header()};

    // O transporte faz STREAMING do arquivo (curl_mime) — não carrega em RAM.
    auto res = http_->post_multipart(url, path, /*field_name=*/"document",
                                     std::span<const std::string>(headers));
    if (!res) {
        CessError err = transport_error(res.error(), "upload_document");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        CessError err = http_status_error(resp, "upload_document");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // --- Parse defensivo da resposta 2xx -------------------------------------
    auto parsed = bids::json::parse_safe(resp.body);
    if (!parsed) {
        CessError err{resp.status_code,
                      Redactor::sanitize("upload_document: resposta JSON "
                                         "inválida: " + parsed.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // eot é a confirmação do transfer — obrigatório. Ausência/tipo errado =>
    // contrato quebrado, falha cedo (fail-secure).
    auto eot = bids::json::get_bool(*parsed, "eot");
    if (!eot) {
        CessError err{resp.status_code,
                      Redactor::sanitize("upload_document: " + eot.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // executed_mode é metadado informativo (ex.: "batch") — opcional. Ausência
    // é legítima; vira "". Presente com tipo errado seria contrato quebrado.
    auto mode = bids::json::get_opt_string(*parsed, "executed_mode");
    if (!mode) {
        CessError err{resp.status_code,
                      Redactor::sanitize("upload_document: " + mode.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    if (logger_) {
        logger_->info(Redactor::sanitize(
            "upload_document: upload concluído (tcn=" + std::string(tcn) +
            ", eot=" + (*eot ? "true" : "false") + ")"));
    }

    return bids::core::UploadResult{
        .eot = *eot,
        .executed_mode = mode->value_or(std::string{}),
    };
}

// ---------------------------------------------------------------------------
// get_transaction — GET /signature-service/<tcn>  (C3)
// ---------------------------------------------------------------------------
//
// Lê UMA vez o estado da transação e extrai o prepared_hash de cada documento
// (o hex que vai ao Bird-ID em C4). Leitura única: SEM polling/retry aqui — em
// async um documento pode vir PENDING sem prepared_hash; o polling até o hash
// ficar pronto é do orquestrador (I1, wave futura). Apenas reflete o estado lido.
//
// Tolera TODA a família 2xx (o CESS responde 201 neste GET — anomalia de
// contrato) e LOGA o status HTTP exato p/ confirmar o comportamento em
// homologação. Há DOIS "status": o HTTP (tolera 2xx, não vai no struct) e o campo
// "status" DENTRO do corpo (vai p/ TransactionStatus.status).
std::expected<bids::core::TransactionStatus, CessError>
CessGateway::get_transaction(std::string_view tcn) {
    if (logger_) {
        // tcn é UUID (não-segredo): identifica a transação no log p/ correlação.
        logger_->info(Redactor::sanitize(
            "get_transaction: consultando transação no CESS (tcn=" +
            std::string(tcn) + ")"));
    }

    // URL: /signature-service/<tcn>. GET idempotente (leitura).
    const std::string url =
        endpoint(base_url_, "/signature-service/" + std::string(tcn));

    // Bearer com o token de sessão (efêmero, nunca logado — ADR-006). Accept
    // explícito (o CESS responde JSON).
    std::array<std::string, 2> headers{bearer_header(),
                                       "Accept: application/json"};

    auto res = http_->get(url, std::span<const std::string>(headers));
    if (!res) {
        CessError err = transport_error(res.error(), "get_transaction");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;

    // Loga o status HTTP EXATO recebido (sanitizado). O CESS responde 201 aqui
    // (anomalia documentada); registrar o número cru ajuda a confirmá-la em
    // homologação. O status HTTP não entra no struct (a porta de domínio devolve
    // o estado parseado) — só o campo "status" do corpo vai p/ TransactionStatus.
    if (logger_) {
        logger_->info(Redactor::sanitize(
            "get_transaction: CESS respondeu HTTP " +
            std::to_string(resp.status_code) + " (tcn=" + std::string(tcn) +
            ")"));
    }

    if (!is_success(resp.status_code)) {
        CessError err = http_status_error(resp, "get_transaction");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // --- Parse defensivo da resposta 2xx -------------------------------------
    auto parsed = bids::json::parse_safe(resp.body);
    if (!parsed) {
        CessError err{resp.status_code,
                      Redactor::sanitize("get_transaction: resposta JSON "
                                         "inválida: " + parsed.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // tcn é obrigatório: identifica a transação que o pipeline está seguindo.
    // Ausência/tipo errado => contrato quebrado, falha cedo (fail-secure).
    auto tcn_field = bids::json::get_string(*parsed, "tcn");
    if (!tcn_field) {
        CessError err{resp.status_code,
                      Redactor::sanitize("get_transaction: " + tcn_field.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // documents[] é o coração da resposta: carrega o prepared_hash de C3.
    // Obrigatório; ausência/tipo errado (não-array) => falha cedo (fail-secure).
    auto documents = bids::json::get_array(*parsed, "documents");
    if (!documents) {
        CessError err{resp.status_code,
                      Redactor::sanitize("get_transaction: " +
                                         documents.error()),
                      Redactor::sanitize(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // status (numérico do CESS) e eot são opcionais-tolerantes: o CESS os retorna
    // sempre, mas a ausência não invalida a leitura do pipeline (o struct tem
    // defaults). Presentes com TIPO ERRADO => contrato quebrado (get_int/get_bool
    // falham). Lidos só quando presentes.
    bids::core::TransactionStatus out;
    out.tcn = std::move(*tcn_field);

    if (parsed->contains("status")) {
        auto status = bids::json::get_int(*parsed, "status");
        if (!status) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: " +
                                             status.error()),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }
        out.status = *status;
    }

    if (parsed->contains("eot")) {
        auto eot = bids::json::get_bool(*parsed, "eot");
        if (!eot) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: " + eot.error()),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }
        out.eot = *eot;
    }

    // --- documents[] ---------------------------------------------------------
    // Cada elemento deve ser objeto. id e status (string) são obrigatórios por
    // documento (o orquestrador correlaciona/baixa por id e decide o polling pelo
    // status). original_file_name/prepared_hash/prepared_checksum/result são
    // opcionais: um documento PENDING legitimamente não tem prepared_hash ainda
    // (vira "", NÃO erro). Presentes com tipo errado => contrato quebrado.
    out.documents.reserve(documents->size());
    for (const auto& item : *documents) {
        if (!item.is_object()) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: elemento de "
                                             "'documents' não é um objeto"),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }

        auto id = bids::json::get_int(item, "id");
        if (!id) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: documento: " +
                                             id.error()),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }

        auto status = bids::json::get_string(item, "status");
        if (!status) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: documento: " +
                                             status.error()),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }

        auto original = bids::json::get_opt_string(item, "original_file_name");
        if (!original) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: documento: " +
                                             original.error()),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }

        auto prepared_hash = bids::json::get_opt_string(item, "prepared_hash");
        if (!prepared_hash) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: documento: " +
                                             prepared_hash.error()),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }

        auto prepared_checksum =
            bids::json::get_opt_string(item, "prepared_checksum");
        if (!prepared_checksum) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: documento: " +
                                             prepared_checksum.error()),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }

        auto result = bids::json::get_opt_string(item, "result");
        if (!result) {
            CessError err{resp.status_code,
                          Redactor::sanitize("get_transaction: documento: " +
                                             result.error()),
                          Redactor::sanitize(resp.body)};
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }

        out.documents.push_back(bids::core::CessDocument{
            .id = *id,
            .original_file_name = original->value_or(std::string{}),
            .status = std::move(*status),
            .prepared_hash = prepared_hash->value_or(std::string{}),
            .prepared_checksum = prepared_checksum->value_or(std::string{}),
            .result = result->value_or(std::string{}),
        });
    }

    if (logger_) {
        // Metadados de contrato (não-segredo): tcn, qtd de documentos e o status
        // do corpo. prepared_hash/file_name NÃO entram no log (correlação por tcn
        // basta; nome de arquivo pode revelar PII de doc médico — ADR-006).
        logger_->info(Redactor::sanitize(
            "get_transaction: estado lido (tcn=" + out.tcn + ", status=" +
            std::to_string(out.status) + ", documentos=" +
            std::to_string(out.documents.size()) + ")"));
    }

    return out;
}

// ---------------------------------------------------------------------------
// Stubs — implementados em C4-C6 (waves seguintes). Cada um falha cedo com 501.
// ---------------------------------------------------------------------------

std::expected<bids::core::TransactionStatus, CessError>
CessGateway::join_signature(std::string_view /*tcn*/,
                            const bids::core::JoinSignatureRequest& /*request*/) {
    if (logger_) {
        logger_->warn("join_signature: não implementado em W5 — vem em C1-C6");
    }
    return std::unexpected(not_implemented("join_signature"));
}

std::expected<void, CessError>
CessGateway::download_document(std::string_view /*tcn*/,
                               int /*doc_id*/,
                               std::string_view /*dest_path*/) {
    if (logger_) {
        logger_->warn("download_document: não implementado em W5 — vem em C1-C6");
    }
    return std::unexpected(not_implemented("download_document"));
}

}  // namespace bids::platform
