// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A3 — CessGateway (Foundation / ADR-001, ADR-006). Ver cess_gateway.h.
//
// Pipeline CESS completo: revoke_session, create_transaction (C1), upload_document
// (C2), get_transaction (C3), join_signature (C5) e download_document (C6 — GET do
// documento assinado + anti path-traversal CWE-22/S5 + escrita atômica 0600).

#include "platform/cess_gateway.h"

#include <sys/stat.h>  // S_IRUSR, S_IWUSR, fchmod
#include <unistd.h>    // write, fsync, close, ssize_t

#include <array>
#include <cerrno>      // errno, EINTR
#include <cstddef>
#include <cstdint>
#include <cstdlib>     // mkstemp
#include <filesystem>
#include <optional>    // std::optional<std::string_view> (document_path em C7)
#include <span>
#include <stop_token>  // cancelamento cooperativo ponta-a-ponta (ADR-004/S15)
#include <string>
#include <system_error>
#include <utility>
#include <vector>      // buffer mutável do template do mkstemp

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

// Teto de tamanho do corpo de resposta JSON do CESS (defense-in-depth anti-DoS —
// S5). As respostas reais (tcn/UUID, status, lista de documentos com hash hex)
// são de ordem de KiB; 8 MiB é folga absurda para qualquer resposta legítima e
// ainda barra um corpo gigante de servidor comprometido ANTES de parsear. NÃO se
// aplica ao download_document (bytes binários, não JSON — tem teto próprio no
// upload e o destino é gravado em streaming).
constexpr std::size_t kMaxJsonResponseBytes = 8u * 1024u * 1024u;

// Teto do corpo cru anexado a um erro para DIAGNÓSTICO (CessError.body). Um body
// de erro existe só para ajudar a depurar; não precisa (e não deve) carregar
// megabytes. Capá-lo ANTES do Redactor evita rodar regex sobre um corpo gigante
// (um servidor comprometido devolvendo MiB seria, ele próprio, um CPU-DoS via a
// sanitização) e mantém o erro enxuto. 4 KiB é folga de sobra para um trecho de
// diagnóstico. Ver S5(b).
constexpr std::size_t kMaxDiagBodyBytes = 4u * 1024u;

// Trunca o corpo cru a um teto de diagnóstico e SÓ ENTÃO sanitiza (ADR-006).
// Acima do teto, anexa um marcador de truncamento (metadado, não conteúdo) para
// deixar explícito que houve corte. Nunca processa mais que kMaxDiagBodyBytes de
// regex — fail-secure sem virar vetor de DoS de CPU.
[[nodiscard]] std::string diag_body(std::string_view body) {
    if (body.size() <= kMaxDiagBodyBytes) {
        return Redactor::sanitize(body);
    }
    std::string out = Redactor::sanitize(body.substr(0, kMaxDiagBodyBytes));
    out += "...[corpo truncado para diagnostico: " +
           std::to_string(body.size()) + " bytes]";
    return out;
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

// ValidationType -> campo "type" do formulário /validator-service (C7). Sum type
// do domínio mapeado aqui na borda; o resto do código não lida com string mágica.
[[nodiscard]] std::string_view
validation_type_string(bids::core::ValidationType type) noexcept {
    using bids::core::ValidationType;
    switch (type) {
        case ValidationType::Cms:   return "CMS";
        case ValidationType::CAdES: return "CAdES";
    }
    // Inalcançável: enum fechado e switch exaustivo (sem default, p/ o compilador
    // alertar se um membro novo for adicionado). Fallback defensivo mesmo assim.
    return "CMS";
}

// Valida um arquivo de ENTRADA na borda (existe / é regular / legível / dentro do
// teto), espelhando a validação de upload_document (C2). Devolve uma mensagem de
// erro (reason) quando inválido, ou nullopt quando OK. NUNCA inclui o path na
// mensagem (pode revelar PII de nome de paciente — ADR-006); só o motivo. `what`
// nomeia o campo na mensagem (ex.: "arquivo de assinatura"). Usado por C7 para os
// arquivos signature/document do /validator-service.
[[nodiscard]] std::optional<std::string>
check_input_file(std::string_view file_path, std::string_view what,
                 std::uint64_t max_bytes) {
    if (file_path.empty()) {
        return std::string(what) + " com caminho vazio";
    }
    const std::filesystem::path path{file_path};

    // status()/file_size() podem falhar (permissão, race); a sobrecarga com
    // error_code nunca lança — tratamos a falha como "ilegível".
    std::error_code ec;
    const auto st = std::filesystem::status(path, ec);
    if (ec || !std::filesystem::exists(st)) {
        return std::string(what) + " inexistente ou inacessível";
    }
    if (!std::filesystem::is_regular_file(st)) {
        return std::string(what) + " não é um arquivo regular";
    }
    const std::uintmax_t size = std::filesystem::file_size(path, ec);
    if (ec) {
        return "não foi possível ler o tamanho do " + std::string(what);
    }
    if (size == 0) {
        return std::string(what) + " vazio (0 bytes)";
    }
    // Teto de tamanho (defense-in-depth anti-DoS — mesmo racional do C2/S5).
    // Limite inclusivo; comparamos em uint64 (file_size é uintmax_t).
    if (static_cast<std::uint64_t>(size) > max_bytes) {
        return std::string(what) + " excede o teto de tamanho permitido (" +
               std::to_string(static_cast<std::uint64_t>(size)) + " > " +
               std::to_string(max_bytes) + " bytes)";
    }
    return std::nullopt;  // OK
}

// Scope guard mínimo (RAII) p/ a escrita atômica (C6 write_file_atomic): roda a
// função `fn` no destrutor, salvo se desarmado. Sem std::function (sem alocação);
// `fn` deve ser noexcept (a limpeza nunca lança em destrutor). Não-copiável.
template <class F>
class ScopeGuard {
public:
    explicit ScopeGuard(F fn) noexcept : fn_(std::move(fn)) {}
    ~ScopeGuard() { fn_(); }
    ScopeGuard(const ScopeGuard&) = delete;
    ScopeGuard& operator=(const ScopeGuard&) = delete;
    ScopeGuard(ScopeGuard&&) = delete;
    ScopeGuard& operator=(ScopeGuard&&) = delete;

private:
    F fn_;
};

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
    // Logout (S13): zera também o authorization (embute o token → SEGREDO), para
    // não deixar uma credencial pronta órfã após o token ter sido limpo.
    authorization_.clear();
}

void CessGateway::set_session_auth(bids::shared::SecureString token,
                                   std::string authorization) {
    // S13 — credencial da sessão para C1–C6. O token é o fallback Bearer; o
    // authorization (quando não-vazio) tem prioridade no auth_header(). Nenhum dos
    // dois é logado (ADR-006).
    access_token_ = std::move(token);
    authorization_ = std::move(authorization);
}

// ---- auth header builders -------------------------------------------------

std::string CessGateway::auth_header() const {
    // S13 — escolhe o header de Authorization das chamadas C1–C6. O authorization
    // PRONTO (VCSchema, vindo de A2/pwd_authorize) tem prioridade quando presente;
    // na sua ausência, cai no Bearer com o access_token. Em ambos os casos a string
    // montada contém SEGREDO e é efêmera (vai ao array de headers do request, NUNCA
    // ao log — ADR-006). SecureString::view() é estável enquanto o objeto vive.
    if (!authorization_.empty()) {
        return "Authorization: " + authorization_;
    }
    return "Authorization: Bearer " + std::string(access_token_.view());
}

std::string CessGateway::vcschema_header(std::string_view provider,
                                         std::string_view username,
                                         const bids::shared::SecureString& token) {
    // Formato VERIFICADO (S18a; doc oficial §1.1): base64 de
    // "<provider>-<username>|<access_token>". Reuso de sessao envia username
    // vazio ⇒ "<provider>-|<access_token>" (exatamente o que o CESS devolve no
    // Authorization da resposta de login). O token é SEGREDO — vai apenas dentro
    // do payload base64, jamais em claro no header (ADR-006).
    std::string payload;
    payload.reserve(provider.size() + 1 + username.size() + 1 + token.size());
    payload.append(provider);
    payload.push_back('-');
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
        diag_body(resp.body),
    };
}

CessError CessGateway::local_error(std::string_view context,
                                   std::string_view reason) {
    std::string msg =
        "CESS " + std::string(context) + ": " + std::string(reason);
    return CessError{0, Redactor::sanitize(msg), {}};
}

// ---------------------------------------------------------------------------
// revoke_session — POST /revoke
// ---------------------------------------------------------------------------
std::expected<void, CessError>
CessGateway::revoke_session(const bids::shared::SecureString& access_token,
                            std::stop_token stop) {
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

    // S15: repassa o stop_token ao transporte (única chamada HTTP do método).
    auto res = http_->post_json(url, body, std::span<const std::string>(headers),
                                std::move(stop));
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
    if (auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
        parsed) {
        if (auto revoked = bids::json::get_bool(*parsed, "revoked"); revoked) {
            if (!*revoked) {
                CessError err{resp.status_code,
                              Redactor::sanitize(
                                  "revoke_session: CESS retornou revoked=false"),
                              diag_body(resp.body)};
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
    const bids::core::CreateTransactionRequest& request, std::stop_token stop) {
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

    // Authorization da sessão via auth_header() (S13: VCSchema preferido, Bearer
    // fallback; efêmero, nunca logado — ADR-006). Accept explícito; Content-Type é
    // injetado pelo post_json.
    std::array<std::string, 2> headers{auth_header(),
                                       "Accept: application/json"};

    // S15: repassa o stop_token ao transporte (cancelamento cooperativo, ADR-004).
    auto res = http_->post_json(url, payload,
                                std::span<const std::string>(headers),
                                std::move(stop));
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

    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
    if (!parsed) {
        CessError err{resp.status_code,
                      Redactor::sanitize("create_transaction: resposta JSON "
                                         "inválida: " + parsed.error()),
                      diag_body(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // tcn e certificate_alias são obrigatórios: sem o tcn não há como seguir o
    // pipeline (upload/get/join). Ausência => contrato quebrado, falha cedo.
    auto tcn = bids::json::get_string(*parsed, "tcn");
    if (!tcn) {
        CessError err{resp.status_code,
                      Redactor::sanitize("create_transaction: " + tcn.error()),
                      diag_body(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    auto cert_alias = bids::json::get_string(*parsed, "certificate_alias");
    if (!cert_alias) {
        CessError err{resp.status_code,
                      Redactor::sanitize("create_transaction: " +
                                         cert_alias.error()),
                      diag_body(resp.body)};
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
                             std::string_view sig_id,
                             std::stop_token stop) {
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

    // Authorization da sessão via auth_header() (S13: VCSchema preferido, Bearer
    // fallback; efêmero, nunca logado — ADR-006). O CurlHttpClient injeta
    // "Accept: application/json" e o Content-Type do multipart por conta própria;
    // aqui só o Authorization.
    std::array<std::string, 1> headers{auth_header()};

    // O transporte faz STREAMING do arquivo (curl_mime) — não carrega em RAM.
    // S15: repassa o stop_token (uploads grandes são o caso mais importante de
    // cancelar uma transferência EM CURSO, ADR-004).
    auto res = http_->post_multipart(url, path, /*field_name=*/"document",
                                     std::span<const std::string>(headers),
                                     std::move(stop));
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
    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
    if (!parsed) {
        CessError err{resp.status_code,
                      Redactor::sanitize("upload_document: resposta JSON "
                                         "inválida: " + parsed.error()),
                      diag_body(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // eot é a confirmação do transfer — obrigatório. Ausência/tipo errado =>
    // contrato quebrado, falha cedo (fail-secure).
    auto eot = bids::json::get_bool(*parsed, "eot");
    if (!eot) {
        CessError err{resp.status_code,
                      Redactor::sanitize("upload_document: " + eot.error()),
                      diag_body(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // executed_mode é metadado informativo (ex.: "batch") — opcional. Ausência
    // é legítima; vira "". Presente com tipo errado seria contrato quebrado.
    auto mode = bids::json::get_opt_string(*parsed, "executed_mode");
    if (!mode) {
        CessError err{resp.status_code,
                      Redactor::sanitize("upload_document: " + mode.error()),
                      diag_body(resp.body)};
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
// parse_transaction_status — parser COMPARTILHADO (C3 get_transaction + C5 join)
// ---------------------------------------------------------------------------
//
// A resposta do GET /signature-service/<tcn> (C3) e do POST /join-signature/<tcn>
// (C5) têm a MESMA estrutura (TransactionStatus). O parse defensivo (fail-secure)
// vive em um único lugar para não duplicar (DRY) e garantir o mesmo rigor em
// ambos os caminhos. O chamador já confirmou 2xx; aqui só interpretamos o corpo.
//
// Obrigatórios (ausência/tipo errado => contrato quebrado, falha cedo):
//   - tcn (string) no topo;
//   - documents (array) no topo; e por documento: id (int) + status (string).
// Opcionais-tolerantes (default quando ausentes; tipo errado se presente => erro):
//   - status (int) e eot (bool) no topo;
//   - original_file_name / prepared_hash / prepared_checksum / result por doc
//     (um documento PENDING legitimamente não tem prepared_hash ainda → "").
//
// NUNCA loga aqui (o parser é puro): a decisão de logar metadados fica no
// chamador. As mensagens de erro são sanitizadas (Redactor) e nunca carregam
// valor de campo sensível — só a chave/tipo (ver json_utils.h).
std::expected<bids::core::TransactionStatus, CessError>
CessGateway::parse_transaction_status(int http_status, std::string_view context,
                                      const std::string& body) {
    auto parsed = bids::json::parse_safe(body, kMaxJsonResponseBytes);
    if (!parsed) {
        return std::unexpected(CessError{
            http_status,
            Redactor::sanitize("CESS " + std::string(context) +
                               ": resposta JSON inválida: " + parsed.error()),
            diag_body(body)});
    }

    // tcn é obrigatório: identifica a transação que o pipeline está seguindo.
    auto tcn_field = bids::json::get_string(*parsed, "tcn");
    if (!tcn_field) {
        return std::unexpected(CessError{
            http_status,
            Redactor::sanitize("CESS " + std::string(context) + ": " +
                               tcn_field.error()),
            diag_body(body)});
    }

    // documents[] é o coração da resposta (prepared_hash em C3, result em C5).
    auto documents = bids::json::get_array(*parsed, "documents");
    if (!documents) {
        return std::unexpected(CessError{
            http_status,
            Redactor::sanitize("CESS " + std::string(context) + ": " +
                               documents.error()),
            diag_body(body)});
    }

    bids::core::TransactionStatus out;
    out.tcn = std::move(*tcn_field);

    if (parsed->contains("status")) {
        auto status = bids::json::get_int(*parsed, "status");
        if (!status) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) + ": " +
                                   status.error()),
                diag_body(body)});
        }
        out.status = *status;
    }

    if (parsed->contains("eot")) {
        auto eot = bids::json::get_bool(*parsed, "eot");
        if (!eot) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) + ": " +
                                   eot.error()),
                diag_body(body)});
        }
        out.eot = *eot;
    }

    out.documents.reserve(documents->size());
    for (const auto& item : *documents) {
        if (!item.is_object()) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) +
                                   ": elemento de 'documents' não é um objeto"),
                diag_body(body)});
        }

        auto id = bids::json::get_int(item, "id");
        if (!id) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) +
                                   ": documento: " + id.error()),
                diag_body(body)});
        }

        auto status = bids::json::get_string(item, "status");
        if (!status) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) +
                                   ": documento: " + status.error()),
                diag_body(body)});
        }

        auto original = bids::json::get_opt_string(item, "original_file_name");
        if (!original) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) +
                                   ": documento: " + original.error()),
                diag_body(body)});
        }

        auto prepared_hash = bids::json::get_opt_string(item, "prepared_hash");
        if (!prepared_hash) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) +
                                   ": documento: " + prepared_hash.error()),
                diag_body(body)});
        }

        auto prepared_checksum =
            bids::json::get_opt_string(item, "prepared_checksum");
        if (!prepared_checksum) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) +
                                   ": documento: " + prepared_checksum.error()),
                diag_body(body)});
        }

        auto result = bids::json::get_opt_string(item, "result");
        if (!result) {
            return std::unexpected(CessError{
                http_status,
                Redactor::sanitize("CESS " + std::string(context) +
                                   ": documento: " + result.error()),
                diag_body(body)});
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

    return out;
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
// "status" DENTRO do corpo (vai p/ TransactionStatus.status). O parse defensivo
// do corpo é delegado a parse_transaction_status (compartilhado com C5).
std::expected<bids::core::TransactionStatus, CessError>
CessGateway::get_transaction(std::string_view tcn, std::stop_token stop) {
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
    std::array<std::string, 2> headers{auth_header(),
                                       "Accept: application/json"};

    // S15: repassa o stop_token ao transporte (ADR-004).
    auto res = http_->get(url, std::span<const std::string>(headers),
                          std::move(stop));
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

    // --- Parse defensivo da resposta 2xx (compartilhado com C5) --------------
    auto out = parse_transaction_status(resp.status_code, "get_transaction",
                                        resp.body);
    if (!out) {
        if (logger_) logger_->error(out.error().message);
        return std::unexpected(std::move(out).error());
    }

    if (logger_) {
        // Metadados de contrato (não-segredo): tcn, qtd de documentos e o status
        // do corpo. prepared_hash/file_name NÃO entram no log (correlação por tcn
        // basta; nome de arquivo pode revelar PII de doc médico — ADR-006).
        logger_->info(Redactor::sanitize(
            "get_transaction: estado lido (tcn=" + out->tcn + ", status=" +
            std::to_string(out->status) + ", documentos=" +
            std::to_string(out->documents.size()) + ")"));
    }

    return out;
}

// ---------------------------------------------------------------------------
// join_signature — POST /join-signature/<tcn>  (C5)
// ---------------------------------------------------------------------------
//
// Junta a(s) assinatura(s) (raw_signature base64 vinda do Bird-ID em C4) ao
// documento preparado, fechando a assinatura PAdES/CMS no CESS. Corpo:
//   { "documents":   [{ "id": <id>, "raw_signature": "<base64>" }, ...],
//     "certificates": ["<PEM>", ...] }
// A resposta tem a estrutura de TransactionStatus (igual a C3): documentos agora
// "SIGNED", com a URL de download em documents[].result. O parse é delegado a
// parse_transaction_status (compartilhado).
//
// SEGURANÇA (ADR-006, crítico): raw_signature (segredo) e o PEM dos certificados
// (PII) vão no CORPO. O body NUNCA é logado — o SecureString só vira std::string
// aqui, na montagem do JSON (escopo mínimo), e o JSON `body` é descartado ao fim
// do método. O log carrega apenas metadados de contrato (tcn / contagens).
// Tolera TODA a família 2xx (o CESS responde 201 — anomalia de contrato).
std::expected<bids::core::TransactionStatus, CessError>
CessGateway::join_signature(std::string_view tcn,
                            const bids::core::JoinSignatureRequest& request,
                            std::stop_token stop) {
    if (logger_) {
        // tcn é UUID (não-segredo); contagens são metadado. raw_signature/PEM
        // JAMAIS entram no log (ADR-006).
        logger_->info(Redactor::sanitize(
            "join_signature: juntando assinatura no CESS (tcn=" +
            std::string(tcn) +
            ", partes=" + std::to_string(request.parts.size()) +
            ", certificados=" + std::to_string(request.certificates.size()) +
            ")"));
    }

    // --- Monta o corpo -------------------------------------------------------
    // documents[]: cada par (id, raw_signature). O segredo (raw_signature) sai do
    // SecureString via view() SOMENTE aqui, para serializar; o JSON resultante
    // contém o segredo e é efêmero (vai ao transporte, nunca ao log).
    nlohmann::json documents = nlohmann::json::array();
    for (const bids::core::SignaturePart& part : request.parts) {
        documents.push_back(nlohmann::json{
            {"id", part.doc_id},
            {"raw_signature", std::string(part.raw_signature.view())},
        });
    }

    nlohmann::json body_json{
        {"documents", std::move(documents)},
        {"certificates", request.certificates},
    };

    const std::string url =
        endpoint(base_url_, "/join-signature/" + std::string(tcn));
    const std::string body = body_json.dump();

    // Authorization da sessão via auth_header() (S13: VCSchema preferido, Bearer
    // fallback; efêmero, nunca logado — ADR-006). Accept explícito; Content-Type é
    // injetado pelo post_json.
    std::array<std::string, 2> headers{auth_header(),
                                       "Accept: application/json"};

    // S15: repassa o stop_token ao transporte (ADR-004).
    auto res = http_->post_json(url, body,
                                std::span<const std::string>(headers),
                                std::move(stop));
    if (!res) {
        CessError err = transport_error(res.error(), "join_signature");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        CessError err = http_status_error(resp, "join_signature");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // --- Parse defensivo da resposta 2xx (compartilhado com C3) --------------
    auto out = parse_transaction_status(resp.status_code, "join_signature",
                                        resp.body);
    if (!out) {
        if (logger_) logger_->error(out.error().message);
        return std::unexpected(std::move(out).error());
    }

    if (logger_) {
        // Metadados de contrato (não-segredo): tcn, status do corpo e qtd de
        // documentos. result/file_name NÃO entram no log (ADR-006).
        logger_->info(Redactor::sanitize(
            "join_signature: assinatura juntada (tcn=" + out->tcn + ", status=" +
            std::to_string(out->status) + ", documentos=" +
            std::to_string(out->documents.size()) + ")"));
    }

    return out;
}

// ---------------------------------------------------------------------------
// resolve_dest_path — anti path-traversal (CWE-22 / S5)  (C6 / F8 §10.1)
// ---------------------------------------------------------------------------
//
// MODELO DE DEFESA (F8 — decisão do líder supremo §10.1: "Evoluir a API +
// defesa no Back"). A API agora separa:
//   - base_dir: diretório de destino CONFIÁVEL (o I1 resolve/valida 1x — realpath
//     da pasta escolhida pelo usuário, recusa symlink que escapa). É a ÂNCORA.
//   - filename: nome NÃO-confiável (deriva do original_file_name vindo do CESS).
//     O atacante controla APENAS este campo.
//
// Separar a âncora confiável do nome não-confiável fecha o gap conhecido da
// assinatura antiga (symlink no diretório-pai): a contenção agora é NÃO-circular
// por construção, pois a base é resolvida independentemente do nome. Defesa em
// três camadas, fail-secure:
//
//   (1) filename é BASENAME PURO — barra o ataque ANTES de tocar o FS. Não pode
//       ser vazio, ".", ".." nem conter "/" ou "\\". Neutraliza
//       "../../etc/passwd" embutido como original_file_name (defesa PRIMÁRIA).
//   (2) base_dir resolve para um DIRETÓRIO REAL — weakly_canonical(base) +
//       is_directory. Fail-fast: sem onde gravar, recusa ANTES do HTTP (não
//       baixa PII médica p/ um destino impossível).
//   (3) anti-symlink no destino + contenção canônica:
//       (3a) o destino (base_canon / filename) não pode JÁ existir como symlink —
//            um download grava arquivo novo; um symlink seria seguido p/ um alvo
//            arbitrário (inclusive dangling — TOCTOU). Rejeita.
//       (3b) o alvo recomposto (base_canon / filename) é re-canonicalizado e tem
//            de permanecer DENTRO de base_canon (lexically_relative não começa
//            com ".." nem é vazio). Pega symlink do filename — e da própria base —
//            que aponte p/ fora.
//
// Em qualquer violação devolve CessError local (status 0) — o chamador NÃO emite
// HTTP nem grava. NUNCA logamos o path/filename (pode conter PII de nome de
// paciente); quem loga metadados (tcn/doc_id) é o chamador.
std::expected<std::filesystem::path, CessError>
CessGateway::resolve_dest_path(std::string_view base_dir,
                               std::string_view filename) {
    namespace fs = std::filesystem;

    if (base_dir.empty()) {
        return std::unexpected(
            local_error("download_document", "diretório de destino vazio"));
    }
    if (filename.empty()) {
        return std::unexpected(
            local_error("download_document", "nome de arquivo de destino vazio"));
    }

    // --- Camada 1: filename é basename puro ---------------------------------
    // Rejeita ".", ".." e qualquer separador embutido. Não usamos fs::path para
    // o teste de separador (uma 'path' poderia normalizar e esconder o ataque):
    // checamos a STRING crua do filename, que é a entrada não-confiável.
    if (filename == "." || filename == "..") {
        return std::unexpected(local_error(
            "download_document", "nome de arquivo de destino inválido"));
    }
    if (filename.find('/') != std::string_view::npos ||
        filename.find('\\') != std::string_view::npos) {
        return std::unexpected(local_error(
            "download_document", "nome de arquivo de destino contém separador"));
    }
    const fs::path leaf{filename};
    // Defensivo: o filename cru não tem separador, então filename() é ele mesmo;
    // confirmamos que não há parte de diretório escondida (paranoia barata).
    if (leaf.filename() != leaf || leaf.has_parent_path()) {
        return std::unexpected(local_error(
            "download_document", "nome de arquivo de destino inválido"));
    }

    // --- Camada 2: base_dir resolve para um diretório real ------------------
    // weakly_canonical resolve symlinks da parte existente sem lançar (overload
    // com error_code). A base é a âncora confiável; ainda a canonicalizamos para
    // que a contenção (3b) seja não-circular e para barrar uma base symlinkada
    // que aponte p/ fora (defense-in-depth, caso a base venha comprometida).
    std::error_code ec;
    const fs::path canon_base = fs::weakly_canonical(fs::path{base_dir}, ec);
    if (ec || canon_base.empty()) {
        return std::unexpected(local_error(
            "download_document",
            "não foi possível resolver o diretório de destino"));
    }
    if (!fs::is_directory(canon_base, ec)) {
        return std::unexpected(local_error(
            "download_document", "diretório de destino inexistente"));
    }

    // --- Camada 3a: destino não pode ser symlink/diretório pré-existente ----
    // O alvo aparente é base_canon / leaf. symlink_status NÃO segue o link:
    //   - symlink pré-existente → rejeita (TOCTOU/escape);
    //   - diretório/outro não-regular pré-existente → rejeita (não dá p/ gravar).
    // Inexistente é o caso normal (vamos criar) e segue adiante.
    const fs::path apparent_target = canon_base / leaf;
    {
        std::error_code lec;
        const auto st = fs::symlink_status(apparent_target, lec);
        if (!lec && fs::exists(st)) {
            if (fs::is_symlink(st)) {
                return std::unexpected(local_error(
                    "download_document",
                    "caminho de destino é um link simbólico"));
            }
            if (!fs::is_regular_file(st)) {
                return std::unexpected(local_error(
                    "download_document",
                    "caminho de destino existe e não é um arquivo regular"));
            }
        }
    }

    // --- Camada 3b: contenção canônica (não-circular) -----------------------
    // Recanonicaliza o alvo: se o leaf for um symlink (camada 3a já barrou
    // symlink EXISTENTE, mas mantemos a verificação como defesa final) ou se a
    // base for symlinkada p/ fora, o alvo canônico desviaria. Ele DEVE descender
    // da base canônica (relação léxica não começa com ".." nem é vazia).
    fs::path canon_target = fs::weakly_canonical(apparent_target, ec);
    if (ec || canon_target.empty()) {
        return std::unexpected(local_error(
            "download_document",
            "não foi possível resolver o caminho de destino"));
    }
    const fs::path rel = canon_target.lexically_relative(canon_base);
    if (rel.empty() || *rel.begin() == "..") {
        return std::unexpected(local_error(
            "download_document",
            "caminho de destino escapa do diretório pretendido"));
    }

    return canon_target;
}

// ---------------------------------------------------------------------------
// write_file_atomic — escrita atômica + permissões restritas  (C6)
// ---------------------------------------------------------------------------
//
// Grava `bytes` em `dest` de forma atômica: cria um arquivo temporário ÚNICO no
// MESMO diretório (mkstemp — sem race de nome), garante 0600 (PII médica:
// documento assinado com CPF/nome), escreve, fsync (durabilidade do conteúdo) e
// faz rename atômico por cima do destino. Em qualquer falha após criar o
// temporário, ele é removido — NUNCA deixa arquivo parcial nem temp órfão.
//
// rename(2) é atômico dentro do mesmo filesystem (o temp e o destino estão no
// mesmo diretório, logo no mesmo FS); um leitor concorrente vê ou o conteúdo
// antigo, ou o novo completo — nunca um meio-termo.
std::expected<void, CessError>
CessGateway::write_file_atomic(const std::filesystem::path& dest,
                               const std::string& bytes) {
    namespace fs = std::filesystem;

    const fs::path dir = dest.parent_path().empty()
                             ? fs::path(".")
                             : dest.parent_path();

    // Template do temp no MESMO diretório. O prefixo com '.' o mantém discreto;
    // o sufixo XXXXXX é substituído pelo mkstemp por caracteres únicos.
    const fs::path tmpl = dir / ".bids_download_XXXXXX";
    std::string tmpl_str = tmpl.string();
    // mkstemp exige um buffer mutável terminando em "XXXXXX".
    std::vector<char> tmpl_buf(tmpl_str.begin(), tmpl_str.end());
    tmpl_buf.push_back('\0');

    const int fd = ::mkstemp(tmpl_buf.data());
    if (fd < 0) {
        // Diretório inexistente/sem permissão/destino-é-diretório caem aqui (o
        // pai não existe ou não é gravável). Falha local, nada gravado.
        return std::unexpected(local_error(
            "download_document", "não foi possível criar arquivo temporário"));
    }
    const fs::path tmp_path{std::string(tmpl_buf.data())};

    // RAII de limpeza: se sairmos por erro (qualquer return abaixo), fecha o fd
    // (se ainda aberto) e remove o temporário — NUNCA deixa parcial nem órfão.
    // disarmed=true no sucesso desliga a limpeza (o temp já virou o destino). O
    // scope guard é um lambda capturado por um Guard genérico (sem std::function,
    // sem alocação). O lambda é noexcept: a limpeza nunca lança no destrutor.
    int fd_open = fd;
    bool disarmed = false;
    auto cleanup = [&]() noexcept {
        if (disarmed) {
            return;
        }
        if (fd_open >= 0) {
            ::close(fd_open);
            fd_open = -1;
        }
        std::error_code rm_ec;
        fs::remove(tmp_path, rm_ec);  // best-effort
    };
    ScopeGuard guard{cleanup};

    // Permissões 0600 explícitas (independente do umask do processo). mkstemp já
    // cria com 0600 na maioria dos sistemas, mas não confiamos — fixamos.
    if (::fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        return std::unexpected(local_error(
            "download_document", "falha ao ajustar permissões do arquivo"));
    }

    // Escreve TODOS os bytes (write pode ser parcial — laço até esgotar). n==0
    // com bytes pendentes é anômalo p/ arquivo regular (POSIX não o prevê); tratá-
    // lo como erro elimina qualquer chance de laço infinito (defense-in-depth).
    const char* data = bytes.data();
    std::size_t remaining = bytes.size();
    while (remaining > 0) {
        const ssize_t n = ::write(fd, data, remaining);
        if (n < 0) {
            if (errno == EINTR) {
                continue;  // interrompido por sinal: tenta de novo
            }
            return std::unexpected(local_error(
                "download_document", "falha ao gravar o arquivo em disco"));
        }
        if (n == 0) {
            return std::unexpected(local_error(
                "download_document", "escrita em disco não progrediu"));
        }
        data += n;
        remaining -= static_cast<std::size_t>(n);
    }

    // fsync: garante o conteúdo no disco ANTES do rename (durabilidade).
    if (::fsync(fd) != 0) {
        return std::unexpected(local_error(
            "download_document", "falha ao sincronizar o arquivo em disco"));
    }
    if (::close(fd) != 0) {
        fd_open = -1;  // já fechado (ou tentado); evita double-close no cleanup
        return std::unexpected(local_error(
            "download_document", "falha ao fechar o arquivo em disco"));
    }
    fd_open = -1;  // fd consumido com sucesso

    // rename atômico por cima do destino. std::filesystem::rename com error_code
    // não lança; em falha, o cleanup ainda remove o temp.
    std::error_code ren_ec;
    fs::rename(tmp_path, dest, ren_ec);
    if (ren_ec) {
        return std::unexpected(local_error(
            "download_document", "falha ao mover o arquivo para o destino"));
    }

    disarmed = true;  // sucesso: NÃO remover (o temp virou o destino)
    return {};
}

// ---------------------------------------------------------------------------
// download_document — GET /file-transfer/<tcn>/<doc_id>  (C6 / F8 §10.1)
// ---------------------------------------------------------------------------
//
// Baixa o documento assinado e grava em base_dir/filename. Ordem deliberada:
//   1) resolve/valida (base_dir confiável + filename não-confiável) anti
//      path-traversal ANTES de qualquer HTTP — um destino inseguro recusa sem
//      gastar conexão nem tocar a rede (fail-fast);
//   2) GET /file-transfer/<tcn>/<doc_id> (tolera toda a família 2xx);
//   3) grava os bytes do body de forma ATÔMICA (temp + rename, 0600).
// Retorna void: o efeito é o arquivo gravado. ADR-006: NUNCA loga conteúdo, path
// nem filename (PII de nome de paciente) — só metadados de contrato (tcn/doc_id/
// tamanho).
std::expected<void, CessError>
CessGateway::download_document(std::string_view tcn, int doc_id,
                               std::string_view base_dir,
                               std::string_view filename,
                               std::stop_token stop) {
    // --- 1) Validação de borda anti path-traversal (ANTES de qualquer HTTP) --
    auto safe_dest = resolve_dest_path(base_dir, filename);
    if (!safe_dest) {
        if (logger_) logger_->error(safe_dest.error().message);
        return std::unexpected(std::move(safe_dest).error());
    }

    if (logger_) {
        // tcn é UUID (não-segredo); doc_id é índice de documento (não-PII). O
        // dest_path/conteúdo NÃO entram no log (path pode revelar nome de
        // paciente — ADR-006).
        logger_->info(Redactor::sanitize(
            "download_document: baixando documento assinado do CESS (tcn=" +
            std::string(tcn) + ", doc_id=" + std::to_string(doc_id) + ")"));
    }

    // --- 2) GET /file-transfer/<tcn>/<doc_id> --------------------------------
    const std::string url =
        endpoint(base_url_, "/file-transfer/" + std::string(tcn) + "/" +
                                std::to_string(doc_id));

    // Authorization da sessão via auth_header() (S13: VCSchema preferido, Bearer
    // fallback; efêmero, nunca logado — ADR-006). Sem Accept application/json: a
    // resposta são BYTES binários (PDF/p7s), não JSON.
    std::array<std::string, 1> headers{auth_header()};

    // S15: repassa o stop_token ao transporte (downloads grandes também devem ser
    // canceláveis em curso, ADR-004).
    auto res = http_->get(url, std::span<const std::string>(headers),
                          std::move(stop));
    if (!res) {
        CessError err = transport_error(res.error(), "download_document");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        CessError err = http_status_error(resp, "download_document");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // --- 3) Escrita atômica do conteúdo --------------------------------------
    // O body carrega os bytes crus do arquivo (std::string preserva '\0').
    auto wrote = write_file_atomic(*safe_dest, resp.body);
    if (!wrote) {
        if (logger_) logger_->error(wrote.error().message);
        return std::unexpected(std::move(wrote).error());
    }

    if (logger_) {
        // Metadados de contrato: tcn/doc_id e o TAMANHO gravado (não-PII — só o
        // número de bytes). O conteúdo e o path NÃO entram no log (ADR-006).
        logger_->info(Redactor::sanitize(
            "download_document: documento gravado (tcn=" + std::string(tcn) +
            ", doc_id=" + std::to_string(doc_id) +
            ", bytes=" + std::to_string(resp.body.size()) + ")"));
    }

    return {};
}

// ---------------------------------------------------------------------------
// validate_signature — POST /validator-service  (C7)
// ---------------------------------------------------------------------------
//
// Valida uma assinatura no CESS via multipart/form-data:
//   - type      = "CMS" | "CAdES"            (campo de TEXTO)
//   - signature = <arquivo de assinatura>    (sempre)
//   - document  = <arquivo original>         (APENAS para assinaturas DETACHED)
// Resposta 200 (toleramos TODA a família 2xx):
//   { "status": <bool>,
//     "detail": { "signature": {status,code,message}, "date": {...},
//                 "crl": {...}, "trust": {...} } }
//
// Validação de BORDA (fail-fast, ANTES de qualquer HTTP):
//   * detached SEM document_path → recusa local (status 0), sem rede;
//   * cada arquivo informado (signature; document quando detached) precisa
//     existir / ser regular / não-vazio / dentro do teto (anti-DoS, mesmo teto do
//     upload C2). Caso contrário, recusa local sem tocar a rede.
//
// AUTH (decisão de contrato): o exemplo do /validator-service em CLAUDE.md §7 NÃO
// envia Authorization (a validação é uma checagem pública da integridade). Por
// isso NÃO anexamos auth_header() aqui — só "Accept: application/json". Se a
// homologação exigir credencial neste endpoint, basta acrescentar auth_header()
// ao array de headers (ponto único de mudança documentado).
//
// ADR-006: NUNCA logamos path/conteúdo dos arquivos (PII de nome de paciente) nem
// o corpo da resposta cru; só metadados de contrato (type, detached, overall).
std::expected<bids::core::ValidationResult, CessError>
CessGateway::validate_signature(bids::core::ValidationType type,
                                std::string_view signature_path,
                                bool detached,
                                std::optional<std::string_view> document_path,
                                std::stop_token stop) {
    // --- Validação de borda (fail-fast) --------------------------------------
    // Assinatura DETACHED separa a assinatura do documento; sem o documento
    // original, o CESS não tem o que validar contra. Exigimos document_path.
    if (detached && !document_path) {
        CessError err = local_error(
            "validate_signature",
            "assinatura detached exige o documento original");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // Arquivo de assinatura: sempre obrigatório e validado.
    if (auto bad = check_input_file(signature_path, "arquivo de assinatura",
                                    max_upload_bytes_)) {
        CessError err = local_error("validate_signature", *bad);
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // Documento original: validado SOMENTE quando detached (é quando ele é
    // enviado). Para attached, document_path é ignorado (mesmo se fornecido).
    if (detached) {
        if (auto bad = check_input_file(*document_path, "documento original",
                                        max_upload_bytes_)) {
            CessError err = local_error("validate_signature", *bad);
            if (logger_) logger_->error(err.message);
            return std::unexpected(std::move(err));
        }
    }

    if (logger_) {
        // type/detached são metadados de contrato (não-segredo). O path/conteúdo
        // dos arquivos NÃO entra no log (PII de doc médico — ADR-006).
        logger_->info(Redactor::sanitize(
            "validate_signature: validando assinatura no CESS (type=" +
            std::string(validation_type_string(type)) +
            ", detached=" + (detached ? "true" : "false") + ")"));
    }

    // --- Monta o multipart ---------------------------------------------------
    // Partes: campo de texto "type" + arquivo "signature" (+ "document" se
    // detached). A implementação do IHttpClient faz STREAMING dos arquivos.
    std::vector<bids::core::MultipartPart> parts;
    parts.reserve(detached ? 3u : 2u);
    parts.push_back(bids::core::MultipartPart::text(
        "type", std::string(validation_type_string(type))));
    parts.push_back(bids::core::MultipartPart::file(
        "signature", std::filesystem::path{signature_path}));
    if (detached) {
        parts.push_back(bids::core::MultipartPart::file(
            "document", std::filesystem::path{*document_path}));
    }

    const std::string url = endpoint(base_url_, "/validator-service");

    // SEM Authorization (ver nota de contrato acima). Accept explícito; o
    // Content-Type do multipart é injetado pela implementação.
    std::array<std::string, 1> headers{"Accept: application/json"};

    // S15: repassa o stop_token ao transporte (cancelamento cooperativo, ADR-004).
    auto res = http_->post_multipart_form(
        url, std::span<const bids::core::MultipartPart>(parts),
        std::span<const std::string>(headers), std::move(stop));
    if (!res) {
        CessError err = transport_error(res.error(), "validate_signature");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    const HttpResponse& resp = *res;
    if (!is_success(resp.status_code)) {
        CessError err = http_status_error(resp, "validate_signature");
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // --- Parse defensivo da resposta 2xx -------------------------------------
    auto parsed = bids::json::parse_safe(resp.body, kMaxJsonResponseBytes);
    if (!parsed) {
        CessError err{resp.status_code,
                      Redactor::sanitize("validate_signature: resposta JSON "
                                         "inválida: " + parsed.error()),
                      diag_body(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // "status" de topo é obrigatório (o veredito geral). Ausência/tipo errado =>
    // contrato quebrado, falha cedo (fail-secure: não inventar "válido").
    auto overall = bids::json::get_bool(*parsed, "status");
    if (!overall) {
        CessError err{resp.status_code,
                      Redactor::sanitize("validate_signature: " + overall.error()),
                      diag_body(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    bids::core::ValidationResult out;
    out.overall_status = *overall;

    // "detail" é o objeto com os quatro eixos. Obrigatório (sem ele não há o que
    // reportar). Cada eixo (signature/date/crl/trust) é tolerante: ausente fica
    // com o default (status=false, code=0, message="") — fail-secure. Um eixo
    // PRESENTE com campo de tipo errado é contrato quebrado (get_* falha).
    auto detail = bids::json::get_object(*parsed, "detail");
    if (!detail) {
        CessError err{resp.status_code,
                      Redactor::sanitize("validate_signature: " + detail.error()),
                      diag_body(resp.body)};
        if (logger_) logger_->error(err.message);
        return std::unexpected(std::move(err));
    }

    // Parser local de UM eixo (signature/date/crl/trust). Eixo ausente => default
    // (não-válido, silencioso-mas-seguro). Eixo presente: status/code/message são
    // tolerantes individualmente (ausência vira default; tipo errado quando
    // presente vira erro de parse). Devolve CessError em contrato quebrado.
    auto parse_check =
        [&](std::string_view key) -> std::expected<bids::core::ValidationCheck,
                                                    CessError> {
        bids::core::ValidationCheck chk;
        const auto it = detail->find(key);
        if (it == detail->end() || it->is_null()) {
            return chk;  // eixo ausente: default fail-secure
        }
        if (!it->is_object()) {
            return std::unexpected(CessError{
                resp.status_code,
                Redactor::sanitize("validate_signature: detail." +
                                   std::string(key) + " não é um objeto"),
                diag_body(resp.body)});
        }
        const nlohmann::json& obj = *it;
        if (obj.contains("status")) {
            auto s = bids::json::get_bool(obj, "status");
            if (!s) {
                return std::unexpected(CessError{
                    resp.status_code,
                    Redactor::sanitize("validate_signature: detail." +
                                       std::string(key) + ": " + s.error()),
                    diag_body(resp.body)});
            }
            chk.status = *s;
        }
        if (obj.contains("code")) {
            auto c = bids::json::get_int(obj, "code");
            if (!c) {
                return std::unexpected(CessError{
                    resp.status_code,
                    Redactor::sanitize("validate_signature: detail." +
                                       std::string(key) + ": " + c.error()),
                    diag_body(resp.body)});
            }
            chk.code = *c;
        }
        // message é metadado do CESS (ex.: "CRL is valid") — opcional; ausência
        // vira "". Sanitizamos como defense-in-depth (não deveria ter segredo).
        auto m = bids::json::get_opt_string(obj, "message");
        if (!m) {
            return std::unexpected(CessError{
                resp.status_code,
                Redactor::sanitize("validate_signature: detail." +
                                   std::string(key) + ": " + m.error()),
                diag_body(resp.body)});
        }
        chk.message = Redactor::sanitize(m->value_or(std::string{}));
        return chk;
    };

    if (auto c = parse_check("signature"); c) {
        out.signature = std::move(*c);
    } else {
        if (logger_) logger_->error(c.error().message);
        return std::unexpected(std::move(c).error());
    }
    if (auto c = parse_check("date"); c) {
        out.date = std::move(*c);
    } else {
        if (logger_) logger_->error(c.error().message);
        return std::unexpected(std::move(c).error());
    }
    if (auto c = parse_check("crl"); c) {
        out.crl = std::move(*c);
    } else {
        if (logger_) logger_->error(c.error().message);
        return std::unexpected(std::move(c).error());
    }
    if (auto c = parse_check("trust"); c) {
        out.trust = std::move(*c);
    } else {
        if (logger_) logger_->error(c.error().message);
        return std::unexpected(std::move(c).error());
    }

    if (logger_) {
        // Metadados de contrato (não-segredo): overall + status por eixo. As
        // mensagens dos eixos NÃO entram no log (já são curtas, mas mantemos a
        // disciplina de só logar booleanos/contagem).
        logger_->info(Redactor::sanitize(
            "validate_signature: validação concluída (overall=" +
            std::string(out.overall_status ? "true" : "false") +
            ", signature=" + (out.signature.status ? "true" : "false") +
            ", date=" + (out.date.status ? "true" : "false") +
            ", crl=" + (out.crl.status ? "true" : "false") +
            ", trust=" + (out.trust.status ? "true" : "false") + ")"));
    }

    return out;
}

}  // namespace bids::platform
