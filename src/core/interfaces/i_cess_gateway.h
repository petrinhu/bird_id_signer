// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ICessGateway — porta para o CESS (Back / ADR-001).
//
// Servidor local (http://cess.local) ou homologação
// (https://cess.lab.vaultid.com.br). Cobre o ciclo de preparação/junção:
//   - create_transaction .... POST /signature-service                 → tcn
//   - upload_document ....... POST /file-transfer/<tcn>/eot/<sig_id>   (multipart)
//   - get_transaction ....... GET  /signature-service/<tcn>           → prepared_hash
//   - join_signature ........ POST /join-signature/<tcn>
//   - download_document ..... GET  /file-transfer/<tcn>/<doc_id>       (salva em disco)
//   - revoke_session ........ POST /revoke
//
// Implementação concreta: A3/C1–C6 na Foundation, herdando IHttpClient (F2).
// Test double: CessGatewayFake (F4b), sem rede.
//
// --- NOTA DE CONTRATO (toleração 2xx) --------------------------------------
// GET /signature-service/<tcn> retorna HTTP 201 (não 200) — anomalia do CESS a
// confirmar em homologação (ver C3). A IMPLEMENTAÇÃO concreta deve aceitar TODA
// a família 2xx como sucesso e logar o status exato; esta porta de domínio não
// expõe o status HTTP cru (devolve o struct já parseado). Mesmo cuidado vale
// para os demais endpoints (POSTs respondem 201).
//
// --- ADR-001 (resolvido) ----------------------------------------------------
// SecureString reside em src/shared/ (camada neutra). Back inclui
// "shared/secure_string.h" sem criar dependência de Foundation — ADR-001 limpo.
// ---------------------------------------------------------------------------

#include <expected>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include "shared/secure_string.h"

namespace bids::core {

using bids::shared::SecureString;

// Erro de aplicação do CESS (HTTP completou; resposta indica falha). Falhas de
// transporte chegam como HttpError no IHttpClient. message/body sanitizados
// (sem raw_signature/access_token/PEM em claro — ADR-006).
struct CessError {
    int status_code{0};
    std::string message;
    std::string body;
};

// Tipo de assinatura do documento. Sum type explícito em vez de string mágica:
// o chamador (G4) escolhe e a implementação (C1) mapeia para o campo "type" do
// CESS. Os três primeiros são o escopo principal do app; os demais existem para
// completude do contrato do CESS.
enum class DocumentType {
    PdfSignature,   // "PDFSignature" — PDF ≥ 1.3, assinatura PAdES integrada
    CmsAttached,    // "CMS-attached"  — qualquer arquivo, conteúdo anexado
    CmsDetached,    // "CMS-detached"  — qualquer arquivo, assinatura separada
    CAdESAttached,  // "CAdES-attached"
    CAdESDetached,  // "CAdES-detached"
    PAdES,          // "PAdES"
    XAdES,          // "XAdES" — XML
};

// Opções de assinatura visível (apenas para PdfSignature/PAdES — G9). Toda a
// struct é opcional no create_transaction; quando ausente, assinatura invisível.
struct SignatureSettings {
    std::string id{"default"};   // id do signature_setting
    std::string contact;          // ex.: telefone
    std::string location;         // ex.: "São Paulo, SP"
    std::string reason;           // ex.: "Aprovação"
    bool visible{true};           // visible_signature
    int sign_page{1};             // visible_sign_page (1-based)
    int sign_x{0};                // visible_sign_x
    int sign_y{0};                // visible_sign_y
    int sign_width{0};            // visible_sign_width
    int sign_height{0};           // visible_sign_height
    std::string image_data_uri;   // "data:image/png;base64,..." da rubrica (opcional)
};

// ---- create_transaction ---------------------------------------------------

struct CreateTransactionRequest {
    std::string certificate_alias;
    DocumentType type{DocumentType::PdfSignature};
    std::string hash_algorithm{"SHA256"};
    // Política de assinatura padrão = PAdES AD-RB (Referência Básica) — a mesma
    // do fluxo médico real do usuário (verificado em doc SOLUTI/Lacuna, OID
    // 2.16.76.1.7.1.11.1). NÃO exposta na UI (sem jargão cripto, ADR-013).
    // Nota: a data/hora é registrada pelo Bird-ID DENTRO do conteúdo assinado
    // (protegida contra adulteração), mas NÃO é carimbo de tempo de ACT
    // independente; AD-RT/RA (com ACT, custo por carimbo) só se exigir prova de
    // tempo por terceiro p/ guarda de longuíssimo prazo. Hash permanece SHA256.
    std::string policy{"AD_RB"};
    std::optional<SignatureSettings> signature_settings{};  // só faz sentido p/ PDF
};

struct CreateTransactionResponse {
    std::string tcn;                // Transaction Control Number (UUID)
    std::string certificate_alias;  // ecoado pelo CESS
};

// ---- upload_document ------------------------------------------------------

struct UploadResult {
    bool eot{false};            // end-of-transfer confirmado pelo CESS
    std::string executed_mode;  // ex.: "batch"
};

// ---- get_transaction ------------------------------------------------------

// Documento dentro de uma transação. prepared_hash é o hex a enviar ao Bird-ID
// (sign_hash). result/prepared_result são URLs servidas pelo CESS.
struct CessDocument {
    int id{0};
    std::string original_file_name;
    std::string status;            // "SIGNED" / "WAITING" / "ERROR" (doc VaultID; antes "PENDING")
    std::string prepared_hash;     // hex p/ assinar no Bird-ID (vazio até preparar)
    std::string prepared_checksum; // checksum do documento preparado
    std::string result;            // URL do resultado (download) quando disponível
};

struct TransactionStatus {
    std::string tcn;
    int status{0};                  // status numérico do CESS (ex.: 200 no corpo)
    bool eot{false};
    std::vector<CessDocument> documents;
};

// ---- join_signature -------------------------------------------------------

// Par (documento, assinatura) para junção. raw_signature é a base64 retornada
// pelo Bird-ID (segredo — ADR-006).
struct SignaturePart {
    int doc_id{0};
    SecureString raw_signature;

    SignaturePart() = default;
    explicit SignaturePart(int id) : doc_id(id) {}
    SignaturePart(SignaturePart&&) noexcept = default;
    SignaturePart& operator=(SignaturePart&&) noexcept = default;
    SignaturePart(const SignaturePart&) = delete;
    SignaturePart& operator=(const SignaturePart&) = delete;
};

struct JoinSignatureRequest {
    std::vector<SignaturePart> parts;      // move-only (SecureString dentro)
    std::vector<std::string> certificates; // PEM(s) da cadeia, URL-encoded na impl.

    JoinSignatureRequest() = default;
    JoinSignatureRequest(JoinSignatureRequest&&) noexcept = default;
    JoinSignatureRequest& operator=(JoinSignatureRequest&&) noexcept = default;
    JoinSignatureRequest(const JoinSignatureRequest&) = delete;
    JoinSignatureRequest& operator=(const JoinSignatureRequest&) = delete;
};

// ---- validate_signature (C7) ----------------------------------------------

// Tipo de validação aceito pelo CESS no POST /validator-service. Sum type
// explícito em vez de string mágica: o chamador escolhe Cms/CAdES e a
// implementação (C7) mapeia para o campo "type" do formulário ("CMS"/"CAdES").
enum class ValidationType {
    Cms,    // "CMS"
    CAdES,  // "CAdES"
};

// Resultado de UM dos quatro eixos de validação do CESS (signature/date/crl/
// trust). Espelha o objeto retornado em detail.<eixo>: { status, code, message }.
// `code`/`message` são metadados de diagnóstico do CESS (não-segredo); message é
// sanitizada na borda como defense-in-depth (ADR-006).
struct ValidationCheck {
    bool status{false};   // true = eixo íntegro/válido
    int code{0};          // código numérico do CESS (ex.: 1185) — 0 se ausente
    std::string message;  // mensagem do CESS (ex.: "CRL is valid") — "" se ausente
};

// Resultado completo da validação (POST /validator-service). overall_status é o
// "status" de topo (true = tudo íntegro); os quatro eixos detalham o porquê.
// NÃO substitui a validação oficial do ITI (apenas a checagem do CESS) — ver
// CLAUDE.md §7. Eixos ausentes no corpo ficam com o default (status=false,
// code=0, message="") — fail-secure: ausência não vira "válido" silencioso.
struct ValidationResult {
    bool overall_status{false};
    ValidationCheck signature;  // detail.signature
    ValidationCheck date;       // detail.date
    ValidationCheck crl;        // detail.crl
    ValidationCheck trust;      // detail.trust
};

// ---------------------------------------------------------------------------

class ICessGateway {
public:
    virtual ~ICessGateway() = default;

    // Define a credencial da sessão para as chamadas CESS subsequentes (C1–C6).
    // Deve ser chamada APÓS a autenticação (A2/pwd_authorize ou sessão reusada do
    // keyring) e ANTES de create_transaction — sem ela, as chamadas sairiam sem
    // Authorization (S13). authorization = valor PRONTO do header ("VCSchema <b64>"
    // de A2; embute base64(username|access_token) → é SEGREDO, ADR-006: nunca
    // logar); quando vazio, a implementação cai no Bearer <token>. O token segue
    // necessário para o revoke (POST /revoke recebe o token explicitamente).
    virtual void set_session_auth(bids::shared::SecureString token,
                                  std::string authorization) = 0;

    // --- CANCELAMENTO COOPERATIVO (ADR-004, S15) ---------------------------
    // Cada método de rede recebe um std::stop_token como ÚLTIMO parâmetro
    // (defaulted {}). A implementação concreta o REPASSA ao IHttpClient, que o
    // liga ao CURLOPT_XFERINFOFUNCTION: sinalizar o stop_source aborta a
    // transferência HTTP EM CURSO dentro da etapa (não só ENTRE etapas). O default
    // {} (sem source associado) = sem cancelamento, preservando os call-sites que
    // não cancelam. set_session_auth é setter — NÃO recebe token.

    // POST /signature-service. Cria a transação e devolve o tcn.
    [[nodiscard]] virtual std::expected<CreateTransactionResponse, CessError>
    create_transaction(const CreateTransactionRequest& request,
                       std::stop_token stop = {}) = 0;

    // POST /file-transfer/<tcn>/eot/<sig_id>. Faz upload (multipart) de um
    // arquivo do disco. sig_id default "default"; file_path por const ref de
    // string (a porta de domínio não depende de <filesystem> — a implementação
    // converte; o IHttpClient é quem recebe std::filesystem::path).
    [[nodiscard]] virtual std::expected<UploadResult, CessError>
    upload_document(std::string_view tcn,
                    std::string_view file_path,
                    std::string_view sig_id = "default",
                    std::stop_token stop = {}) = 0;

    // GET /signature-service/<tcn>. Lê o estado e o prepared_hash. Tolera 2xx
    // (ver nota de contrato no topo).
    [[nodiscard]] virtual std::expected<TransactionStatus, CessError>
    get_transaction(std::string_view tcn, std::stop_token stop = {}) = 0;

    // POST /join-signature/<tcn>. Junta a(s) assinatura(s) ao documento.
    [[nodiscard]] virtual std::expected<TransactionStatus, CessError>
    join_signature(std::string_view tcn, const JoinSignatureRequest& request,
                   std::stop_token stop = {}) = 0;

    // GET /file-transfer/<tcn>/<doc_id>. Baixa o arquivo assinado e o grava em
    // base_dir/filename.
    //
    // F8 (decisão do líder supremo, §10.1 do design doc i1-orquestrador):
    //   - base_dir: diretório de destino CONFIÁVEL. O chamador (I1) o resolve e
    //     valida UMA vez (realpath, recusa symlink que escapa) — defense-in-depth.
    //   - filename: nome do arquivo NÃO-confiável (deriva do original_file_name
    //     vindo do CESS). A implementação valida que é um BASENAME PURO (sem "/",
    //     "\\", "..", vazio) e o ANCORA dentro de base_dir, com contenção canônica
    //     fail-secure (CWE-22/S5). Caminho inseguro recusa SEM HTTP e SEM gravar.
    //
    // Separar base confiável de nome não-confiável fecha o gap do symlink no
    // diretório-pai (que a assinatura antiga, só com dest_path, não cobria).
    // Retorna void: o efeito é o arquivo gravado.
    [[nodiscard]] virtual std::expected<void, CessError>
    download_document(std::string_view tcn,
                      int doc_id,
                      std::string_view base_dir,
                      std::string_view filename,
                      std::stop_token stop = {}) = 0;

    // POST /revoke. Revoga a sessão (logout). access_token por const&.
    [[nodiscard]] virtual std::expected<void, CessError>
    revoke_session(const SecureString& access_token,
                   std::stop_token stop = {}) = 0;

    // POST /validator-service (C7). Valida uma assinatura no CESS (multipart):
    // campo de texto `type` (Cms/CAdES), arquivo `signature` e — APENAS para
    // assinaturas DETACHED — o arquivo `document` original. Devolve o
    // ValidationResult parseado (overall + 4 eixos). NÃO substitui a validação
    // oficial do ITI (CLAUDE.md §7).
    //
    // Validação de borda (fail-fast, SEM HTTP): para uma assinatura DETACHED,
    // document_path é OBRIGATÓRIO — a implementação recusa com CessError local
    // (status 0) se ausente. O exemplo do contrato NÃO envia Authorization neste
    // endpoint; a implementação documenta a decisão (ver cess_gateway.cpp).
    //
    // `detached` distingue o caso: o chamador sabe se a assinatura é destacada
    // (CMS-detached/CAdES-detached) — só então o `document` original é exigido e
    // enviado. Para attached, document_path é ignorado.
    [[nodiscard]] virtual std::expected<ValidationResult, CessError>
    validate_signature(ValidationType type,
                       std::string_view signature_path,
                       bool detached,
                       std::optional<std::string_view> document_path = std::nullopt,
                       std::stop_token stop = {}) = 0;

protected:
    ICessGateway() = default;
    ICessGateway(const ICessGateway&) = default;
    ICessGateway(ICessGateway&&) = default;
    ICessGateway& operator=(const ICessGateway&) = default;
    ICessGateway& operator=(ICessGateway&&) = default;
};

}  // namespace bids::core
