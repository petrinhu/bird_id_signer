// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// FakeCessGateway — test double para ICessGateway (F4b).
//
// Cada método retorna um valor configurável via setter correspondente.
// Métodos sem resposta configurada retornam CessError{0, "not configured"}.
// Registra contagem de chamadas por método.
//
// join_signature recebe JoinSignatureRequest move-only; o fake aceita-o por
// valor e o descarta (apenas conta a chamada e retorna o valor configurado).

#include <deque>
#include <expected>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

#include "core/interfaces/i_cess_gateway.h"
#include "shared/secure_string.h"

namespace bids::platform::test_doubles {

using bids::core::CessError;
using bids::core::CreateTransactionRequest;
using bids::core::CreateTransactionResponse;
using bids::core::ICessGateway;
using bids::core::JoinSignatureRequest;
using bids::core::TransactionStatus;
using bids::core::UploadResult;
using bids::core::ValidationResult;
using bids::core::ValidationType;
using bids::shared::SecureString;

class FakeCessGateway : public ICessGateway {
public:
    // ---- Setters de resposta ------------------------------------------------

    void set_create_transaction_response(CreateTransactionResponse r) {
        create_transaction_response_ = std::move(r);
        create_transaction_error_.reset();
    }
    void set_create_transaction_error(CessError e) {
        create_transaction_error_ = std::move(e);
        create_transaction_response_.reset();
    }

    void set_upload_document_response(UploadResult r) {
        upload_document_response_ = std::move(r);
        upload_document_error_.reset();
    }
    void set_upload_document_error(CessError e) {
        upload_document_error_ = std::move(e);
        upload_document_response_.reset();
    }

    void set_get_transaction_response(TransactionStatus r) {
        get_transaction_response_ = std::move(r);
        get_transaction_error_.reset();
    }
    void set_get_transaction_error(CessError e) {
        get_transaction_error_ = std::move(e);
        get_transaction_response_.reset();
    }

    // Sequência de respostas para get_transaction (polling — F6). Cada chamada
    // consome o próximo item da fila; esgotada a fila, cai no comportamento
    // single (get_transaction_response_/error_). Permite simular PENDING→…→pronto
    // e erros transitórios intercalados sem variar estado global a cada chamada.
    void push_get_transaction_response(TransactionStatus r) {
        get_transaction_queue_.push_back(QueuedStatus{std::move(r), std::nullopt});
    }
    void push_get_transaction_error(CessError e) {
        get_transaction_queue_.push_back(QueuedStatus{std::nullopt, std::move(e)});
    }

    // Hook chamado no INÍCIO de cada get_transaction, recebendo o nº da chamada
    // (1-based). Permite ao teste simular eventos concorrentes de forma
    // determinística — ex.: pedir stop após a 1a tentativa de polling (F6) para
    // exercitar a checagem de cancelamento ENTRE tentativas.
    void set_get_transaction_hook(std::function<void(int)> hook) {
        get_transaction_hook_ = std::move(hook);
    }

    void set_join_signature_response(TransactionStatus r) {
        join_signature_response_ = std::move(r);
        join_signature_error_.reset();
    }
    void set_join_signature_error(CessError e) {
        join_signature_error_ = std::move(e);
        join_signature_response_.reset();
    }

    // Sequência de respostas para join_signature (guard de idempotência — F7).
    // Mesma estratégia da fila de get_transaction: cada chamada consome o próximo
    // item; esgotada, cai no comportamento single. Permite simular join transiente
    // → re-join após o guard.
    void push_join_signature_response(TransactionStatus r) {
        join_signature_queue_.push_back(QueuedStatus{std::move(r), std::nullopt});
    }
    void push_join_signature_error(CessError e) {
        join_signature_queue_.push_back(QueuedStatus{std::nullopt, std::move(e)});
    }

    // download_document retorna void; configura sucesso (padrão) ou erro.
    void set_download_document_ok() {
        download_document_error_.reset();
    }
    void set_download_document_error(CessError e) {
        download_document_error_ = std::move(e);
    }

    // revoke_session retorna void; configura sucesso (padrão) ou erro.
    void set_revoke_session_ok() {
        revoke_session_error_.reset();
    }
    void set_revoke_session_error(CessError e) {
        revoke_session_error_ = std::move(e);
    }

    void set_validate_signature_response(ValidationResult r) {
        validate_signature_response_ = std::move(r);
        validate_signature_error_.reset();
    }
    void set_validate_signature_error(CessError e) {
        validate_signature_error_ = std::move(e);
        validate_signature_response_.reset();
    }

    // ---- set_session_auth: observabilidade (S13) ----------------------------

    // Quantas vezes set_session_auth foi chamado.
    [[nodiscard]] int set_session_auth_call_count() const noexcept {
        return set_session_auth_calls_;
    }
    // Último token recebido (compare via .view()). Cópia protegida (SecureString).
    [[nodiscard]] const SecureString& last_session_token() const noexcept {
        return last_session_token_;
    }
    // Último authorization (header VCSchema/Bearer pronto) recebido.
    [[nodiscard]] const std::string& last_session_authorization() const noexcept {
        return last_session_authorization_;
    }
    // Valor de set_session_auth_call_count() observado no INÍCIO do 1º
    // create_transaction. >= 1 prova que a credencial foi definida ANTES de C1
    // (S13). -1 enquanto create_transaction ainda não foi chamado.
    [[nodiscard]] int set_session_auth_calls_before_first_create() const noexcept {
        return set_session_auth_before_first_create_;
    }

    // ---- Contadores de chamadas ---------------------------------------------

    [[nodiscard]] int create_transaction_call_count() const noexcept {
        return create_transaction_calls_;
    }
    [[nodiscard]] int upload_document_call_count() const noexcept {
        return upload_document_calls_;
    }
    [[nodiscard]] int get_transaction_call_count() const noexcept {
        return get_transaction_calls_;
    }
    [[nodiscard]] int join_signature_call_count() const noexcept {
        return join_signature_calls_;
    }
    [[nodiscard]] int download_document_call_count() const noexcept {
        return download_document_calls_;
    }
    // Base/filename do último download (p/ o teste do I1 verificar que a API
    // evoluída recebeu base confiável + filename do CESS — F8).
    [[nodiscard]] const std::string& last_download_base_dir() const noexcept {
        return last_base_dir_;
    }
    [[nodiscard]] const std::string& last_download_filename() const noexcept {
        return last_filename_;
    }
    [[nodiscard]] int revoke_session_call_count() const noexcept {
        return revoke_session_calls_;
    }
    [[nodiscard]] int validate_signature_call_count() const noexcept {
        return validate_signature_calls_;
    }

    // S15 — stop_token recebido na ÚLTIMA chamada de rede (qualquer método). Um
    // teste pode asserir stop_possible()/stop_requested() para confirmar que o
    // cancelamento cooperativo foi propagado até a porta. Default {} antes da 1ª
    // chamada (sem source).
    [[nodiscard]] const std::stop_token& last_stop_token() const noexcept {
        return last_stop_;
    }

    // Zera contadores e respostas.
    void reset() {
        create_transaction_response_.reset();
        create_transaction_error_.reset();
        upload_document_response_.reset();
        upload_document_error_.reset();
        get_transaction_response_.reset();
        get_transaction_error_.reset();
        get_transaction_queue_.clear();
        get_transaction_hook_ = nullptr;
        join_signature_response_.reset();
        join_signature_error_.reset();
        join_signature_queue_.clear();
        download_document_error_.reset();
        last_base_dir_.clear();
        last_filename_.clear();
        revoke_session_error_.reset();
        validate_signature_response_.reset();
        validate_signature_error_.reset();
        last_session_token_.clear();
        last_session_authorization_.clear();
        last_stop_ = std::stop_token{};  // S15: volta ao default (sem source)
        create_transaction_calls_  = 0;
        upload_document_calls_     = 0;
        get_transaction_calls_     = 0;
        join_signature_calls_      = 0;
        download_document_calls_   = 0;
        revoke_session_calls_      = 0;
        validate_signature_calls_  = 0;
        set_session_auth_calls_    = 0;
        set_session_auth_before_first_create_ = -1;
    }

    // ---- ICessGateway -------------------------------------------------------

    [[nodiscard]] std::expected<CreateTransactionResponse, CessError>
    create_transaction(const CreateTransactionRequest& /*request*/,
                       std::stop_token stop = {}) override {
        ++create_transaction_calls_;
        last_stop_ = std::move(stop);  // S15: observa o token propagado (defaulted)
        // Registra (uma única vez) quantos set_session_auth haviam ocorrido ANTES
        // do 1º create — prova de ordenação para o teste do S13.
        if (set_session_auth_before_first_create_ < 0) {
            set_session_auth_before_first_create_ = set_session_auth_calls_;
        }
        if (create_transaction_error_) {
            return std::unexpected(*create_transaction_error_);
        }
        if (create_transaction_response_) {
            return *create_transaction_response_;
        }
        return std::unexpected(
            CessError{0, "FakeCessGateway: create_transaction not configured", {}});
    }

    [[nodiscard]] std::expected<UploadResult, CessError>
    upload_document(std::string_view /*tcn*/,
                    std::string_view /*file_path*/,
                    std::string_view /*sig_id*/ = "default",
                    std::stop_token stop = {}) override {
        ++upload_document_calls_;
        last_stop_ = std::move(stop);  // S15
        if (upload_document_error_) {
            return std::unexpected(*upload_document_error_);
        }
        if (upload_document_response_) {
            return *upload_document_response_;
        }
        return std::unexpected(
            CessError{0, "FakeCessGateway: upload_document not configured", {}});
    }

    [[nodiscard]] std::expected<TransactionStatus, CessError>
    get_transaction(std::string_view /*tcn*/, std::stop_token stop = {}) override {
        ++get_transaction_calls_;
        last_stop_ = std::move(stop);  // S15
        if (get_transaction_hook_) {
            get_transaction_hook_(get_transaction_calls_);
        }
        // Fila (polling) tem prioridade: consome o próximo item programado.
        if (!get_transaction_queue_.empty()) {
            QueuedStatus q = std::move(get_transaction_queue_.front());
            get_transaction_queue_.pop_front();
            if (q.error) {
                return std::unexpected(*q.error);
            }
            return *q.status;
        }
        if (get_transaction_error_) {
            return std::unexpected(*get_transaction_error_);
        }
        if (get_transaction_response_) {
            return *get_transaction_response_;
        }
        return std::unexpected(
            CessError{0, "FakeCessGateway: get_transaction not configured", {}});
    }

    [[nodiscard]] std::expected<TransactionStatus, CessError>
    join_signature(std::string_view /*tcn*/,
                   const JoinSignatureRequest& /*request*/,
                   std::stop_token stop = {}) override {
        ++join_signature_calls_;
        last_stop_ = std::move(stop);  // S15
        if (!join_signature_queue_.empty()) {
            QueuedStatus q = std::move(join_signature_queue_.front());
            join_signature_queue_.pop_front();
            if (q.error) {
                return std::unexpected(*q.error);
            }
            return *q.status;
        }
        if (join_signature_error_) {
            return std::unexpected(*join_signature_error_);
        }
        if (join_signature_response_) {
            return *join_signature_response_;
        }
        return std::unexpected(
            CessError{0, "FakeCessGateway: join_signature not configured", {}});
    }

    [[nodiscard]] std::expected<void, CessError>
    download_document(std::string_view /*tcn*/,
                      int /*doc_id*/,
                      std::string_view base_dir,
                      std::string_view filename,
                      std::stop_token stop = {}) override {
        ++download_document_calls_;
        last_stop_ = std::move(stop);  // S15
        last_base_dir_ = std::string(base_dir);   // p/ o teste verificar o destino
        last_filename_ = std::string(filename);
        if (download_document_error_) {
            return std::unexpected(*download_document_error_);
        }
        return {};  // sucesso padrão: não grava arquivo (fake)
    }

    [[nodiscard]] std::expected<void, CessError>
    revoke_session(const SecureString& /*access_token*/,
                   std::stop_token stop = {}) override {
        ++revoke_session_calls_;
        last_stop_ = std::move(stop);  // S15
        if (revoke_session_error_) {
            return std::unexpected(*revoke_session_error_);
        }
        return {};
    }

    [[nodiscard]] std::expected<ValidationResult, CessError>
    validate_signature(ValidationType /*type*/,
                       std::string_view /*signature_path*/,
                       bool /*detached*/,
                       std::optional<std::string_view> /*document_path*/ =
                           std::nullopt,
                       std::stop_token stop = {}) override {
        ++validate_signature_calls_;
        last_stop_ = std::move(stop);  // S15
        if (validate_signature_error_) {
            return std::unexpected(*validate_signature_error_);
        }
        if (validate_signature_response_) {
            return *validate_signature_response_;
        }
        return std::unexpected(CessError{
            0, "FakeCessGateway: validate_signature not configured", {}});
    }

    void set_session_auth(SecureString token,
                          std::string authorization) override {
        ++set_session_auth_calls_;
        // Cópia protegida do token (move do parâmetro recebido por valor — sem
        // cópia extra de segredo). O teste compara via .view().
        last_session_token_ = std::move(token);
        last_session_authorization_ = std::move(authorization);
    }

private:
    // Item da fila de polling de get_transaction: ou um status, ou um erro.
    struct QueuedStatus {
        std::optional<TransactionStatus> status;
        std::optional<CessError>         error;
    };

    std::optional<CreateTransactionResponse> create_transaction_response_;
    std::optional<CessError>                 create_transaction_error_;
    std::optional<UploadResult>              upload_document_response_;
    std::optional<CessError>                 upload_document_error_;
    std::optional<TransactionStatus>         get_transaction_response_;
    std::optional<CessError>                 get_transaction_error_;
    std::deque<QueuedStatus>                 get_transaction_queue_;
    std::function<void(int)>                 get_transaction_hook_;
    std::optional<TransactionStatus>         join_signature_response_;
    std::optional<CessError>                 join_signature_error_;
    std::deque<QueuedStatus>                 join_signature_queue_;
    std::optional<CessError>                 download_document_error_;
    std::string                              last_base_dir_;
    std::string                              last_filename_;
    std::optional<CessError>                 revoke_session_error_;
    std::optional<ValidationResult>          validate_signature_response_;
    std::optional<CessError>                 validate_signature_error_;

    // set_session_auth (S13): último token/authorization e ordenação vs create.
    SecureString last_session_token_;
    std::string  last_session_authorization_;

    // S15 — stop_token da última chamada de rede (observável p/ asserir propagação).
    std::stop_token last_stop_;

    int create_transaction_calls_ {0};
    int upload_document_calls_    {0};
    int get_transaction_calls_    {0};
    int join_signature_calls_     {0};
    int download_document_calls_  {0};
    int revoke_session_calls_     {0};
    int validate_signature_calls_ {0};
    int set_session_auth_calls_   {0};
    // -1 até o 1º create_transaction; depois, nº de set_session_auth antes dele.
    int set_session_auth_before_first_create_ {-1};
};

}  // namespace bids::platform::test_doubles
