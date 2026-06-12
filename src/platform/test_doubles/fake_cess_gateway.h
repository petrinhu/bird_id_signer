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

#include <expected>
#include <optional>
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

    void set_join_signature_response(TransactionStatus r) {
        join_signature_response_ = std::move(r);
        join_signature_error_.reset();
    }
    void set_join_signature_error(CessError e) {
        join_signature_error_ = std::move(e);
        join_signature_response_.reset();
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
    [[nodiscard]] int revoke_session_call_count() const noexcept {
        return revoke_session_calls_;
    }

    // Zera contadores e respostas.
    void reset() {
        create_transaction_response_.reset();
        create_transaction_error_.reset();
        upload_document_response_.reset();
        upload_document_error_.reset();
        get_transaction_response_.reset();
        get_transaction_error_.reset();
        join_signature_response_.reset();
        join_signature_error_.reset();
        download_document_error_.reset();
        revoke_session_error_.reset();
        create_transaction_calls_  = 0;
        upload_document_calls_     = 0;
        get_transaction_calls_     = 0;
        join_signature_calls_      = 0;
        download_document_calls_   = 0;
        revoke_session_calls_      = 0;
    }

    // ---- ICessGateway -------------------------------------------------------

    [[nodiscard]] std::expected<CreateTransactionResponse, CessError>
    create_transaction(const CreateTransactionRequest& /*request*/) override {
        ++create_transaction_calls_;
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
                    std::string_view /*sig_id*/ = "default") override {
        ++upload_document_calls_;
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
    get_transaction(std::string_view /*tcn*/) override {
        ++get_transaction_calls_;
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
                   const JoinSignatureRequest& /*request*/) override {
        ++join_signature_calls_;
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
                      std::string_view /*dest_path*/) override {
        ++download_document_calls_;
        if (download_document_error_) {
            return std::unexpected(*download_document_error_);
        }
        return {};  // sucesso padrão: não grava arquivo (fake)
    }

    [[nodiscard]] std::expected<void, CessError>
    revoke_session(const SecureString& /*access_token*/) override {
        ++revoke_session_calls_;
        if (revoke_session_error_) {
            return std::unexpected(*revoke_session_error_);
        }
        return {};
    }

private:
    std::optional<CreateTransactionResponse> create_transaction_response_;
    std::optional<CessError>                 create_transaction_error_;
    std::optional<UploadResult>              upload_document_response_;
    std::optional<CessError>                 upload_document_error_;
    std::optional<TransactionStatus>         get_transaction_response_;
    std::optional<CessError>                 get_transaction_error_;
    std::optional<TransactionStatus>         join_signature_response_;
    std::optional<CessError>                 join_signature_error_;
    std::optional<CessError>                 download_document_error_;
    std::optional<CessError>                 revoke_session_error_;

    int create_transaction_calls_ {0};
    int upload_document_calls_    {0};
    int get_transaction_calls_    {0};
    int join_signature_calls_     {0};
    int download_document_calls_  {0};
    int revoke_session_calls_     {0};
};

}  // namespace bids::platform::test_doubles
