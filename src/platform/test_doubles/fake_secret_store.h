// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// FakeSecretStore — test double para ISecretStore (F4b).
//
// Backing store em memória (std::map). Honra o contrato de idempotência:
//   - write: cria ou substitui (sem erro).
//   - remove: chave inexistente retorna sucesso (idempotente conforme contrato).
//   - read: chave inexistente retorna SecretError{NotFound}.
// Não usa libsecret, não depende de D-Bus; adequado para testes unitários.

#include <expected>
#include <map>
#include <string>
#include <string_view>

#include "core/interfaces/i_secret_store.h"

namespace bids::platform::test_doubles {

class FakeSecretStore : public bids::core::ISecretStore {
public:
    // ---- ISecretStore -------------------------------------------------------

    [[nodiscard]] std::expected<std::string, bids::core::SecretError>
    read(std::string_view key) override {
        auto it = store_.find(std::string(key));
        if (it == store_.end()) {
            return std::unexpected(bids::core::SecretError{
                bids::core::SecretErrorKind::NotFound,
                "FakeSecretStore: key not found"});
        }
        return it->second;
    }

    [[nodiscard]] std::expected<void, bids::core::SecretError>
    write(std::string_view key, std::string_view value) override {
        if (fail_writes_) {
            // Simula keyring indisponível na escrita (degradação — ADR-006).
            return std::unexpected(bids::core::SecretError{
                bids::core::SecretErrorKind::BackendUnavailable,
                "FakeSecretStore: writes desabilitadas (teste)"});
        }
        store_[std::string(key)] = std::string(value);
        return {};
    }

    // Conforme o contrato: remover chave inexistente é sucesso.
    [[nodiscard]] std::expected<void, bids::core::SecretError>
    remove(std::string_view key) override {
        store_.erase(std::string(key));
        return {};
    }

    // ---- Helpers de teste ---------------------------------------------------

    // Verifica se a chave existe no store (sem contabilizar como chamada da SUT).
    [[nodiscard]] bool has_key(std::string_view key) const {
        return store_.contains(std::string(key));
    }

    // Retorna o número de chaves presentes.
    [[nodiscard]] std::size_t size() const noexcept { return store_.size(); }

    // Faz as próximas write() falharem com BackendUnavailable (simula keyring
    // indisponível — testa a degradação segura do chamador, ADR-006).
    void set_fail_writes(bool fail) noexcept { fail_writes_ = fail; }

    // Limpa todo o conteúdo (útil para reutilizar entre casos).
    void reset() {
        store_.clear();
        fail_writes_ = false;
    }

private:
    std::map<std::string, std::string> store_;
    bool fail_writes_{false};
};

}  // namespace bids::platform::test_doubles
