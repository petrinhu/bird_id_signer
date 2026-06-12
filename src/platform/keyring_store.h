// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "core/interfaces/i_secret_store.h"

#include <expected>
#include <string>
#include <string_view>

namespace bids::platform {

// Implementa ISecretStore via libsecret (GNOME Secret Service / KWallet).
//
// Schema: "org.vaultid.BirdIdSigner"; atributo único: "key" (STRING).
//
// Degradação segura: sem serviço de keyring → BackendUnavailable.
// NUNCA usa arquivo como fallback (ADR-006).
class KeyringStore : public bids::core::ISecretStore {
public:
    [[nodiscard]] std::expected<std::string, bids::core::SecretError>
    read(std::string_view key) override;

    [[nodiscard]] std::expected<void, bids::core::SecretError>
    write(std::string_view key, std::string_view value) override;

    [[nodiscard]] std::expected<void, bids::core::SecretError>
    remove(std::string_view key) override;
};

}  // namespace bids::platform
