// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// A1 — OAuthToken (Back / ADR-001, ADR-006, ADR-008).
//
// Sessão OAuth2 ativa contra o Bird-ID Cloud (scope=signature_session —
// ADR-008). O access_token é segredo: vive em SecureString (zeragem
// determinística) e, quando persistido, vai para o keyring com expires_at
// (F6/ADR-006) — nunca para arquivo.
//
// expires_at é derivado de expires_in no momento da resposta:
//   expires_at = clock.now() + seconds(expires_in)
// A checagem de validade usa IClock injetado (testável com FakeClock — F4b).
//
// Move-only por conter SecureString: impede cópias acidentais do segredo.
// Header-only, sem dependência de plataforma (ADR-001).

#include <chrono>
#include <string>

#include "shared/secure_string.h"

namespace bids::core {

struct OAuthToken {
    bids::shared::SecureString access_token;  // bearer da sessão (ADR-006)
    int expires_in{0};                        // validade em segundos (cru da API)
    std::chrono::system_clock::time_point expires_at{};  // instante absoluto
    std::string provider;              // provider resolvido (ex.: "SOLUTIHOM")
    std::string authorization_header;  // "VCSchema ..." p/ falar com o CESS

    OAuthToken() = default;
    OAuthToken(OAuthToken&&) noexcept = default;
    OAuthToken& operator=(OAuthToken&&) noexcept = default;
    OAuthToken(const OAuthToken&) = delete;
    OAuthToken& operator=(const OAuthToken&) = delete;

    // Token utilizável neste instante? `now` vem de IClock::now() (injetado —
    // nunca chamar system_clock direto no Mid/Back, para manter testabilidade).
    [[nodiscard]] bool is_valid_at(
        std::chrono::system_clock::time_point now) const noexcept {
        return !access_token.empty() && now < expires_at;
    }
};

}  // namespace bids::core
