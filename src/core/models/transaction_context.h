// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// A1 — TransactionContext (Back / ADR-001, ADR-005, ADR-006).
//
// Estado acumulado de UMA execução do pipeline de assinatura (I1). Cada etapa
// da SAGA lê o que as anteriores produziram e acrescenta o seu resultado:
//   - create_transaction (C1) preenche tcn + certificate_alias;
//   - get_transaction (C3) preenche documents (com prepared_hash);
//   - sign_hash (C4) preenche raw_signatures (índice casado com documents);
//   - join_signature/download (C5/C6) consomem tudo.
//
// raw_signatures são SEGREDO (ADR-006): vivem em SecureString e zeram ao fim
// do fluxo (a destruição do contexto zera os buffers — zeragem determinística).
// Por isso o contexto é MOVE-ONLY: copiá-lo multiplicaria segredos em RAM.
//
// Header-only, sem dependência de plataforma (ADR-001).

#include <string>
#include <vector>

#include "core/interfaces/i_cess_gateway.h"
#include "shared/secure_string.h"

namespace bids::core {

struct TransactionContext {
    std::string tcn;                // Transaction Control Number (do CESS — C1)
    std::string certificate_alias;  // certificado escolhido p/ esta execução
    std::vector<CessDocument> documents;  // estado por documento (C3)
    // Assinaturas cruas (base64) devolvidas pelo Bird-ID (C4), na MESMA ordem
    // de `documents`. SecureString ⇒ zeradas na destruição do contexto.
    std::vector<bids::shared::SecureString> raw_signatures;

    TransactionContext() = default;
    TransactionContext(TransactionContext&&) noexcept = default;
    TransactionContext& operator=(TransactionContext&&) noexcept = default;
    TransactionContext(const TransactionContext&) = delete;
    TransactionContext& operator=(const TransactionContext&) = delete;
};

}  // namespace bids::core
