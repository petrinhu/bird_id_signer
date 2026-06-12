// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Forwarding header — SecureString foi movido para src/shared/ (camada neutra)
// para resolver ADR-001 (Back não deve depender de Foundation). Qualquer código
// em platform/ que precise de SecureString deve incluir "shared/secure_string.h"
// diretamente. Este header existe apenas para não quebrar inclusões legadas
// durante a transição.

#pragma once
#include "shared/secure_string.h"

namespace bids::platform {
using bids::shared::SecureString;
using bids::shared::init_secure_memory;
}  // namespace bids::platform
