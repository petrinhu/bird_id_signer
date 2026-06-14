// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// SystemClock — implementacao concreta de IClock (Foundation / ADR-001).
//
// Encapsula std::chrono::system_clock::now() para a SAGA (I1) e a gestao de
// sessao (expires_at) — exatamente o mecanismo previsto em core/interfaces/
// i_clock.h. O test double e o FakeClock (controla o "agora" sem esperar tempo
// real); este e o relogio de producao, injetado no SignOrchestrator pela App.
//
// Header-only: e so um adaptador de uma chamada padrao; nao ha estado nem
// dependencia de plataforma alem da <chrono> (biblioteca padrao). Mantido em
// src/platform/ por ser o "mecanismo concreto" (Foundation), coerente com o
// criterio do ADR-001 (mecanismos na Foundation; o Back so ve a porta IClock).

#include <chrono>

#include "core/interfaces/i_clock.h"

namespace bids::platform {

class SystemClock final : public bids::core::IClock {
public:
    [[nodiscard]] std::chrono::system_clock::time_point now() const override {
        return std::chrono::system_clock::now();
    }
};

}  // namespace bids::platform
