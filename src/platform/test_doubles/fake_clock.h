// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// FakeClock — test double para IClock (F4b).
//
// Permite fixar o "agora" para testes determinísticos e avançar o relógio
// manualmente. Útil para simular expiração de access_token sem esperar
// segundos reais (ADR-005/ADR-006).
//
// Uso típico:
//   FakeClock clock;
//   clock.set_now(std::chrono::system_clock::now());
//   clock.advance(std::chrono::seconds{3600});  // avança 1h

#include <chrono>

#include "core/interfaces/i_clock.h"

namespace bids::platform::test_doubles {

class FakeClock : public bids::core::IClock {
public:
    using time_point = std::chrono::system_clock::time_point;
    using duration   = std::chrono::system_clock::duration;

    // Constrói com o instante fixo dado (default: epoch).
    explicit FakeClock(time_point initial = time_point{}) noexcept
        : now_(initial) {}

    // Fixa o "agora" para o valor dado.
    void set_now(time_point tp) noexcept { now_ = tp; }

    // Avança o relógio pelo delta fornecido (pode ser negativo para retroceder).
    void advance(duration delta) noexcept { now_ += delta; }

    // Conveniência: avança por N segundos.
    void advance_seconds(long secs) noexcept {
        now_ += std::chrono::seconds{secs};
    }

    // ---- IClock -------------------------------------------------------------

    [[nodiscard]] time_point now() const override { return now_; }

private:
    time_point now_;
};

}  // namespace bids::platform::test_doubles
