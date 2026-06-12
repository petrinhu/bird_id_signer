// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// IClock — porta para o relógio do sistema (Back / ADR-001).
//
// Razão de existir: a SAGA (ADR-005) e a gestão de sessão (ADR-006) dependem da
// expiração do access_token (expires_at). Injetar o relógio permite que os
// testes (F4b / T0) controlem o "agora" sem esperar segundos reais — por
// exemplo, simular um token expirado avançando um FakeClock.
//
// Implementação concreta (Foundation): SystemClock encapsula
// std::chrono::system_clock::now(). Test double: FakeClock com tempo fixo /
// avançável.

#include <chrono>

namespace bids::core {

class IClock {
public:
    virtual ~IClock() = default;

    // Instante atual do relógio de parede. const: ler a hora não muta o objeto.
    [[nodiscard]] virtual std::chrono::system_clock::time_point now() const = 0;

protected:
    // Construtores protegidos: IClock é uma interface, instanciada apenas via
    // classes derivadas. Mantém a regra dos cinco coerente para a base abstrata.
    IClock() = default;
    IClock(const IClock&) = default;
    IClock(IClock&&) = default;
    IClock& operator=(const IClock&) = default;
    IClock& operator=(IClock&&) = default;
};

}  // namespace bids::core
