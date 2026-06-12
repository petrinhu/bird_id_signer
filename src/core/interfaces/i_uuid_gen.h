// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// IUuidGen — porta para geração de UUIDs (Back / ADR-001).
//
// Usado como correlation/idempotency id em transações e em logs estruturados
// (o tcn do CESS é um UUID v4; um id próprio também serve para correlacionar
// uma execução do fluxo ponta a ponta nos logs do ILogger — F5).
//
// Injetar a geração permite que os testes (F4b) usem um gerador determinístico
// (sequência fixa) e tornem asserts reproduzíveis. Implementação concreta na
// Foundation usa uma fonte CSPRNG do sistema.

#include <string>

namespace bids::core {

class IUuidGen {
public:
    virtual ~IUuidGen() = default;

    // Retorna um UUID v4 em formato canônico minúsculo:
    //   "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx"  (y ∈ {8,9,a,b}).
    // Não é const: implementações avançam estado interno do PRNG a cada chamada.
    [[nodiscard]] virtual std::string generate() = 0;

protected:
    IUuidGen() = default;
    IUuidGen(const IUuidGen&) = default;
    IUuidGen(IUuidGen&&) = default;
    IUuidGen& operator=(const IUuidGen&) = default;
    IUuidGen& operator=(IUuidGen&&) = default;
};

}  // namespace bids::core
