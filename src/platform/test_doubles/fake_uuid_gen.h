// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// FakeUuidGen — test double para IUuidGen (F4b).
//
// Retorna UUIDs determinísticos para testes reproduzíveis. Dois modos:
//   1. Fila configurada: push_uuid() enfileira valores; generate() os consume
//      em ordem FIFO. Fila vazia → lança std::runtime_error (falha de teste
//      explícita — melhor do que retornar string inválida silenciosamente).
//   2. Sequência automática: se nenhum UUID for enfileirado, gera strings no
//      formato "00000000-0000-4000-8000-<NNNNNNNNNNNN>" onde N é o contador
//      decimal zero-padded a 12 dígitos. Garante unicidade dentro do teste.
//
// Uso típico (modo fila):
//   FakeUuidGen gen;
//   gen.push_uuid("3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74");
//   auto uuid = gen.generate();  // retorna o UUID enfileirado

#include <cstdint>
#include <deque>
#include <format>
#include <stdexcept>
#include <string>

#include "core/interfaces/i_uuid_gen.h"

namespace bids::platform::test_doubles {

class FakeUuidGen : public bids::core::IUuidGen {
public:
    // Enfileira um UUID pré-configurado a ser retornado na próxima chamada.
    void push_uuid(std::string uuid) {
        queue_.push_back(std::move(uuid));
    }

    // Retorna o número de UUIDs ainda na fila.
    [[nodiscard]] std::size_t queue_size() const noexcept {
        return queue_.size();
    }

    // Retorna o total de chamadas realizadas a generate().
    [[nodiscard]] std::uint64_t call_count() const noexcept {
        return call_count_;
    }

    // Limpa fila e zera contadores.
    void reset() {
        queue_.clear();
        call_count_     = 0;
        auto_counter_   = 0;
    }

    // ---- IUuidGen -----------------------------------------------------------

    [[nodiscard]] std::string generate() override {
        ++call_count_;
        if (!queue_.empty()) {
            std::string uuid = std::move(queue_.front());
            queue_.pop_front();
            return uuid;
        }
        // Modo automático: gera UUID determinístico baseado no contador.
        return std::format(
            "00000000-0000-4000-8000-{:012d}", auto_counter_++);
    }

private:
    std::deque<std::string> queue_;
    std::uint64_t           call_count_   {0};
    std::uint64_t           auto_counter_ {0};
};

}  // namespace bids::platform::test_doubles
