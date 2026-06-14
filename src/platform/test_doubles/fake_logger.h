// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// FakeLogger — test double para ILogger (F4b / extensão p/ I1).
//
// Captura em memória as mensagens passadas a log() (a linha CRUA, antes do sink
// real sanitizar). Permite que os testes do orquestrador I1 assertem:
//   (a) que um erro foi registrado em log;
//   (b) que NENHUM segredo (access_token/otp/raw_signature) vazou na mensagem
//       que o orquestrador PASSOU ao logger — defesa na origem, complementando
//       o Redactor do sink real (ADR-006).
//
// Thread-safe não é necessário aqui (testes single-thread); mantém simples.

#include <string>
#include <string_view>
#include <vector>

#include "platform/logger.h"

namespace bids::platform::test_doubles {

class FakeLogger : public bids::platform::ILogger {
public:
    struct Entry {
        bids::platform::LogLevel level;
        std::string msg;
    };

    void log(bids::platform::LogLevel level, std::string_view msg) override {
        entries_.push_back(Entry{level, std::string(msg)});
    }

    [[nodiscard]] const std::vector<Entry>& entries() const noexcept {
        return entries_;
    }

    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }

    // Alguma mensagem registrada CONTÉM o trecho dado? (substring match).
    [[nodiscard]] bool any_contains(std::string_view needle) const {
        for (const auto& e : entries_) {
            if (e.msg.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    // Concatena todas as mensagens (útil p/ asserir ausência de segredo).
    [[nodiscard]] std::string all_text() const {
        std::string out;
        for (const auto& e : entries_) {
            out += e.msg;
            out += '\n';
        }
        return out;
    }

    void reset() { entries_.clear(); }

private:
    std::vector<Entry> entries_;
};

}  // namespace bids::platform::test_doubles
