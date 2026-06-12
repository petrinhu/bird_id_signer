// SPDX-License-Identifier: AGPL-3.0-or-later
//
// S1 — SecureString (shared vocabulary type / ADR-006).
//
// Movido de src/platform/ para src/shared/ (camada neutra) para que
// src/core/ (Back) possa usar SecureString sem violar ADR-001. Todos os layers
// (Front/Mid/Back/Foundation) podem incluir este header sem criar ciclo de
// dependência.
//
// RAII wrapper para strings sensíveis (otp, client_secret, access_token,
// raw_signature). Garante três defesas de memória:
//   1. Zeragem garantida no destrutor e no move via explicit_bzero (immune à
//      dead-store elimination — CWE-14). NUNCA std::fill/memset, que o
//      compilador remove como "dead store" por considerar o buffer morto.
//   2. mlock() para impedir que o segredo vá parar no swap em disco.
//   3. prctl(PR_SET_DUMPABLE, 0) (via init_secure_memory()) para impedir que o
//      segredo apareça em core dumps.
//
// Move-only: copiar um segredo multiplicaria as cópias em RAM e dificultaria a
// zeragem determinística. O move deixa a origem em estado vazio seguro.

#ifndef BIDS_SHARED_SECURE_STRING_H
#define BIDS_SHARED_SECURE_STRING_H

#include <cstddef>
#include <string>
#include <string_view>

namespace bids::shared {

// Deve ser chamada UMA VEZ no início de main(), antes de qualquer segredo ser
// manipulado. Marca o processo como não-dumpável (PR_SET_DUMPABLE, 0) para que
// segredos em RAM não vazem via core dump. Idempotente; nunca lança.
void init_secure_memory() noexcept;

class SecureString {
public:
    SecureString() noexcept = default;

    // Constrói a partir de dados sensíveis. A cópia de origem (o std::string /
    // buffer do chamador) continua sendo responsabilidade do chamador; ideal é
    // que a fonte já seja efêmera. O conteúdo interno é mlock'ado.
    explicit SecureString(std::string_view data);
    SecureString(const char* data, std::size_t len);

    ~SecureString();

    // Move-only.
    SecureString(SecureString&& other) noexcept;
    SecureString& operator=(SecureString&& other) noexcept;
    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;

    // Acesso ao conteúdo. c_str() é NUL-terminado (para APIs C como libcurl).
    [[nodiscard]] const char* c_str() const noexcept;
    [[nodiscard]] std::string_view view() const noexcept;
    [[nodiscard]] std::size_t size() const noexcept;
    [[nodiscard]] bool empty() const noexcept;

    // Zera e libera o conteúdo agora, deixando o objeto em estado vazio.
    void clear() noexcept;

private:
    // Aloca capacity+1 bytes (NUL final), mlock'a e copia. Lança std::bad_alloc
    // / std::length_error em falha de alocação.
    void assign(const char* data, std::size_t len);
    void wipe_and_free() noexcept;

    char* data_{nullptr};      // buffer próprio, sempre NUL-terminado
    std::size_t size_{0};      // comprimento lógico (sem o NUL)
    std::size_t capacity_{0};  // bytes alocados (size_ + 1), para o mlock/wipe
    bool locked_{false};       // mlock teve sucesso? (para munlock simétrico)
};

}  // namespace bids::shared

#endif  // BIDS_SHARED_SECURE_STRING_H
