// SPDX-License-Identifier: AGPL-3.0-or-later
//
// S1 — SecureString (shared / ADR-006). Ver secure_string.h.

#include "secure_string.h"

#include <cstdlib>
#include <cstring>       // std::memcpy
#include <new>

#include <string.h>      // explicit_bzero
#include <sys/mman.h>    // mlock / munlock
#include <sys/prctl.h>   // prctl, PR_SET_DUMPABLE

namespace bids::shared {

namespace {

// Zeragem garantida — barreira contra dead-store elimination (CWE-14).
//
// Preferimos explicit_bzero (glibc, *BSD): a libc garante que o store não é
// otimizado para fora, mesmo que o buffer seja liberado em seguida. Onde não
// existir (definir BIDS_NO_EXPLICIT_BZERO no build), caímos no idioma volatile:
// escrever através de volatile char* obriga o compilador a emitir cada store.
// std::fill / memset NÃO servem: o otimizador os elimina por considerar o
// buffer "morto" após o wipe.
void secure_wipe(void* ptr, std::size_t n) noexcept {
    if (ptr == nullptr || n == 0) {
        return;
    }
#if defined(BIDS_NO_EXPLICIT_BZERO)
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    while (n--) {
        *p++ = 0;
    }
#else
    explicit_bzero(ptr, n);
#endif
}

}  // namespace

void init_secure_memory() noexcept {
    // PR_SET_DUMPABLE 0: o kernel não gera core dump deste processo e bloqueia
    // ptrace/leitura de /proc/<pid>/mem por processos do mesmo uid. Melhor
    // esforço — se falhar (kernel sem suporte), apenas seguimos; mlock e wipe
    // continuam valendo. Idempotente.
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}

void SecureString::assign(const char* data, std::size_t len) {
    if (len == 0) {
        // Estado vazio canônico — sem alocação.
        return;
    }

    const std::size_t cap = len + 1;  // espaço para o NUL final
    char* buf = static_cast<char*>(std::malloc(cap));
    if (buf == nullptr) {
        throw std::bad_alloc{};
    }

    // mlock antes de copiar o segredo: o segredo nunca deve existir em página
    // swappable. Em sistemas com RLIMIT_MEMLOCK baixo o mlock pode falhar; nesse
    // caso seguimos sem o lock (o wipe e o não-dumpável continuam protegendo),
    // mas registramos locked_ para não chamar munlock indevidamente.
    const bool locked = (mlock(buf, cap) == 0);

    std::memcpy(buf, data, len);
    buf[len] = '\0';

    data_ = buf;
    size_ = len;
    capacity_ = cap;
    locked_ = locked;
}

void SecureString::wipe_and_free() noexcept {
    if (data_ != nullptr) {
        secure_wipe(data_, capacity_);
        if (locked_) {
            (void)munlock(data_, capacity_);
        }
        std::free(data_);
    }
    data_ = nullptr;
    size_ = 0;
    capacity_ = 0;
    locked_ = false;
}

SecureString::SecureString(std::string_view data) {
    assign(data.data(), data.size());
}

SecureString::SecureString(const char* data, std::size_t len) {
    assign(data, len);
}

SecureString::~SecureString() {
    wipe_and_free();
}

SecureString::SecureString(SecureString&& other) noexcept
    : data_(other.data_),
      size_(other.size_),
      capacity_(other.capacity_),
      locked_(other.locked_) {
    // A origem cede a posse do buffer e fica em estado vazio seguro. Nada a
    // zerar aqui: o buffer migrou intacto e será zerado por quem o destruir.
    other.data_ = nullptr;
    other.size_ = 0;
    other.capacity_ = 0;
    other.locked_ = false;
}

SecureString& SecureString::operator=(SecureString&& other) noexcept {
    if (this != &other) {
        wipe_and_free();  // zera o segredo atual antes de assumir o novo
        data_ = other.data_;
        size_ = other.size_;
        capacity_ = other.capacity_;
        locked_ = other.locked_;
        other.data_ = nullptr;
        other.size_ = 0;
        other.capacity_ = 0;
        other.locked_ = false;
    }
    return *this;
}

const char* SecureString::c_str() const noexcept {
    // Sempre devolve uma C-string válida, mesmo vazia.
    return data_ != nullptr ? data_ : "";
}

std::string_view SecureString::view() const noexcept {
    return std::string_view{c_str(), size_};
}

std::size_t SecureString::size() const noexcept {
    return size_;
}

bool SecureString::empty() const noexcept {
    return size_ == 0;
}

void SecureString::clear() noexcept {
    wipe_and_free();
}

}  // namespace bids::shared
