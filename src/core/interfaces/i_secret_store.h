// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ISecretStore — porta para armazenamento de segredos (Back / ADR-001).
//
// Contrato implementado pela Foundation (F6) sobre libsecret (GNOME Keyring).
// Guarda client_secret e access_token de sessão (este último com expires_at).
// NUNCA persiste em arquivo de texto: se o keyring estiver indisponível, a
// implementação recusa (degradação segura — retorna BackendUnavailable), em vez
// de cair para um fallback inseguro (ADR-006).
//
// Por que retornar/aceitar std::string (e não SecureString) aqui:
//   - O valor já trafega cifrado em repouso dentro do keyring; o ponto de
//     proteção de memória (SecureString) é aplicado pelo CHAMADOR (A2/Mid) ao
//     receber o segredo, não na fronteira de E/S do keyring. Manter a interface
//     do store em std::string evita acoplar o Back ao tipo da Foundation por um
//     caminho onde não há ganho de zeragem (o libsecret já manipula buffers C
//     próprios internamente).
//   - O chamador deve mover o retorno para um SecureString o quanto antes e
//     zerar quaisquer cópias intermediárias.

#include <expected>
#include <string>
#include <string_view>

namespace bids::core {

enum class SecretErrorKind {
    NotFound,            // chave inexistente no keyring
    AccessDenied,        // keyring trancado ou política negou o acesso
    BackendUnavailable,  // sem serviço de keyring (D-Bus/secret service ausente)
    Other,
};

struct SecretError {
    SecretErrorKind kind{};  // value-init (defensivo; cppcheck uninitMemberVarNoCtor)
    std::string message;  // detalhe humano; NUNCA conter o valor do segredo
};

class ISecretStore {
public:
    virtual ~ISecretStore() = default;

    // Lê o segredo associado à chave. NotFound quando a chave não existe.
    [[nodiscard]] virtual std::expected<std::string, SecretError>
    read(std::string_view key) = 0;

    // Grava (cria ou substitui) o segredo da chave. Idempotente por chave.
    [[nodiscard]] virtual std::expected<void, SecretError>
    write(std::string_view key, std::string_view value) = 0;

    // Remove a chave. Remover chave inexistente deve ser sucesso (idempotente);
    // implementações que distinguirem podem retornar NotFound — documentar.
    [[nodiscard]] virtual std::expected<void, SecretError>
    remove(std::string_view key) = 0;

protected:
    ISecretStore() = default;
    ISecretStore(const ISecretStore&) = default;
    ISecretStore(ISecretStore&&) = default;
    ISecretStore& operator=(const ISecretStore&) = default;
    ISecretStore& operator=(ISecretStore&&) = default;
};

}  // namespace bids::core
