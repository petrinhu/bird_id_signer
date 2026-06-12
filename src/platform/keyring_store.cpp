// SPDX-License-Identifier: AGPL-3.0-or-later

#include "platform/keyring_store.h"

#include <libsecret/secret.h>

#include <format>
#include <string>

namespace bids::platform {

namespace {

// Schema estático para toda a vida do processo.
// SECRET_SCHEMA_DONT_MATCH_NAME: libsecret não verifica o nome do schema nos
// itens existentes — necessário para evitar falso NotFound na busca.
const SecretSchema kSchema = {
    "org.vaultid.BirdIdSigner",
    SECRET_SCHEMA_DONT_MATCH_NAME,
    {
        { "key", SECRET_SCHEMA_ATTRIBUTE_STRING },
        { nullptr, SECRET_SCHEMA_ATTRIBUTE_STRING },
    }
};

// Mapeia um GError do libsecret para SecretError.
// Consome e libera o GError.
bids::core::SecretError map_gerror(GError* err, std::string_view context) {
    if (!err) {
        // Chamado sem erro concreto; situação inesperada.
        return { bids::core::SecretErrorKind::Other,
                 std::string(context) + ": unknown error (null GError)" };
    }

    bids::core::SecretErrorKind kind = bids::core::SecretErrorKind::Other;

    // G_IO_ERROR cobre falhas de D-Bus / socket / conexão com o daemon.
    if (err->domain == G_IO_ERROR) {
        kind = bids::core::SecretErrorKind::BackendUnavailable;
    }
    // SECRET_ERROR_NO_SUCH_OBJECT: chave não encontrada.
    else if (err->domain == SECRET_ERROR &&
             err->code == SECRET_ERROR_NO_SUCH_OBJECT) {
        kind = bids::core::SecretErrorKind::NotFound;
    }
    // SECRET_ERROR_IS_LOCKED: coleção trancada ou acesso negado.
    else if (err->domain == SECRET_ERROR &&
             err->code == SECRET_ERROR_IS_LOCKED) {
        kind = bids::core::SecretErrorKind::AccessDenied;
    }

    std::string msg = std::format("{}: {} (domain={}, code={})",
                                  context,
                                  err->message ? err->message : "no message",
                                  err->domain,
                                  err->code);
    g_error_free(err);
    return { kind, std::move(msg) };
}

}  // namespace

// ---------------------------------------------------------------------------
// read
// ---------------------------------------------------------------------------
std::expected<std::string, bids::core::SecretError>
KeyringStore::read(std::string_view key) {
    GError* err = nullptr;
    const std::string key_str(key);

    gchar* raw = secret_password_lookup_sync(
        &kSchema,
        /*cancellable=*/nullptr,
        &err,
        "key", key_str.c_str(),
        nullptr);

    if (err) {
        return std::unexpected(map_gerror(err, "KeyringStore::read"));
    }

    if (!raw) {
        // Sem erro e sem valor: chave inexistente.
        return std::unexpected(bids::core::SecretError{
            bids::core::SecretErrorKind::NotFound,
            std::format("KeyringStore::read: key '{}' not found", key)
        });
    }

    std::string result(raw);
    secret_password_free(raw);
    return result;
}

// ---------------------------------------------------------------------------
// write
// ---------------------------------------------------------------------------
std::expected<void, bids::core::SecretError>
KeyringStore::write(std::string_view key, std::string_view value) {
    GError* err = nullptr;
    const std::string key_str(key);
    const std::string value_str(value);
    const std::string label = std::format("Bird-ID Signer: {}", key);

    gboolean ok = secret_password_store_sync(
        &kSchema,
        SECRET_COLLECTION_DEFAULT,
        label.c_str(),
        value_str.c_str(),
        /*cancellable=*/nullptr,
        &err,
        "key", key_str.c_str(),
        nullptr);

    if (!ok || err) {
        return std::unexpected(map_gerror(err, "KeyringStore::write"));
    }

    return {};
}

// ---------------------------------------------------------------------------
// remove
// ---------------------------------------------------------------------------
std::expected<void, bids::core::SecretError>
KeyringStore::remove(std::string_view key) {
    GError* err = nullptr;
    const std::string key_str(key);

    // Retorna FALSE se nenhum item correspondente foi encontrado —
    // não é erro para nós (contrato: remoção idempotente).
    (void)secret_password_clear_sync(
        &kSchema,
        /*cancellable=*/nullptr,
        &err,
        "key", key_str.c_str(),
        nullptr);

    if (err) {
        // Apenas erros reais de backend são propagados.
        // NOT_FOUND do secret service não gera GError neste path (retorna FALSE),
        // então qualquer GError aqui é falha de infraestrutura.
        return std::unexpected(map_gerror(err, "KeyringStore::remove"));
    }

    return {};
}

}  // namespace bids::platform
