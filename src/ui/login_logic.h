// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// G2 — Lógica pura da tela de login (Front), isolada do gtkmm/libadwaita.
//
// A LoginView não é compilada como biblioteca (entra direto no executável), o
// que a torna não-linkável por testes. As duas decisões puras que ela toma
// vivem aqui, header-only, para serem exercitadas em unidade sem GTK nem rede.
//
// Sem dependência de toolkit: só <string>/<string_view> e a porta ISecretStore
// (Back). Não loga, não toca widgets — apenas calcula.

#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <string.h>  // explicit_bzero (zeragem imune a dead-store elimination)

#include <nlohmann/json.hpp>

#include "core/interfaces/i_secret_store.h"
#include "platform/json_utils.h"  // parse/get defensivos (fail-secure)
#include "shared/secure_string.h"

namespace bids::ui {

// Resolve a credencial efetiva: o override do usuário no keyring tem prioridade;
// se ausente/vazio, recai sobre o default embarcado do app (vazio até o
// desenvolvedor registrar a aplicação em developers.birdid.com.br).
//
// Serve tanto a client_id (não-secreto) quanto a client_secret (SEGREDO): esta
// função apenas devolve a string resolvida; a proteção/zeramento do segredo é
// responsabilidade do chamador (ADR-006). Não loga o valor.
//
// Para client_id (não-secreto) esta versão std::string é adequada. Para
// client_secret prefira resolve_credential_secure (abaixo), que devolve o segredo
// já como SecureString (mlock + zeragem) — ver S12.
inline std::string resolve_credential(bids::core::ISecretStore* store,
                                      std::string_view key, const char* fallback) {
    if (store) {
        if (auto val = store->read(key); val && !val->empty()) {
            return std::move(*val);
        }
    }
    return fallback ? std::string(fallback) : std::string{};
}

// S12 (achado G2-SEC-1): resolve um SEGREDO (client_secret) devolvendo-o já como
// SecureString. Mesma decisão de prioridade do resolve_credential (keyring >
// default embarcado), porém a proteção de memória (mlock + explicit_bzero do
// SecureString) passa a valer DESDE A LEITURA, não só depois que o chamador
// converte. Isso encurta ao mínimo a janela em que o segredo existe como
// std::string swappável.
//
// A std::string intermediária é inevitável: é a fronteira de E/S do ISecretStore
// (que devolve std::string por contrato — ver i_secret_store.h). Por isso, assim
// que o SecureString é construído a partir dela, zeramos esse buffer com
// explicit_bzero (imune à dead-store elimination — CWE-14; NUNCA std::fill/memset,
// ADR-006) antes de devolver. O fallback embarcado é literal de binário
// (não-secreto na prática, pois o secret real vem do keyring), mas também entra
// no SecureString por uniformidade do tipo de retorno. Não loga o valor.
inline bids::shared::SecureString resolve_credential_secure(
    bids::core::ISecretStore* store, std::string_view key, const char* fallback) {
    if (store) {
        if (auto val = store->read(key); val && !val->empty()) {
            bids::shared::SecureString secret{std::string_view{*val}};
            // Zera o buffer intermediário do keyring imediatamente (janela mínima).
            explicit_bzero(val->data(), val->size());
            return secret;
        }
    }
    return fallback ? bids::shared::SecureString{std::string_view{fallback}}
                    : bids::shared::SecureString{};
}

// --- Sessão persistida no keyring (esquema "access_token") — S13 ------------
//
// A LoginView grava a sessão na chave "access_token" como JSON e o MainWindow a
// relê para montar o ReusableSession. A FORMA do JSON (o esquema) vive AQUI, num
// único lugar (DRY, fail-secure): serialize na escrita, parse na leitura — sem
// duplicar o desenho do JSON em dois .cpp não-testáveis (gtkmm). Header-only,
// sem GTK; exercitável em unidade (round-trip).
//
// ADR-006: o "token" (e o "authorization" VCSchema, que embute base64(user|token))
// são SEGREDOS — por isso a sessão é gravada SÓ no keyring (libsecret), nunca em
// arquivo de texto. Estas funções apenas modelam a string JSON; a PROTEÇÃO de
// memória do token é do chamador (o MainWindow converte o token p/ SecureString
// imediatamente após o parse — mesma fronteira de E/S de resolve_credential).
// authorization/provider ausentes (sessão antiga, caminho QR) viram "" no parse.

// Campos da sessão persistida. token é o bearer; authorization é o header VCSchema
// PRONTO p/ o CESS (S13); provider é o alias (não-secreto); expires_at é epoch s.
struct PersistedSession {
    std::string token;
    std::string authorization;
    std::string provider;
    long expires_at{0};
};

// Serializa a sessão para a string JSON gravada na chave "access_token". O token e
// o authorization vão no corpo (vão ao keyring; NUNCA a arquivo/texto/log).
[[nodiscard]] inline std::string serialize_session_json(
    std::string_view token, long expires_at, std::string_view authorization,
    std::string_view provider) {
    const nlohmann::json j{{"token", std::string(token)},
                           {"expires_at", expires_at},
                           {"authorization", std::string(authorization)},
                           {"provider", std::string(provider)}};
    return j.dump();
}

// Parse defensivo (fail-secure) do JSON de sessão. JSON malformado ou ausência de
// campos NÃO lança: campos faltantes viram default ("" / 0). authorization e
// provider são opcionais por design (S13: sessões antigas/QR não os têm). token e
// expires_at faltantes também degradam para default — o chamador decide a validade
// (o MainWindow recusa token vazio; o badge de sessão checa expires_at).
[[nodiscard]] inline PersistedSession parse_session_json(std::string_view raw) {
    PersistedSession out;
    auto json = bids::json::parse_safe(raw);
    if (!json) {
        return out;  // malformado → tudo default (fail-secure)
    }
    if (auto t = bids::json::get_opt_string(*json, "token"); t && *t) {
        out.token = std::move(**t);
    }
    if (auto a = bids::json::get_opt_string(*json, "authorization"); a && *a) {
        out.authorization = std::move(**a);
    }
    if (auto p = bids::json::get_opt_string(*json, "provider"); p && *p) {
        out.provider = std::move(**p);
    }
    if (auto e = bids::json::get_int(*json, "expires_at"); e) {
        out.expires_at = static_cast<long>(*e);
    }
    return out;
}

// O polling do QR é aprovado quando poll_push_token devolve um PollPushResponse.
// Enquanto pendente, o gateway sinaliza com ApiError de status "ainda aguardando"
// (202 Accepted; alguns servidores Bird-ID respondem 401/428 antes da aprovação).
// Qualquer outro status é falha terminal (expirado/rejeitado) ou aprovação (200).
inline bool is_pending_status(int status_code) {
    return status_code == 202 || status_code == 401 || status_code == 428 ||
           status_code == 0;  // 0 = pré-transporte transitório (rede instável)
}

}  // namespace bids::ui
