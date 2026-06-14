// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F3 — JSON utilities (Foundation / ADR-003).
//
// Header-only. Camada defensiva e fail-secure sobre nlohmann/json: nada de
// j.at(k).get<...>() solto pelo código, que lança exceções tipadas difíceis de
// compor. Aqui tudo é std::expected<T, std::string>: o erro é dado, com
// mensagem acionável, e o caller decide via `?`/and_then. Casa com S5 (parse
// JSON defensivo) e alimenta os gateways (A2–A5, C1–C7).
//
// Convenção:
//   - parse_safe: nunca lança em JSON malformado — devolve erro.
//   - get_*: campo ausente OU tipo errado => erro (fail-secure: não inventamos
//     default silencioso para campo obrigatório).
//   - get_opt_*: campo ausente => nullopt (legítimo); presente com tipo errado
//     => erro (um campo presente e malformado é sinal de contrato quebrado).

#ifndef BIDS_PLATFORM_JSON_UTILS_H
#define BIDS_PLATFORM_JSON_UTILS_H

#include <cstddef>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace bids::json {

namespace detail {

inline std::string key_str(std::string_view key) {
    return std::string{key};
}

// Mensagem padronizada de "campo ausente". Nada de valor do campo na mensagem
// (poderia ser segredo); só a chave, que é metadado de contrato.
inline std::string missing(std::string_view key) {
    return "campo ausente: '" + key_str(key) + "'";
}

// Mensagem padronizada de "tipo errado". Inclui o tipo encontrado (nome do tipo
// JSON, não o valor) para diagnóstico sem vazar conteúdo.
inline std::string wrong_type(std::string_view key, std::string_view expected,
                              const nlohmann::json& v) {
    return "campo '" + key_str(key) + "' esperava " + std::string{expected} +
           ", encontrou " + std::string{v.type_name()};
}

// Mensagem padronizada de "tamanho excedido" para um campo. Só números (chave,
// tamanho observado, teto) — NUNCA o valor do campo (poderia ser segredo).
inline std::string too_long(std::string_view key, std::size_t got,
                            std::size_t max_len) {
    return "campo '" + key_str(key) + "' excede o tamanho permitido (" +
           std::to_string(got) + " > " + std::to_string(max_len) + ")";
}

}  // namespace detail

// Parse seguro — JSON malformado vira erro, não exceção que escapa.
inline std::expected<nlohmann::json, std::string> parse_safe(std::string_view text) {
    nlohmann::json j = nlohmann::json::parse(text, /*cb=*/nullptr,
                                             /*allow_exceptions=*/false);
    if (j.is_discarded()) {
        return std::unexpected("JSON inválido: falha ao parsear");
    }
    return j;
}

// Parse seguro COM teto de tamanho do payload (defense-in-depth anti-DoS — S5).
// O corpo de rede já tem teto natural no transporte, mas explicitar aqui blinda
// qualquer chamador: um body absurdamente grande (servidor comprometido) é
// recusado por TAMANHO ANTES de entregar ao parser (sem alocação/CPU à toa).
// Limite inclusivo: size == max_bytes passa; só estritamente acima recusa.
// Fail-secure: recusa, não trunca. A mensagem só carrega números (tamanho/teto),
// nunca o conteúdo (ADR-006).
inline std::expected<nlohmann::json, std::string>
parse_safe(std::string_view text, std::size_t max_bytes) {
    if (text.size() > max_bytes) {
        return std::unexpected("JSON inválido: payload excede o tamanho "
                               "permitido (" + std::to_string(text.size()) +
                               " > " + std::to_string(max_bytes) + " bytes)");
    }
    return parse_safe(text);
}

inline std::expected<std::string, std::string>
get_string(const nlohmann::json& j, std::string_view key) {
    const auto it = j.find(key);
    if (it == j.end()) {
        return std::unexpected(detail::missing(key));
    }
    if (!it->is_string()) {
        return std::unexpected(detail::wrong_type(key, "string", *it));
    }
    return it->get<std::string>();
}

// Como get_string, porém com TETO de tamanho do valor (defense-in-depth — S5).
// Mesmas regras de presença/tipo; adiciona: valor string presente e do tipo
// certo, mas mais longo que max_len => erro de tamanho (fail-secure: recusa, não
// trunca). Útil para campos de contrato com comprimento previsível (tcn/UUID,
// alias, prepared_hash hex) que um servidor comprometido poderia inflar. Mede o
// tamanho SEM materializar uma cópia do valor (usa a referência interna), para o
// caso patológico do campo gigante não custar uma alocação só para ser rejeitado.
// Limite inclusivo: size == max_len passa. A mensagem nunca carrega o valor.
inline std::expected<std::string, std::string>
get_string_bounded(const nlohmann::json& j, std::string_view key,
                   std::size_t max_len) {
    const auto it = j.find(key);
    if (it == j.end()) {
        return std::unexpected(detail::missing(key));
    }
    if (!it->is_string()) {
        return std::unexpected(detail::wrong_type(key, "string", *it));
    }
    // get_ref evita copiar o valor só para medir (importa no campo patológico).
    const std::string& ref = it->get_ref<const std::string&>();
    if (ref.size() > max_len) {
        return std::unexpected(detail::too_long(key, ref.size(), max_len));
    }
    return ref;
}

inline std::expected<int, std::string>
get_int(const nlohmann::json& j, std::string_view key) {
    const auto it = j.find(key);
    if (it == j.end()) {
        return std::unexpected(detail::missing(key));
    }
    // is_number_integer cobre signed/unsigned; rejeita float e bool (em
    // nlohmann, bool não é number). Evita coerção silenciosa de 3.9 -> 3.
    if (!it->is_number_integer()) {
        return std::unexpected(detail::wrong_type(key, "inteiro", *it));
    }
    return it->get<int>();
}

inline std::expected<bool, std::string>
get_bool(const nlohmann::json& j, std::string_view key) {
    const auto it = j.find(key);
    if (it == j.end()) {
        return std::unexpected(detail::missing(key));
    }
    if (!it->is_boolean()) {
        return std::unexpected(detail::wrong_type(key, "booleano", *it));
    }
    return it->get<bool>();
}

inline std::expected<nlohmann::json, std::string>
get_object(const nlohmann::json& j, std::string_view key) {
    const auto it = j.find(key);
    if (it == j.end()) {
        return std::unexpected(detail::missing(key));
    }
    if (!it->is_object()) {
        return std::unexpected(detail::wrong_type(key, "objeto", *it));
    }
    return *it;
}

inline std::expected<nlohmann::json, std::string>
get_array(const nlohmann::json& j, std::string_view key) {
    const auto it = j.find(key);
    if (it == j.end()) {
        return std::unexpected(detail::missing(key));
    }
    if (!it->is_array()) {
        return std::unexpected(detail::wrong_type(key, "array", *it));
    }
    return *it;
}

// Opcional: ausência é legítima (nullopt); presença com tipo errado é erro.
// `null` explícito no JSON é tratado como ausência (nullopt) — o servidor
// sinalizando null e o campo não existir são equivalentes para o caller.
inline std::expected<std::optional<std::string>, std::string>
get_opt_string(const nlohmann::json& j, std::string_view key) {
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) {
        return std::optional<std::string>{std::nullopt};
    }
    if (!it->is_string()) {
        return std::unexpected(detail::wrong_type(key, "string", *it));
    }
    return std::optional<std::string>{it->get<std::string>()};
}

}  // namespace bids::json

#endif  // BIDS_PLATFORM_JSON_UTILS_H
