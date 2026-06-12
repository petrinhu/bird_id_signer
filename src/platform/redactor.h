// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F5 — Redactor (Foundation / ADR-006).
//
// Sanitiza mensagens de log ANTES de qualquer sink (arquivo, stderr) escrever.
// É o ponto único onde segredos e PII são removidos do texto, cobrindo a lista
// do ADR-006: access_token, Authorization/Bearer, client_secret, password, otp,
// raw_signature, CPF/CNPJ, VCSchema/VCSchemaData/VCSchemaCfg, code/code_verifier,
// JWT e blocos PEM.
//
// Princípio fail-secure: na dúvida, redatar. É preferível um log menos legível
// a um vazamento de segredo/PII via arquivo de log (que é texto em claro no
// disco do usuário, dentro de uma pasta de sync — ver ADR-006).

#ifndef BIDS_PLATFORM_REDACTOR_H
#define BIDS_PLATFORM_REDACTOR_H

#include <string>
#include <string_view>

namespace bids::platform {

class Redactor {
public:
    // Devolve uma cópia de `input` com todos os campos sensíveis substituídos
    // por [REDACTED] (CPF/CNPJ ganham máscara própria). Pura, thread-safe, nunca
    // lança (regex pré-compilados; em falha improvável devolve [REDACTION-ERROR]
    // em vez do texto original, para nunca vazar por exceção).
    [[nodiscard]] static std::string sanitize(std::string_view input);
};

}  // namespace bids::platform

#endif  // BIDS_PLATFORM_REDACTOR_H
