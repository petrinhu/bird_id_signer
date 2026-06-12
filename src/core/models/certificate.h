// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// A1 — Certificate (Back / ADR-001).
//
// Certificado digital disponível na nuvem Bird-ID do usuário, obtido via
// certificate-discovery (A5). O alias identifica o certificado nas chamadas de
// assinatura (sign_hash) e na criação de transação CESS (create_transaction).
//
// O PEM é público por natureza (certificado, não chave privada), mas o ADR-006
// manda MASCARAR PEM em log (Redactor) para não poluir e não expor dados
// pessoais do subject (CPF/e-mail embutidos no DN).
//
// Copiável: não contém segredo — apenas dados públicos do certificado.
// Header-only, sem dependência de plataforma (ADR-001).

#include <string>

namespace bids::core {

struct Certificate {
    std::string alias;  // alias usado em sign_hash / create_transaction
    std::string pem;    // PEM do certificado/cadeia (mascarar em log — ADR-006)
    std::string cn;     // Common Name do titular (exibição na UI — G5)
};

}  // namespace bids::core
