// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// F2 — Entrada do orquestrador I1 (Mid / src/app/, ADR-001).
//
// SignFlowRequest é o que a Front entrega ao orquestrador para executar a SAGA.
// O I1 NÃO faz UI de login: recebe ou um access_token já válido (reaproveitado
// do keyring por G8 — ADR-008), ou os dados para autenticar agora (CPF+OTP).
// Modelado como variante explícita (SessionInput).
//
// Move-only por construção: contém SecureString (segredos — ADR-006). Segue o
// padrão já estabelecido no Back (PwdAuthorizeRequest, TransactionContext): o
// chamador constrói e MOVE o request para run(), nunca copia segredo.
//
// ADR-001: este header (Mid) só inclui <std...>, core/... e shared/... — nenhum
// include de gtkmm.

#include <filesystem>
#include <optional>
#include <string>
#include <variant>

#include "core/interfaces/i_cess_gateway.h"  // DocumentType, SignatureSettings
#include "core/models/document.h"            // Document (path + type)
#include "shared/secure_string.h"

namespace bids::app {

// Sessão já aberta (G8/keyring). O expires_at já foi checado por G8 antes de
// chegar aqui; o I1 reusa o token e NÃO o revoga ao fim (pertence ao usuário —
// ADR-008 / §6 do design doc).
struct ReusableSession {
    bids::shared::SecureString access_token;  // bearer de sessão (ADR-006)
    std::string authorization;  // header VCSchema p/ o CESS (de A2/A3)
    std::string provider;

    ReusableSession() = default;
    ReusableSession(ReusableSession&&) noexcept = default;
    ReusableSession& operator=(ReusableSession&&) noexcept = default;
    ReusableSession(const ReusableSession&) = delete;
    ReusableSession& operator=(const ReusableSession&) = delete;
};

// Autenticar agora (CPF+OTP). O token resultante é criado NESTE fluxo: a
// compensação da SAGA pode revogá-lo se a sessão não for reaproveitada (revoke
// CONDICIONAL — §2.2 / ADR-005/008).
struct PasswordLogin {
    std::string client_id;                 // id da aplicação (não secreto)
    bids::shared::SecureString client_secret;  // secret da aplicação (ADR-006)
    std::string cpf;                       // CPF (11) / CNPJ (14); PII → mascarar em log
    bids::shared::SecureString otp;        // OTP do Bird-ID; NUNCA persiste (ADR-006)
    std::string provider;                  // opcional (de user_discovery / A4)

    PasswordLogin() = default;
    PasswordLogin(PasswordLogin&&) noexcept = default;
    PasswordLogin& operator=(PasswordLogin&&) noexcept = default;
    PasswordLogin(const PasswordLogin&) = delete;
    PasswordLogin& operator=(const PasswordLogin&) = delete;
};

// Variante de credencial. Push/QR já resolve em access_token na UI (F7/G2)
// antes de chegar aqui → cai em ReusableSession. Logo o I1 só precisa destes
// dois alternativos.
using SessionInput = std::variant<ReusableSession, PasswordLogin>;

struct SignFlowRequest {
    SessionInput session;           // como obter/usar a sessão (default: ReusableSession vazia)
    bids::core::Document document;  // arquivo + DocumentType (G4)
    std::string certificate_alias;  // escolhido em G5 (A5)
    std::optional<bids::core::SignatureSettings> signature_settings;  // G9 (só PDF)

    // Destino do save (decisão do líder em §10.1: API de download evolui para
    // base_dir confiável + filename do CESS validado na borda). destination_dir
    // é a pasta escolhida pelo usuário (G7); override_file_name permite renomear
    // no save (senão usa original_file_name do CESS). A contenção CWE-22 fica na
    // fatia F8 (Back) + I1 valida a base 1× (defense-in-depth).
    std::filesystem::path destination_dir;
    std::optional<std::string> override_file_name;

    SignFlowRequest() = default;
    SignFlowRequest(SignFlowRequest&&) noexcept = default;
    SignFlowRequest& operator=(SignFlowRequest&&) noexcept = default;
    SignFlowRequest(const SignFlowRequest&) = delete;
    SignFlowRequest& operator=(const SignFlowRequest&) = delete;
};

}  // namespace bids::app
