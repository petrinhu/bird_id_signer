// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

namespace bids::platform {

// Credenciais do "Assinador Digital" registrado na plataforma Bird-ID.
// Preencher com os valores obtidos em developers.birdid.com.br ao registrar
// a aplicação. Em branco = usuário precisa configurar manualmente via Configurações.
inline constexpr const char* kDefaultClientId = "";
inline constexpr const char* kDefaultClientSecret = "";

}  // namespace bids::platform
