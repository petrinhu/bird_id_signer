// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// G5 — Parser de PEM (Foundation / ADR-001).
//
// MECANISMO puro: extrai o CN do subject e a data de validade (notAfter) de um
// certificado X.509 em PEM, usando OpenSSL. Vive na Foundation porque depende de
// uma biblioteca de plataforma (libcrypto); o Back permanece sem essa dependencia
// e a logica de G5 (montar_opcoes/selecionar/formatar_subtitulo, em
// core/certificate_selection.h) recebe esta funcao como parser INJETAVEL.
//
// Sem unit test dedicado: e adapter de mecanismo (a logica que o consome ja e
// coberta com um parser fake). ADR-006: o PEM e publico, mas nao deve ser logado
// (Redactor); este parser nao loga nada.

#include <string_view>

#include "core/certificate_selection.h"  // bids::core::CertSubject

namespace bids::platform {

// Extrai CN + notAfter de um PEM X.509 via OpenSSL. Retorna CertSubject{ok=false}
// quando o PEM nao parseia ou o campo nao existe (nunca lanca; nunca loga).
[[nodiscard]] bids::core::CertSubject parse_pem_subject(std::string_view pem);

}  // namespace bids::platform
