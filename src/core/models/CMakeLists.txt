# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Back/models — biblioteca INTERFACE (header-only; sem .cpp).
#
# Modelos de domínio do pipeline de assinatura (ADR-001, ADR-005, ADR-006):
#   flow_state.h        — FlowState + StepError (máquina de estados + erros SAGA)
#   oauth_token.h       — OAuthToken (sessão Bird-ID; move-only; SecureString)
#   certificate.h       — Certificate (alias + PEM + CN; copiável)
#   document.h          — Document (path local + DocumentType; copiável)
#   transaction_context.h — TransactionContext (estado acumulado do pipeline; move-only)
#
# include dirs:
#   CMAKE_CURRENT_SOURCE_DIR (= src/core/models) → #include "flow_state.h" etc.
#   CMAKE_SOURCE_DIR/src                          → #include "shared/...", "core/..."
#
# Dependência: bird_id_signer_shared (SecureString).
# Não depende de platform/ nem de ui/ — ADR-001 limpo.

add_library(bird_id_signer_models INTERFACE)

target_include_directories(bird_id_signer_models INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/src
)

target_link_libraries(bird_id_signer_models INTERFACE
    bird_id_signer_shared
)

target_compile_features(bird_id_signer_models INTERFACE cxx_std_23)
