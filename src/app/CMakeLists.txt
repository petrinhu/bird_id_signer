# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Mid (ADR-001) — orquestrador I1 da SAGA de assinatura.
#
# bird_id_signer_app: a lógica de orquestração (Pipeline + FlowState + SAGA,
# ADR-005). SEM gtkmm (ADR-001/004): expõe progresso por callback que a Front
# liga ao Glib::Dispatcher. Depende de:
#   - bird_id_signer_core   → portas (IBirdIdGateway/ICessGateway/IClock/
#                             ISecretStore) + modelos (FlowState, flow_state_machine).
#   - bird_id_signer_shared → SecureString (zeragem RAII de segredos — ADR-006).
#   - bird_id_signer_platform → ILogger (única dependência de Foundation, por
#                             INTERFACE; débito aceito no 1.0 — §8 do design doc,
#                             AUD5/AUD-DEPS decide se move a interface ao Back).
#
# Headers de contrato (header-only; entram na lib por completude de inventário):
#   sign_flow_request.h    — entrada do fluxo (SignFlowRequest, move-only).
#   sign_flow_events.h     — ProgressEvent (sem segredo) + SignFlowResult.
#   i_sign_orchestrator.h  — porta ISignOrchestrator + OrchestratorConfig.
#   sign_orchestrator.h    — implementação concreta da SAGA.
#   sign_flow_runner.h     — worker thread + stop_source RAII (F10/ADR-004).

add_library(bird_id_signer_app STATIC
    sign_orchestrator.cpp
    sign_flow_runner.cpp
)

target_include_directories(bird_id_signer_app PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/src   # permite #include "app/...", "core/...", "shared/...", "platform/..."
)

target_link_libraries(bird_id_signer_app PUBLIC
    bird_id_signer_core
    bird_id_signer_shared
    bird_id_signer_platform
)

target_compile_features(bird_id_signer_app PUBLIC cxx_std_23)
