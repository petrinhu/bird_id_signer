# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Back (ADR-001): biblioteca INTERFACE (header-only). Contém apenas os
# contratos de porta (src/core/interfaces/*.h) — sem .cpp. As implementações
# concretas vivem na Foundation (src/platform/) e herdam destas interfaces.
#
# include dirs:
#   - CMAKE_CURRENT_SOURCE_DIR (= src/core) permite #include "interfaces/...".
#   - CMAKE_SOURCE_DIR/src permite #include "shared/secure_string.h"
#     e #include "platform/...".
#
# SecureString agora vive em src/shared/ (camada neutra) — ADR-001 resolvido.
add_library(bird_id_signer_core INTERFACE)

target_include_directories(bird_id_signer_core INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/src
)

target_link_libraries(bird_id_signer_core INTERFACE
    bird_id_signer_shared
)

target_compile_features(bird_id_signer_core INTERFACE cxx_std_23)
