# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Executável principal e suas dependências por camada (ADR-001):
#
#   shared/   — vocabulary types neutros (SecureString)
#   platform/ — Foundation: mecanismos (CurlHttpClient, Logger, Redactor)
#   core/     — Back: contratos de porta (interfaces/*.h) — INTERFACE lib
#   app/      — Mid: orquestrador I1 da SAGA (sem gtkmm — ADR-001/004)
#   ui/       — Front: gtkmm + libadwaita
#
# Ordem de add_subdirectory: shared antes de platform (platform linka shared),
# core antes de app/ui (ambos dependem das interfaces); app antes de ui (a Front
# instancia o orquestrador).

add_subdirectory(shared)
add_subdirectory(platform)
add_subdirectory(core)
add_subdirectory(app)

add_executable(bird_id_signer
    main.cpp
    ui/MainWindow.cpp
    ui/LoginView.cpp
    ui/SettingsDialog.cpp
    ui/SignView.cpp
    ui/ProgressView.cpp
    ui/ResultView.cpp
    ui/QrOverlay.cpp
)

target_include_directories(bird_id_signer PRIVATE
    ${GTKMM_INCLUDE_DIRS}
    ${LIBADWAITA_INCLUDE_DIRS}
    ${POPPLER_GLIB_INCLUDE_DIRS}     # G12: viewer PDF (poppler-glib + cairo)
    ${CMAKE_SOURCE_DIR}/src          # permite #include "shared/...", "platform/...", "core/..."
)

target_link_directories(bird_id_signer PRIVATE
    ${GTKMM_LIBRARY_DIRS}
    ${LIBADWAITA_LIBRARY_DIRS}
    ${POPPLER_GLIB_LIBRARY_DIRS}
)

target_link_libraries(bird_id_signer PRIVATE
    bird_id_signer_shared
    bird_id_signer_platform
    bird_id_signer_core
    bird_id_signer_app
    ${GTKMM_LIBRARIES}
    ${LIBADWAITA_LIBRARIES}
    ${POPPLER_GLIB_LIBRARIES}        # G12
    nlohmann_json::nlohmann_json
)

target_compile_options(bird_id_signer PRIVATE
    ${GTKMM_CFLAGS_OTHER}
    ${LIBADWAITA_CFLAGS_OTHER}
    ${POPPLER_GLIB_CFLAGS_OTHER}
)
