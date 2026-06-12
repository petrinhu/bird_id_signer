# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Executável principal. Nesta etapa (F1) só agrega a Front mínima (G1 expande).
# As demais camadas (app/ Mid, core/ Back, platform/ Foundation) entram como
# bibliotecas próprias quando seus itens forem implementados (F2–F8, A*, C*, I1).

add_executable(bird_id_signer
    main.cpp
    ui/MainWindow.cpp
)

target_include_directories(bird_id_signer PRIVATE
    ${GTKMM_INCLUDE_DIRS}
    ${LIBADWAITA_INCLUDE_DIRS}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_directories(bird_id_signer PRIVATE
    ${GTKMM_LIBRARY_DIRS}
    ${LIBADWAITA_LIBRARY_DIRS}
)

target_link_libraries(bird_id_signer PRIVATE
    ${GTKMM_LIBRARIES}
    ${LIBADWAITA_LIBRARIES}
    nlohmann_json::nlohmann_json
)

target_compile_options(bird_id_signer PRIVATE
    ${GTKMM_CFLAGS_OTHER}
    ${LIBADWAITA_CFLAGS_OTHER}
)
