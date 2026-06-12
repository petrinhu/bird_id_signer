# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Suíte de testes. Hoje só o placeholder que valida o wiring do gtest.
# F4b adiciona test doubles + fixtures; T0 cobre o orquestrador I1 + SAGA.

add_executable(bird_id_signer_tests
    placeholder_test.cpp
)

target_link_libraries(bird_id_signer_tests PRIVATE
    GTest::gtest_main
    nlohmann_json::nlohmann_json
)

include(GoogleTest)
gtest_discover_tests(bird_id_signer_tests)
