# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Suíte de testes (gtest/gmock via FetchContent).
#
#   placeholder_test.cpp  — smoke do wiring gtest + nlohmann/json (F1).
#   secure_string_test.cpp — Q1: SecureString (shared / ADR-006).
#   redactor_test.cpp      — Q1: Redactor (platform / ADR-006).
#   session_store_test.cpp — Q1: contrato ISecretStore + expires_at (ADR-006).
#                            (nome evita o *secret*/*token* do .gitignore — ACHADO-G1)
#
# Linka as libs por camada que estão sob teste:
#   bird_id_signer_shared    → SecureString.
#   bird_id_signer_platform  → Redactor (e propaga o include de "redactor.h" +
#                              ${CMAKE_SOURCE_DIR}/src p/ "shared/", "core/",
#                              "platform/test_doubles/").
#   bird_id_signer_core      → interfaces (i_secret_store.h) + models (oauth_token.h).
# GTest::gmock entra pelos matchers (HasSubstr / Not / EXPECT_THAT) do redactor_test.

add_executable(bird_id_signer_tests
    placeholder_test.cpp
    secure_string_test.cpp
    redactor_test.cpp
    session_store_test.cpp
)

target_link_libraries(bird_id_signer_tests PRIVATE
    GTest::gtest_main
    GTest::gmock
    nlohmann_json::nlohmann_json
    bird_id_signer_shared
    bird_id_signer_platform
    bird_id_signer_core
)

include(GoogleTest)
gtest_discover_tests(bird_id_signer_tests)
