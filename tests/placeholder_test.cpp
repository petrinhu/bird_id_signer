// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Placeholder de F1: confirma que o gtest está descoberto/rodando e que a
// dependência vendorada nlohmann/json linka e funciona. Substituído por testes
// reais a partir de F4b/T0.

#include <gtest/gtest.h>

#include <nlohmann/json.hpp>

TEST(Placeholder, PassaSempre) {
    EXPECT_EQ(1 + 1, 2);
}

TEST(Placeholder, NlohmannJsonRoundTrip) {
    // Smoke test da dep vendorada: serializa e reparseia.
    const nlohmann::json original = {
        {"tcn", "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74"},
        {"hash_algorithm", "SHA256"},
        {"eot", true},
    };
    const std::string dumped = original.dump();
    const nlohmann::json parsed = nlohmann::json::parse(dumped);

    EXPECT_EQ(parsed, original);
    EXPECT_EQ(parsed.at("hash_algorithm").get<std::string>(), "SHA256");
    EXPECT_TRUE(parsed.at("eot").get<bool>());
}
