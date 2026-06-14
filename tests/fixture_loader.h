// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// fixture_loader — leitor das fixtures canônicas de teste (Q5c / ACHADO-Q3-3).
//
// Os payloads VÁLIDOS de referência (Bird-ID / CESS) vivem em tests/fixtures/*.json
// e são a ÚNICA fonte de verdade. Vários testes replicavam esse JSON inline; este
// helper os carrega do disco para que fixture e teste não derivem (single source of
// truth). O caminho do diretório vem de BIDS_FIXTURES_DIR — uma compile-definition
// com o path ABSOLUTO de configure-time (ver tests/CMakeLists.txt) — então a fixture
// é encontrada tanto no build local quanto no CI, INDEPENDENTE do cwd do runner de
// teste (gtest_discover_tests não garante cwd == raiz do repo).
//
// Falha EXPLÍCITA: se a fixture não existir/não abrir, lança std::runtime_error com
// mensagem clara (o gtest a transforma em falha do teste com o motivo). Nada de
// string vazia silenciosa que faria o parse "passar" enganosamente.
//
// Header-only e sem dependência de gtest: pode ser incluído por qualquer alvo de
// teste. As fixtures contêm pseudo-segredos de teste (gitleaks Allowlist 4).

#include <filesystem>
#include <fstream>
#include <ios>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

#ifndef BIDS_FIXTURES_DIR
// Guard de build: o CMake DEVE definir BIDS_FIXTURES_DIR (path absoluto). Se este
// erro disparar, a compile-definition não chegou ao alvo de teste — corrija o
// tests/CMakeLists.txt em vez de "adivinhar" um caminho relativo frágil.
#error "BIDS_FIXTURES_DIR nao definido: defina-o em tests/CMakeLists.txt (path absoluto das fixtures)."
#endif

namespace bids::test {

// Lê tests/fixtures/<name> e devolve o conteúdo cru como std::string (bytes
// preservados, inclusive '\n'). Lança std::runtime_error se o arquivo não existir
// ou não puder ser lido.
[[nodiscard]] inline std::string load_fixture(std::string_view name) {
    const std::filesystem::path path =
        std::filesystem::path(BIDS_FIXTURES_DIR) / name;

    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) {
        throw std::runtime_error("fixture inexistente: " + path.string() +
                                 " (BIDS_FIXTURES_DIR=" BIDS_FIXTURES_DIR ")");
    }

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("falha ao abrir fixture: " + path.string());
    }

    std::ostringstream ss;
    ss << in.rdbuf();
    if (in.bad()) {
        throw std::runtime_error("falha ao ler fixture: " + path.string());
    }
    return ss.str();
}

}  // namespace bids::test
