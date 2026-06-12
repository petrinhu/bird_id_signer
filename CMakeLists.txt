# SPDX-License-Identifier: AGPL-3.0-or-later
#
# bird_id_signer — assinador digital Bird-ID / ICP-Brasil (C++23 / GTK4)
# F1 — Fundação: setup CMake, estrutura em 4 camadas, deps pinadas.
# ADRs canônicos: ver bloco no header de TODO.md (hub-and-spoke).

cmake_minimum_required(VERSION 3.20)

project(bird_id_signer
    VERSION 0.1.0
    DESCRIPTION "Assinador digital Bird-ID (VaultID/ICP-Brasil) — GUI desktop GTK4"
    HOMEPAGE_URL "https://codeberg.org/"
    LANGUAGES CXX
)

# ---------------------------------------------------------------------------
# Padrão C++23 (ADR-007) — std::expected nativo. Sem extensões GNU (-std=c++23,
# não -std=gnu++23), para manter o código portável e o compilador honesto.
# ---------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Exporta compile_commands.json p/ clang-tidy / clangd / análise estática.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Build type default = Debug se nada for passado (DX local). Releases definem
# explicitamente (RPM/DEB/PKGBUILD em J2).
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

# ---------------------------------------------------------------------------
# Dependências de SISTEMA via PkgConfig (ADR-002): gtkmm-4.0, libadwaita-1,
# libcurl, libsecret-1. Não vendoramos GUI/HTTP/keyring — são bibliotecas
# pesadas e já distribuídas pelo SO; o empacotamento nativo (J2) depende disso.
# ---------------------------------------------------------------------------
find_package(PkgConfig REQUIRED)
pkg_check_modules(GTKMM      REQUIRED gtkmm-4.0)
pkg_check_modules(LIBADWAITA REQUIRED libadwaita-1)
pkg_check_modules(LIBCURL    REQUIRED libcurl)
pkg_check_modules(LIBSECRET  REQUIRED libsecret-1)

# ---------------------------------------------------------------------------
# Dependências VENDORADAS via FetchContent (ADR-002, ADR-003, S6 supply chain).
# Pinadas por COMMIT SHA + URL_HASH SHA256 — NUNCA tag mutável. Os hashes abaixo
# foram calculados localmente a partir do tarball gerado pela GitHub para o
# commit exato da release (determinístico). Para reauditar:
#   curl -sL <URL> | sha256sum
# ---------------------------------------------------------------------------
include(FetchContent)

# nlohmann/json v3.11.3
#   tag    : v3.11.3
#   commit : 9cca280a4d0ccf0c08f47a99aa71d1b0e52f8d03
#   sha256 : 0dbc5e40a01ff142e7e68c03e85247a4dcede2f592d12d3677dee3664d17975a
FetchContent_Declare(nlohmann_json
    URL      https://github.com/nlohmann/json/archive/9cca280a4d0ccf0c08f47a99aa71d1b0e52f8d03.tar.gz
    URL_HASH SHA256=0dbc5e40a01ff142e7e68c03e85247a4dcede2f592d12d3677dee3664d17975a
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
# Não precisamos de testes/ferramentas internos do json no nosso build.
set(JSON_BuildTests OFF CACHE INTERNAL "")

# Google Test v1.15.2
#   tag    : v1.15.2
#   commit : b514bdc898e2951020cbdca1304b75f5950d1f59
#   sha256 : 9257316d65d6259f6596bc4fa5464092305ab3f3d9dc6d7e5780ab462d8baa64
FetchContent_Declare(googletest
    URL      https://github.com/google/googletest/archive/b514bdc898e2951020cbdca1304b75f5950d1f59.tar.gz
    URL_HASH SHA256=9257316d65d6259f6596bc4fa5464092305ab3f3d9dc6d7e5780ab462d8baa64
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
# Compatibilidade de runtime do gtest (no-op em Linux/GCC; relevante no MSVC).
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(nlohmann_json googletest)

# ---------------------------------------------------------------------------
# S4 — hardening flags (implementado em W2/S4, build release).
# Placeholder intencional: estas flags entram em CMAKE_CXX_FLAGS_RELEASE e nos
# targets de produção quando S4 for executado.
#   -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection
#   -D_GLIBCXX_ASSERTIONS -fPIE -pie
#   -Wl,-z,relro,-z,now,-z,noexecstack -fcf-protection=full
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Sanitizers para desenvolvimento (ASan + UBSan). Opt-in; nunca em release.
# Uso: cmake -B build-asan -DENABLE_SANITIZERS=ON ...
# Cobre S1/S4 (detecção de UB, use-after-free, leaks) durante os testes.
# ---------------------------------------------------------------------------
option(ENABLE_SANITIZERS "Build with ASan+UBSan" OFF)
if(ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

# Avisos rigorosos no nosso próprio código (não nas deps vendoradas).
add_compile_options(-Wall -Wextra -Wpedantic)

add_subdirectory(src)

enable_testing()
add_subdirectory(tests)
