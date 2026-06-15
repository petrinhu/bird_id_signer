#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# TST-T2 -- Analise estatica como GATE: cppcheck + clang-tidy sobre src/.
#
# Bloqueia merge em erro. Escopo = APENAS src/ (nosso codigo). Exclui _deps/
# (FetchContent), build*/ e tests/ (GTest dispara falso syntaxError no cppcheck;
# o clang-tidy do dev cobre os TUs de teste tocados, fora deste gate).
#
# Pre-requisitos: cppcheck, clang-tidy, e um compile_commands.json (Debug) para o
# clang-tidy resolver includes/macros. Se BUILD_DIR nao existir, o script o gera.
#
# Uso:
#   scripts/static_analysis.sh [BUILD_DIR]
# Default BUILD_DIR=build (Debug). Variaveis:
#   SKIP_TIDY=1   -> roda so cppcheck (clang-tidy e o passo lento)
#   FILES="a b"   -> limita o clang-tidy a esses .cpp (default: todos de src/)
#
# Exit: 0 = limpo; !=0 = achado de gate (cppcheck erro OU clang-tidy warning/erro).

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." >/dev/null 2>&1 && pwd)"
cd "$REPO_ROOT"

BUILD_DIR="${1:-build}"

if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_BAD=$'\033[31m'; C_DIM=$'\033[2m'; C_RST=$'\033[0m'
else
    C_OK=''; C_BAD=''; C_DIM=''; C_RST=''
fi
step() { printf '\n%s== %s ==%s\n' "$C_DIM" "$1" "$C_RST"; }
ok()   { printf '%sOK%s   %s\n' "$C_OK"  "$C_RST" "$1"; }
die()  { printf '%sFALHA%s %s\n' "$C_BAD" "$C_RST" "$1" >&2; exit 1; }

command -v cppcheck   >/dev/null 2>&1 || die "cppcheck ausente (dnf install cppcheck)"
if [ "${SKIP_TIDY:-0}" != "1" ]; then
    command -v clang-tidy >/dev/null 2>&1 || die "clang-tidy ausente (dnf install clang-tools-extra)"
fi

# compile_commands.json (Debug) para o clang-tidy. Gera se faltar.
if [ ! -f "${BUILD_DIR}/compile_commands.json" ]; then
    step "Configurando ${BUILD_DIR} (Debug, EXPORT_COMPILE_COMMANDS) p/ clang-tidy"
    cmake -S . -B "$BUILD_DIR" -G Ninja \
        -DCMAKE_BUILD_TYPE=Debug \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >/dev/null
fi

# Lista dos nossos fontes .cpp em src/ (exclui _deps/build/tests).
mapfile -t SRC_CPP < <(find src -type f -name '*.cpp' | sort)

# --- 1) cppcheck -------------------------------------------------------------
step "cppcheck (src/, supressoes em .cppcheck-suppressions)"
# --project resolve includes/macros (essencial p/ GTK); --file-filter e as
# supressoes 'cstyleCast:src/ui/*' limitam os achados ao nosso codigo. error-
# exitcode=2 => qualquer achado nao suprimido falha o gate.
cppcheck \
    --project="${BUILD_DIR}/compile_commands.json" \
    --file-filter='*/src/*' \
    --enable=warning,style,performance,portability \
    --inline-suppr \
    --suppressions-list=.cppcheck-suppressions \
    --suppress='*:*/_deps/*' \
    --suppress='*:*/build*/*' \
    --suppress='*:/usr/*' \
    --suppress=checkersReport \
    --suppress=unmatchedSuppression \
    --error-exitcode=2 \
    --quiet \
    || die "cppcheck achou problema nao suprimido em src/ (acima)"
ok "cppcheck limpo em src/"

# --- 2) clang-tidy -----------------------------------------------------------
if [ "${SKIP_TIDY:-0}" = "1" ]; then
    printf '\n%s(clang-tidy pulado: SKIP_TIDY=1)%s\n' "$C_DIM" "$C_RST"
else
    step "clang-tidy (src/, .clang-tidy do repo; via compile_commands)"
    # Permite restringir os arquivos (FILES=...); default = todos de src/.
    if [ -n "${FILES:-}" ]; then
        read -r -a TIDY_FILES <<< "$FILES"
    else
        TIDY_FILES=("${SRC_CPP[@]}")
    fi
    # -p aponta o banco de compilacao; -warnings-as-errors='*' faz QUALQUER
    # diagnostico habilitado no .clang-tidy travar o gate. -quiet corta o ruido
    # de "N warnings generated". -header-filter so os nossos headers (src/).
    clang-tidy \
        -p "$BUILD_DIR" \
        --quiet \
        --warnings-as-errors='*' \
        --header-filter='.*/src/.*' \
        "${TIDY_FILES[@]}" \
        || die "clang-tidy achou problema em src/ (acima)"
    ok "clang-tidy limpo em src/"
fi

printf '\n%sRESULTADO: OK%s -- analise estatica limpa (cppcheck%s).\n' \
    "$C_OK" "$C_RST" "$([ "${SKIP_TIDY:-0}" = "1" ] && echo "" || echo " + clang-tidy")"
