#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# T1 -- Roda o HARNESS DE INTEGRACAO ponta-a-ponta contra a HOMOLOGACAO.
#
# Executa o fluxo de assinatura REAL (sem mocks) contra:
#   Bird-ID  -> https://apihom.birdid.com.br
#   CESS     -> https://cess.lab.vaultid.com.br
# e reporta PASSO A PASSO (1..9) onde o fluxo passa/falha contra os servidores
# reais -- e o que valida o CONTRATO (anomalia CESS 201 no GET, polling do
# prepared_hash, header de auth, juncao, download). Toda saida e SANITIZADA
# (Redactor): nenhum segredo (client_secret / access_token / OTP / raw_signature /
# PEM) e impresso (ADR-006).
#
# COMO USAR (resumo): configure as env vars abaixo e rode este script. O OTP e
# EFEMERO -- gere no app Bird-ID e rode NA HORA; se BIDS_T1_OTP nao estiver no
# ambiente, o harness pede no stdin (sem eco).
#
# =============================================================================
# ENV VARS (o que voce precisa setar)
# =============================================================================
# OBRIGATORIAS:
#   BIDS_T1_CLIENT_ID       id da aplicacao Bird-ID de HOMOLOGACAO (nao secreto)
#   BIDS_T1_CLIENT_SECRET   secret da aplicacao (SEGREDO -- nunca commitado/logado)
#   BIDS_T1_USERNAME        CPF (11 digitos) ou CNPJ (14 digitos) do usuario
#   BIDS_CESS_CAINFO        caminho do .pem da CA INTERNA do CESS homolog. TLS e
#                           SEMPRE verificado (ADR-006): esta CA so TROCA a ancora
#                           de confianca, NUNCA desliga a verificacao.
#
# EFEMERO (gere e rode na hora):
#   BIDS_T1_OTP             OTP do Bird-ID. Se AUSENTE, o harness pede no stdin
#                           (sem eco). Recomendado deixar ausente e digitar na
#                           hora -- o OTP expira em segundos e NUNCA e persistido.
#
# OPCIONAIS (tem default sensato):
#   BIDS_T1_PROVIDER        alias do provider. Se ausente, o harness tenta
#                           user-discovery (PASSO 1) para descobri-lo pelo CPF.
#   BIDS_BIRDID_BASE        base do Bird-ID. Default: https://apihom.birdid.com.br
#   BIDS_CESS_BASE          base do CESS.    Default: https://cess.lab.vaultid.com.br
#   BIDS_T1_DOC             caminho do documento a assinar. Default: o PDF minimo
#                           de teste em tests/fixtures/t1_sample.pdf (PAdES, ADR-013).
#   BIDS_T1_OUT_DIR         pasta de destino do download. Default: <tmp>/bids_t1_out
#
# AUTOMATICA (este script seta):
#   BIDS_T1_IT=1            destrava o alvo gated (sem ela, GTEST_SKIP). Nao mexa.
#
# =============================================================================
# EXEMPLO
# =============================================================================
#   export BIDS_T1_CLIENT_ID="minha-app-homolog"
#   export BIDS_T1_CLIENT_SECRET="********"          # do cofre, nunca no shell history
#   export BIDS_T1_USERNAME="00000000191"
#   export BIDS_CESS_CAINFO="$HOME/cess-homolog-ca.pem"
#   # OTP: NAO exportar -- o script pede no stdin na hora.
#   scripts/run_t1.sh
#
# Dica de seguranca: para o client_secret nao ficar no history do shell, use
#   read -rs BIDS_T1_CLIENT_SECRET && export BIDS_T1_CLIENT_SECRET
#
# =============================================================================
# Uso:
#   scripts/run_t1.sh [BUILD_DIR]
# Default BUILD_DIR=build. Variaveis de control:
#   SKIP_BUILD=1   -> nao (re)compila; usa o alvo ja compilado em BUILD_DIR
#
# Exit: 0 = fluxo concluido (assinou); !=0 = pre-condicao faltando OU passo falhou.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." >/dev/null 2>&1 && pwd)"
cd "$REPO_ROOT"

BUILD_DIR="${1:-build}"

if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_BAD=$'\033[31m'; C_WARN=$'\033[33m'; C_DIM=$'\033[2m'; C_RST=$'\033[0m'
else
    C_OK=''; C_BAD=''; C_WARN=''; C_DIM=''; C_RST=''
fi
step() { printf '\n%s== %s ==%s\n' "$C_DIM" "$1" "$C_RST"; }
ok()   { printf '%sOK%s   %s\n' "$C_OK"  "$C_RST" "$1"; }
warn() { printf '%sAVISO%s %s\n' "$C_WARN" "$C_RST" "$1"; }
die()  { printf '%sFALHA%s %s\n' "$C_BAD" "$C_RST" "$1" >&2; exit 1; }

# --- 0) Confere as env OBRIGATORIAS antes de compilar (falha cedo, mensagem
#        clara). NUNCA imprime o VALOR de um segredo -- so diz se esta presente.
step "Conferindo pre-condicoes (env obrigatorias + CAINFO legivel)"
missing=()
[ -n "${BIDS_T1_CLIENT_ID:-}" ]     || missing+=("BIDS_T1_CLIENT_ID (id do app homolog)")
[ -n "${BIDS_T1_CLIENT_SECRET:-}" ] || missing+=("BIDS_T1_CLIENT_SECRET (secret do app)")
[ -n "${BIDS_T1_USERNAME:-}" ]      || missing+=("BIDS_T1_USERNAME (CPF/CNPJ)")
if [ -z "${BIDS_CESS_CAINFO:-}" ]; then
    missing+=("BIDS_CESS_CAINFO (.pem da CA interna do CESS homolog)")
elif [ ! -r "${BIDS_CESS_CAINFO}" ]; then
    missing+=("BIDS_CESS_CAINFO aponta a um arquivo que nao abre: ${BIDS_CESS_CAINFO}")
fi

if [ "${#missing[@]}" -gt 0 ]; then
    printf '%sFALTAM pre-condicoes:%s\n' "$C_BAD" "$C_RST" >&2
    for m in "${missing[@]}"; do printf '    - %s\n' "$m" >&2; done
    printf '\nVeja o cabecalho deste script (scripts/run_t1.sh) para a lista completa.\n' >&2
    exit 1
fi
ok "env obrigatorias presentes (valores nao exibidos -- ADR-006)"

# Avisos uteis (nao bloqueiam): OTP via stdin, provider via discovery, doc default.
if [ -z "${BIDS_T1_OTP:-}" ]; then
    warn "BIDS_T1_OTP ausente -> o harness vai pedir o OTP no stdin (sem eco). Gere no app agora."
fi
if [ -z "${BIDS_T1_PROVIDER:-}" ]; then
    warn "BIDS_T1_PROVIDER ausente -> o harness tenta user-discovery (PASSO 1)."
fi
if [ -z "${BIDS_T1_DOC:-}" ]; then
    warn "BIDS_T1_DOC ausente -> usando o PDF de teste tests/fixtures/t1_sample.pdf."
fi
printf '%sBird-ID%s %s   %sCESS%s %s\n' \
    "$C_DIM" "$C_RST" "${BIDS_BIRDID_BASE:-https://apihom.birdid.com.br}" \
    "$C_DIM" "$C_RST" "${BIDS_CESS_BASE:-https://cess.lab.vaultid.com.br}"

# --- 1) Configura + compila SO o alvo gated (nao precisa da suite inteira) ----
if [ "${SKIP_BUILD:-0}" = "1" ]; then
    printf '\n%s(build pulado: SKIP_BUILD=1)%s\n' "$C_DIM" "$C_RST"
    [ -x "${BUILD_DIR}/tests/bird_id_t1_it" ] || \
        die "SKIP_BUILD=1 mas ${BUILD_DIR}/tests/bird_id_t1_it nao existe -- compile antes."
else
    if [ ! -f "${BUILD_DIR}/CMakeCache.txt" ]; then
        step "Configurando ${BUILD_DIR} (CMake + Ninja)"
        if command -v ninja >/dev/null 2>&1; then
            cmake -S . -B "$BUILD_DIR" -G Ninja >/dev/null
        else
            cmake -S . -B "$BUILD_DIR" >/dev/null
        fi
    fi
    step "Compilando o alvo do T1 (bird_id_t1_it)"
    cmake --build "$BUILD_DIR" --target bird_id_t1_it
    ok "alvo compilado"
fi

# --- 2) Roda o harness. BIDS_T1_IT=1 destrava; -L homolog roda so este alvo.
#        -V da o passo-a-passo no stdout; --output-on-failure imprime em falha.
step "Executando o fluxo de assinatura (PASSOS 1..9, sanitizado)"
export BIDS_T1_IT=1
# `set -e` sairia antes de capturar o codigo; guardamos com '|| rc=$?' para
# imprimir o veredito final (e propagar o exit correto) mesmo em falha.
rc=0
ctest --test-dir "$BUILD_DIR" -V --output-on-failure -L homolog || rc=$?

if [ "$rc" -eq 0 ]; then
    printf '\n%sRESULTADO: OK%s -- fluxo de assinatura concluido em homologacao.\n' \
        "$C_OK" "$C_RST"
else
    printf '\n%sRESULTADO: FALHA%s -- ver o PASSO que quebrou acima (status sanitizado).\n' \
        "$C_BAD" "$C_RST" >&2
fi
exit "$rc"
