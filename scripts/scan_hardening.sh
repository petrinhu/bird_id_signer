#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# TST-T7 -- Scan de hardening do binario de RELEASE (valida o S4).
#
# O S4 (CMakeLists.txt, so em Release/RelWithDebInfo) aplica um conjunto de
# mitigacoes de exploit. Este script PROVA, lendo o ELF gerado, que cada flag
# SOBREVIVEU ao compile+link e chegou ao binario distribuido. Se qualquer flag
# obrigatoria faltar, sai com exit 1 (fail-secure) -- e o gate do CI.
#
# Fonte primaria de verdade: `readelf` (binutils -- sempre presente onde se
# compila). `checksec` e usado como conferencia secundaria/legivel SE existir,
# mas o veredito vem do readelf para nao depender de um pacote opcional.
#
# Flags validadas (1:1 com o bloco S4 do CMakeLists.txt):
#   Full RELRO        -Wl,-z,relro -Wl,-z,now   -> DT_FLAGS BIND_NOW + PT_GNU_RELRO
#   PIE               -fPIE -pie                -> ET_DYN + DT_FLAGS_1 PIE
#   Stack canary      -fstack-protector-strong  -> simbolo __stack_chk_fail
#   NX / noexecstack  -Wl,-z,noexecstack        -> PT_GNU_STACK sem flag E (exec)
#   FORTIFY           -D_FORTIFY_SOURCE=3        -> ao menos um simbolo *_chk
#   CET (IBT+SHSTK)   -fcf-protection=full       -> .note.gnu.property: IBT, SHSTK
#   Stack-clash       -fstack-clash-protection  -> ver NOTA abaixo
#
# NOTA stack-clash: nao existe marcador ELF dedicado. O GCC so emite o probe de
# pagina (`or $0x0,(%rsp)` / `sub $0x1000,%rsp`) em funcoes com frame > 4 KiB ou
# alloca/VLA. Um binario legitimamente hardened pode NAO ter probe se nenhuma
# funcao tiver frame grande -- por isso a AUSENCIA de probe NAO falha o gate.
# Quando ha compile_commands.json (CI/local com CMAKE_EXPORT_COMPILE_COMMANDS),
# validamos a flag de forma deterministica no comando de compilacao; se houver
# probe no .text, reportamos como confirmacao adicional.
#
# Uso:
#   scripts/scan_hardening.sh [caminho/do/binario] [compile_commands.json]
# Defaults:
#   binario              = build-rel/src/bird_id_signer
#   compile_commands     = <dir-do-binario>/../../compile_commands.json (se existir)
#
# Exit: 0 = todas as flags obrigatorias presentes; 1 = alguma ausente / erro.

set -euo pipefail

# --- localizacao do repo (para defaults relativos e robustez de cwd) ---------
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." >/dev/null 2>&1 && pwd)"

BIN="${1:-${REPO_ROOT}/build-rel/src/bird_id_signer}"
# compile_commands default: tenta o build-rel padrao; pode ser sobrescrito por $2.
CCJSON="${2:-${REPO_ROOT}/build-rel/compile_commands.json}"

# --- cores (desligam fora de TTY: log de CI fica limpo) ----------------------
if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_BAD=$'\033[31m'; C_WARN=$'\033[33m'; C_DIM=$'\033[2m'; C_RST=$'\033[0m'
else
    C_OK=''; C_BAD=''; C_WARN=''; C_DIM=''; C_RST=''
fi

fail=0
pass()  { printf '  %sPASS%s  %s\n'  "$C_OK"   "$C_RST" "$1"; }
bad()   { printf '  %sFAIL%s  %s\n'  "$C_BAD"  "$C_RST" "$1"; fail=1; }
note()  { printf '  %sNOTE%s  %s\n'  "$C_WARN" "$C_RST" "$1"; }
dim()   { printf '        %s%s%s\n'  "$C_DIM"  "$1" "$C_RST"; }

# --- pre-requisitos ----------------------------------------------------------
if ! command -v readelf >/dev/null 2>&1; then
    printf '%sERRO:%s readelf nao encontrado (instale binutils).\n' "$C_BAD" "$C_RST" >&2
    exit 1
fi
if [ ! -f "$BIN" ]; then
    printf '%sERRO:%s binario nao encontrado: %s\n' "$C_BAD" "$C_RST" "$BIN" >&2
    printf '       Compile primeiro: cmake -S . -B build-rel -DCMAKE_BUILD_TYPE=Release && cmake --build build-rel\n' >&2
    exit 1
fi

printf '== Scan de hardening (TST-T7 / valida S4) ==\n'
printf 'Binario: %s (%s bytes)\n' "$BIN" "$(stat -c%s "$BIN" 2>/dev/null || echo '?')"
# Em ingles (LANG=C) para o parsing de readelf nao depender de locale.
DYN="$(LANG=C readelf -dW "$BIN" 2>/dev/null || true)"
SEG="$(LANG=C readelf -lW "$BIN" 2>/dev/null || true)"
NOTES="$(LANG=C readelf -nW "$BIN" 2>/dev/null || true)"
DSYM="$(LANG=C readelf -sW --dyn-syms "$BIN" 2>/dev/null || true)"
HDR="$(LANG=C readelf -hW "$BIN" 2>/dev/null || true)"
printf '\n'

# 1) Full RELRO = PT_GNU_RELRO presente E DT_FLAGS BIND_NOW (bind-now).
has_relro_seg=0; grep -q 'GNU_RELRO' <<<"$SEG" && has_relro_seg=1
has_bind_now=0;  grep -Eq 'BIND_NOW' <<<"$DYN" && has_bind_now=1
if [ "$has_relro_seg" = 1 ] && [ "$has_bind_now" = 1 ]; then
    pass "Full RELRO (PT_GNU_RELRO + DT_FLAGS BIND_NOW)"
elif [ "$has_relro_seg" = 1 ]; then
    bad  "RELRO apenas PARCIAL (PT_GNU_RELRO sem BIND_NOW) -- falta -Wl,-z,now"
else
    bad  "RELRO AUSENTE -- falta -Wl,-z,relro -Wl,-z,now"
fi

# 2) PIE = ELF do tipo DYN + DT_FLAGS_1 PIE (distingue PIE de .so/no-pie).
is_dyn=0;  grep -Eq 'Type:[[:space:]]+DYN' <<<"$HDR" && is_dyn=1
has_pie=0; grep -Eq '\bPIE\b' <<<"$DYN" && has_pie=1
if [ "$is_dyn" = 1 ] && [ "$has_pie" = 1 ]; then
    pass "PIE habilitado (ET_DYN + DT_FLAGS_1 PIE)"
else
    bad  "PIE AUSENTE (Type DYN=$is_dyn, FLAGS_1 PIE=$has_pie) -- falta -fPIE -pie"
fi

# 3) Stack canary = referencia a __stack_chk_fail nos simbolos dinamicos.
if grep -q '__stack_chk_fail' <<<"$DSYM"; then
    pass "Stack canary (__stack_chk_fail) -- -fstack-protector-strong"
else
    bad  "Stack canary AUSENTE (sem __stack_chk_fail) -- falta -fstack-protector-strong"
fi

# 4) NX / noexecstack = PT_GNU_STACK presente e SEM permissao de execucao.
#    A coluna de flags do segmento GNU_STACK deve ser RW (nao RWE).
stack_line="$(grep -E 'GNU_STACK' <<<"$SEG" | head -1 || true)"
if [ -z "$stack_line" ]; then
    # Ausencia de PT_GNU_STACK em toolchain moderna => default nao-exec, mas e
    # ambiguo; sinalizamos como falha para forcar o -Wl,-z,noexecstack explicito.
    bad  "PT_GNU_STACK ausente -- garanta -Wl,-z,noexecstack (W^X)"
else
    # Pega o campo de flags (R / RW / RWE). Procuramos a ausencia de 'E'.
    if grep -Eq 'GNU_STACK[[:space:]].*[[:space:]]RWE?[[:space:]]' <<<"$stack_line" && \
       grep -Eq 'RWE' <<<"$stack_line"; then
        bad  "Pilha EXECUTAVEL (GNU_STACK RWE) -- falta -Wl,-z,noexecstack"
    else
        pass "NX / noexecstack (GNU_STACK sem flag de execucao)"
        dim  "$(sed -E 's/^[[:space:]]+//' <<<"$stack_line")"
    fi
fi

# 5) FORTIFY = ao menos um simbolo *_chk (memcpy_chk, snprintf_chk, ...).
#    _FORTIFY_SOURCE so substitui chamadas que o compilador prova fortificaveis,
#    entao "ao menos um" e o sinal correto de que a flag teve efeito. Excluimos
#    __stack_chk_fail/__stack_chk_guard: esses sao do stack-protector (flag 3),
#    nao do FORTIFY -- conta-los aqui inflaria o sinal.
chk_syms="$(grep -oE '__[a-z_]+_chk' <<<"$DSYM" | grep -vE '^__stack_chk' | sort -u | tr '\n' ' ' || true)"
if [ -n "${chk_syms// }" ]; then
    pass "FORTIFY ativo (_FORTIFY_SOURCE) -- simbolos: ${chk_syms}"
else
    bad  "FORTIFY AUSENTE (nenhum *_chk) -- falta -D_FORTIFY_SOURCE=3"
fi

# 6) CET = .note.gnu.property anunciando IBT e SHSTK (shadow stack).
has_ibt=0;   grep -qi 'IBT'   <<<"$NOTES" && has_ibt=1
has_shstk=0; grep -qi 'SHSTK' <<<"$NOTES" && has_shstk=1
if [ "$has_ibt" = 1 ] && [ "$has_shstk" = 1 ]; then
    pass "CET completo (x86 feature: IBT, SHSTK) -- -fcf-protection=full"
elif [ "$has_ibt" = 1 ] || [ "$has_shstk" = 1 ]; then
    bad  "CET PARCIAL (IBT=$has_ibt SHSTK=$has_shstk) -- esperado -fcf-protection=full"
else
    bad  "CET AUSENTE (sem IBT/SHSTK no .note.gnu.property) -- falta -fcf-protection=full"
fi

# 7) Stack-clash -- sem marcador ELF. Estrategia em camadas (nao falha por
#    ausencia de probe; ver NOTA no cabecalho).
sc_state="indeterminado"
if [ -f "$CCJSON" ] && command -v python3 >/dev/null 2>&1; then
    if python3 - "$CCJSON" <<'PY'
import json, sys
db = json.load(open(sys.argv[1]))
ours = [e for e in db if "/src/" in e["file"] and "_deps" not in e["file"]]
def cmd(e): return e.get("command") or " ".join(e.get("arguments", []))
ok = any("-fstack-clash-protection" in cmd(e) for e in ours)
sys.exit(0 if ok else 1)
PY
    then
        sc_state="flag-no-compile"
    else
        sc_state="flag-ausente-no-compile"
    fi
fi
# Confirmacao adicional: probes no .text (so se objdump existir).
sc_probes=0
if command -v objdump >/dev/null 2>&1; then
    # SC2016: o '$' no regex e literal (sintaxe AT&T de imediato, ex.: $0x1000),
    # nao variavel de shell -- aspas simples e justamente o correto aqui.
    # shellcheck disable=SC2016
    sc_probes="$(objdump -d --no-show-raw-insn "$BIN" 2>/dev/null \
        | grep -cE '\bor[a-z]?[[:space:]]+\$0x0,\(%rsp\)|\bsub[[:space:]]+\$0x1000,%rsp' || true)"
fi
case "$sc_state" in
    flag-no-compile)
        pass "Stack-clash ($([ "$sc_probes" -gt 0 ] && echo "flag + ${sc_probes} probe(s) no .text" || echo 'flag no compile; sem frame >4KiB -> sem probe, ok'))"
        ;;
    flag-ausente-no-compile)
        bad  "Stack-clash AUSENTE no compile_commands -- falta -fstack-clash-protection"
        ;;
    *)
        # Sem compile_commands: cai para heuristica de probe (informativa).
        if [ "$sc_probes" -gt 0 ]; then
            pass "Stack-clash (${sc_probes} probe(s) no .text; sem compile_commands p/ confirmar a flag)"
        else
            note "Stack-clash INDETERMINADO: sem compile_commands e sem probe (frames <4KiB)."
            dim  "Para gate duro, rode com compile_commands.json (CMAKE_EXPORT_COMPILE_COMMANDS=ON)."
        fi
        ;;
esac

# --- conferencia secundaria legivel (nao decide o veredito) ------------------
if command -v checksec >/dev/null 2>&1; then
    printf '\n%s-- checksec (conferencia secundaria) --%s\n' "$C_DIM" "$C_RST"
    checksec --file="$BIN" --format=cli 2>/dev/null || checksec --file="$BIN" 2>/dev/null || true
fi

printf '\n'
if [ "$fail" -ne 0 ]; then
    printf '%sRESULTADO: FALHA%s -- ao menos uma flag de hardening do S4 NAO chegou ao binario.\n' "$C_BAD" "$C_RST"
    exit 1
fi
printf '%sRESULTADO: OK%s -- todas as flags obrigatorias do S4 presentes no binario.\n' "$C_OK" "$C_RST"
