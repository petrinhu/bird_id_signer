# Testes do Projeto — Assinador Digital Bird-ID

> Tipos de teste aplicáveis a este projeto (stack: **C++23/CMake + libcurl (rede/cliente HTTP) + gtkmm/libadwaita (UI) + cripto/ICP-Brasil**). O teste **unitário (T1)** fica sob a disciplina de **TDD red-green-refactor** (hoje manual; hook `tdd-guard` recomendado) e **não** é listado aqui nem vira item na tabela. Cada tipo abaixo vira um item `TST-*` em `TODO.md`, nas ondas *downstream* da implementação que cobre. Manual derivado do catálogo da skill `tab_pendencias`.

## TST-T2 — Análise Estática
Bugs e más práticas sem executar o código. **Ferramentas:** `cppcheck` + `clang-tidy`. **Status:** `clang-tidy` roda localmente nos TUs tocados; falta o **gate automatizado no CI** (pendente de porte para GitHub Actions, F8) — é o item `TST-T2`.

## TST-T3 — Fuzzing de Inputs
Robustez do parsing de input não-confiável: JSON das respostas CESS/Bird-ID e PDF no viewer embutido (G12). **Ferramentas:** libFuzzer / AFL++. Harness por alvo (JSON, PDF) + corpus seed + triagem de crashes sob ASan.

## TST-T4 — Análise Dinâmica de Memória
Leaks / UB em runtime. **Ferramentas:** ASan + UBSan. **Status:** **coberto** pelo alvo de teste de `S4` (`-fsanitize=address,undefined`), já executado na suíte.

## TST-T5 — Scanning de Dependências
Dependências vulneráveis/desatualizadas. **Ferramentas:** trivy / grype / OSV-Scanner. **Status:** **coberto** por `S6` (SCA no CI).

## TST-T7 — Scanning de Binário
Flags de hardening efetivas no binário. **Ferramentas:** `checksec` / `hardening-check`. Valida que as flags de `S4` (RELRO, PIE, stack-protector, CET) sobrevivem no binário de release (J2).

## TST-T8 — Verificação de Secrets
Credencial commitada. **Ferramentas:** `gitleaks` / trufflehog. **Status:** **coberto** por `S3` (gitleaks pre-commit + CI; `.gitleaks.toml`).

## TST-T9 — Teste de Rede
Comportamento de rede: TLS (`VERIFYPEER=1`/`VERIFYHOST=2` + pinning S2), timeouts, resiliência (F2b). **Ferramentas:** ferramentas de socket; execução contra homologação (apihom.birdid + cess.lab).

## TST-T12 — Busca de CVEs
CVE nas dependências. **Ferramentas:** trivy / grype / OSV-NVD. **Status:** **coberto** por `S6`.

## TST-T14 — Integração (fim-a-fim)
Sistema integrado contra as fontes de verdade (CESS + Bird-ID em homologação), fluxo ponta a ponta. **Status:** **coberto** por `T1`.

## TST-T15 — Pre-CI (espelhar o CI local)
Rodar a suíte do CI localmente antes do push (build + ctest + lint + scan). **Ferramentas:** `scripts/preci.sh`. Evita push quebrado; antecipável assim que o CI (F8) estabiliza.
