# Auditorias do Projeto — Assinador Digital Bird-ID

> Auditorias aplicáveis a este projeto (stack: **C++23/CMake + rede/cliente HTTP + gtkmm/UI + cripto/ICP-Brasil**). Cada uma vira um item `AUD-*` em `TODO.md`, nas ondas finais (*downstream* de código **e** teste — pré-requisito = os `TST-*` + a implementação). O **dossiê consolidado** é o gate go/no-go do Release 1.0 (`AUD6`/`internal-auditor`). Os capítulos `AUD1`-`AUD6` da tabela mapeiam aos temas abaixo. Manual derivado do catálogo da skill `tab_pendencias`.

## AUD-DISC — Descoberta e Modelagem
Mapear superfície, ativos, modelo de ameaça (DFD, trust boundaries, STRIDE). **Ferramentas:** OWASP Threat Dragon, C4/DFD. **Status:** **= `S8`** (threat model, ✅).

## AUD-ARCH — Arquitetura e Camadas
4+1 camadas sem ciclo, SOLID, DRY (ADR-001). **Ferramentas:** clang-tidy, revisão de camadas. **Status:** **= `AUD5`**.

## AUD-SEC — Segurança
Memory safety, secrets, binário, criptografia, LGPD/privacidade (ADR-006). **Ferramentas:** SAST (semgrep/CodeQL/cppcheck), gitleaks, trivy, DAST. **Status:** **= `AUD1`** (AppSec).

## AUD-API — API e Contratos
Contratos das APIs **consumidas** (Bird-ID Cloud + CESS): status codes, auth (Basic/Bearer/VCSchema), anomalia 201 do GET, aderência ao contrato documentado. **Ferramentas:** OpenAPI/Spectral, schemathesis, captura de tráfego. **Item:** `AUD-API` (novo).

## AUD-UI — UI/UX e Acessibilidade
Contraste, navegação por teclado, leitor de tela (Orca), WCAG 2.2 AA. **Ferramentas:** revisão manual de acessibilidade gtkmm/libadwaita. **Status:** **= `AUD4`**.

## AUD-QUALITY — Qualidade de Código
God classes, complexidade, dead code, duplicação. **Ferramentas:** clang-tidy, lizard, SonarQube. **Status:** **= `AUD3`** (parcial — qualidade/testes).

## AUD-COV — Cobertura de Testes
Cobertura **significativa** (não-vaidade) nos módulos críticos. **Ferramentas:** lcov/gcov, llvm-cov. **Item:** `AUD-COV` (novo; insumo de `AUD3`/`AUD6`).

## AUD-DEPS — Dependências e Acoplamento
Grafo de deps, ciclos entre camadas, licenças (complementa o SBOM de S6). **Ferramentas:** revisão do grafo, license-checker. **Item:** `AUD-DEPS` (novo).

## AUD-LANG — Idiomas Modernos da Linguagem
Aderência aos idioms C++23 (tipos, concorrência, RAII, `std::expected`). **Ferramentas:** clang-tidy `modernize` + `cppcoreguidelines`. **Item:** `AUD-LANG` (novo; reusa a config de TST-T2).

## AUD-FRAMEWORK — Framework Específico (gtkmm)
Padrões gtkmm/libadwaita: signals/slots, model/view, lifecycle de widgets, threading (`Glib::Dispatcher`, ADR-004), i18n. **Ferramentas:** revisão de padrões do framework. **Item:** `AUD-FRAMEWORK` (novo).

## AUD-REPORT — Relatório Final de Auditoria
Dossiê consolidado: score, sumário de achados (CRÍTICO/IMPORTANTE/COSMÉTICO), remediação, índice mestre, parecer go/no-go. **Ferramentas:** consolidação manual. **Status:** **= `AUD6`** (`internal-auditor`).
