# GODS_LAWS.md: assinador_digital

> Ordens do líder para este projeto. Cada lei tem um gatilho, conferido no momento da ação.

## Protocolo de uso

1. Antes de agir, confira o índice de gatilhos do `CLAUDE.md` deste projeto; se um gatilho casa, leia a lei inteira antes do primeiro comando.
2. Siga o protocolo de uso do `~/.claude/GODS_LAWS.md`. No que este arquivo silencia, vale a lei global; `L-NN` sem prefixo é lei global e `AD-NN` é lei daqui.
3. As leis AD-01 a AD-10 resumem os ADRs, decisões aprovadas pelo líder supremo (petrus) via AskUserQuestion. A fonte canônica detalhada é o bloco de ADRs no header do `TODO.md` (hub-and-spoke): não duplique os ADRs fora dele.

---

## AD-01

**Data:** regra permanente. ADR-001 (Camadas).

Use 4 camadas e um vocabulário neutro: Front (`src/ui/`), Mid (`src/app/`), Back (`src/core/`), Foundation (`src/platform/`) e **Shared (`src/shared/`)**, camada neutra acessível por todos os layers sem ciclo de dependência (vocabulary types como `SecureString`). Ponha os modelos de domínio no **Back**, sem plataforma; o orquestrador no **Mid**, sem gtkmm (progresso via callback → `Glib::Dispatcher`); e na Foundation só mecanismo (adapters libcurl/libsecret, `Redactor`).

## AD-02

**Data:** regra permanente. ADR-002 (Deps), ADR-003 (JSON), ADR-007 (Stack C++23) e ADR-009 (UI toolkit).

- Gerencie as dependências com CMake `FetchContent`, **pinado por commit SHA** ou `URL_HASH` e nunca por tag mutável, mais PkgConfig: gtkmm/libadwaita/libcurl/libsecret de sistema; nlohmann/json e gtest via `FetchContent`.
- Use nlohmann/json para JSON.
- Use C++23, com `std::expected` nativo.
- Use gtkmm-4.0 + libadwaita-1 como toolkit de UI.

## AD-03

**Data:** regra permanente. ADR-004 (Threading).

Use `std::thread` + `Glib::Dispatcher`, com cancelamento cooperativo via `std::stop_source`/`std::stop_token` propagado ao `CURLOPT_XFERINFOFUNCTION`, e timeouts de connect e read.

## AD-04

**Data:** regra permanente. ADR-005 (FlowState + SAGA).

Modele o fluxo como Pipeline + `enum class FlowState` + SAGA, com `std::expected<void, StepError>` por etapa (C++23) e inventário explícito de compensações. Faça retry só em GET idempotente.

## AD-05

**Data:** regra permanente. ADR-006 (Segurança, revisado).

- Guarde `client_secret` **e** `access_token` de sessão no keyring (libsecret), com `expires_at`, revoke no logout e apagamento na expiração.
- Nunca persista o `otp`.
- Use `SecureString` com `explicit_bzero` (**nunca `std::fill`**) + `mlock` + `prctl(PR_SET_DUMPABLE,0)`.
- Mantenha TLS `VERIFYPEER=1`/`VERIFYHOST=2` **sempre**, sem toggle, com `CAINFO` configurável e TLS 1.2 no mínimo.
- Faça o `ILogger` ser o único caminho de log, com `Redactor::sanitize()`, e proíba `CURLOPT_VERBOSE` em release.
- Guarde config e estado em **XDG**, nunca em caminho relativo ao repo.

## AD-06

**Data:** regra permanente. ADR-008 (Escopo OAuth).

Use `scope=signature_session` (reutilizável) no fluxo desktop, o que torna as etapas 7-8 reentráveis.

## AD-07

**Data:** regra permanente. ADR-010 (Licença).

Licencie sob AGPL-3.0-or-later (copyleft de rede): cabeçalho `SPDX-License-Identifier: AGPL-3.0-or-later` nos fontes e `LICENSE` na raiz.

## AD-08

**Data:** regra permanente. ADR-011 (Distribuição).

Distribua em pacotes nativos RPM (Fedora), DEB (Ubuntu) e PKGBUILD (Manjaro/Arch).

## AD-09

**Data:** 2026-06-12, aprovado pelo líder supremo. ADR-012 (Visualizador PDF embutido).

Faça a tela de assinatura em Layout B (viewer em cima, form embaixo), com zoom: `poppler-glib` (lib de sistema via PkgConfig, padrão do Evince) + render `cairo` em `GtkDrawingArea`, com zoom, navegação e overlay de rubrica arrastável. Arquivo não-PDF fica sem viewer (fallback).

## AD-10

**Data:** 2026-06-12, aprovado pelo líder supremo. ADR-013 (Política de assinatura e UX sem jargão).

Use a política fixa **PAdES AD-RB** (Referência Básica, OID `2.16.76.1.7.1.11.1`), calibrada por análise de doc médico real do usuário (SOLUTI/Lacuna, sem ACT), e não a exponha na UI. Escolha o tipo automaticamente pela extensão (PDF→PAdES, demais→CMS-attached; CMS-detached em "Avançado"). Use como rubrica o padrão do Bird-ID, center-bottom, arrastável. A data/hora vai no conteúdo assinado pelo Bird-ID, mas **não** é carimbo de tempo de ACT.
