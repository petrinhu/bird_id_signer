# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Projeto

GUI desktop em **C++/GTK** para assinar documentos com o certificado digital **Bird-ID** (VaultID). Suporta **PDFs** (PDFSignature/PAdES) e **qualquer arquivo** (CMS-attached, CMS-detached — imagens, DOCX, ZIP, etc.). Integra com dois serviços:
- **Bird-ID Cloud API** (`https://api.birdid.com.br/v0`) — autenticação OAuth2 e assinatura de hash
- **CESS (servidor local)** (`http://cess.local` ou `https://cess.lab.vaultid.com.br`) — preparação do documento, junção da assinatura e validação

O fluxo completo é: autenticar usuário → preparar documento no CESS (gera hash) → enviar hash à Cloud API Bird-ID para assinatura criptográfica → juntar assinatura ao documento no CESS → baixar documento assinado.

## Stack

- **Linguagem:** C++23 (`CMAKE_CXX_STANDARD 23` + `CMAKE_CXX_STANDARD_REQUIRED ON`; `std::expected` nativo — GCC 13+/Clang 16+)
- **GUI:** GTK 4 via **gtkmm-4.0** + **libadwaita-1**
- **HTTP:** libcurl
- **JSON:** nlohmann/json
- **Secrets:** libsecret (GNOME Keyring)
- **Build:** CMake 3.20+ (`FetchContent` e PkgConfig, AD-02)
- **Licença:** AGPL-3.0-or-later (AD-07). **Distribuição:** RPM, DEB e PKGBUILD (AD-08).

## Docs

- [`docs/claude/referencia_apis.md`](docs/claude/referencia_apis.md): referência das APIs Bird-ID Cloud e CESS, fluxo de assinatura passo a passo, tipos de documento do CESS e endereços de rede. Ler antes de mexer no cliente HTTP ou no fluxo de assinatura.
- `docs/vaultid-referencia-completa.md`, `docs/vaultid-codigos-retorno.md` e `docs/vaultid-homologacao-pedido.md`: doc oficial VaultID conferida (101/101 páginas), códigos de retorno e pedido de homologação.

## Leis do projeto

Leia [`GODS_LAWS.md`](GODS_LAWS.md) antes de agir. `L-NN` sem prefixo é lei global. A fonte canônica dos ADRs é o header do `TODO.md`.

| Lei | Gatilho: dispara quando você vai... |
|---|---|
| [AD-01](GODS_LAWS.md#ad-01) | criar arquivo, tipo ou include que cruze camadas |
| [AD-02](GODS_LAWS.md#ad-02) | acrescentar ou atualizar dependência, ou mexer no CMake |
| [AD-03](GODS_LAWS.md#ad-03) | criar thread, cancelamento ou timeout |
| [AD-04](GODS_LAWS.md#ad-04) | mexer no fluxo de etapas, em compensação ou em retry |
| [AD-05](GODS_LAWS.md#ad-05) | tocar segredo, token, OTP, TLS, log ou caminho de config |
| [AD-06](GODS_LAWS.md#ad-06) | mexer no login OAuth |
| [AD-07](GODS_LAWS.md#ad-07) | criar arquivo-fonte, ou mexer em licença |
| [AD-08](GODS_LAWS.md#ad-08) | empacotar ou distribuir |
| [AD-09](GODS_LAWS.md#ad-09) | mexer na tela de assinatura ou no visualizador |
| [AD-10](GODS_LAWS.md#ad-10) | escolher política, tipo de assinatura, rubrica ou carimbo de tempo |

## Pendências

A tabela de pendências e planejamento do projeto está em `TODO.md` na raiz (ordenada por execução, coluna Onda marca passos paralelizáveis).
