<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Threat Model — Assinador Digital Bird-ID

Modelagem de ameaças (STRIDE) do fluxo de assinatura digital com certificado Bird-ID
(VaultID / ICP-Brasil). Cobre o **Data Flow Diagram (DFD)**, os **trust boundaries**, a
análise **STRIDE por componente**, e a rastreabilidade de cada controle ao **ADR-006** e às
tasks de segurança **S1–S7**.

---

## 1. Metadados

| Campo | Valor |
| :--- | :--- |
| **Documento** | Threat Model — Assinador Digital Bird-ID |
| **Task** | S8 (W1, Grupo Segurança, prioridade **Alta**) |
| **Versão** | 1.0 |
| **Data** | 2026-06-12 |
| **Autor** | `security-engineer` (AppSec) |
| **Referência principal** | **ADR-006 (Segurança, REVISADO)** — fonte canônica em `TODO.md` (header de ADRs) |
| **Frameworks** | STRIDE (por componente / trust boundary) + DFD; classificação de risco Alta/Média/Baixa |
| **Gate de revisão** | S8 é **pré-requisito de T1** (testes de integração em homologação) e do **release**. `security-review` roda antes de T1. Ver §7. |
| **Escopo** | Aplicação cliente desktop (Linux). **Fora de escopo:** segurança interna do Bird-ID Cloud e do CESS (sistemas de terceiros), validação criptográfica oficial ITI. |

### Convenção de severidade

| Marcador | Significado |
| :--- | :--- |
| 🔴 **ALTA** | Exploração viável + impacto alto (vazamento de secret/PII, comprometimento de assinatura, MITM). Mitigação obrigatória antes do release. |
| 🟡 **MÉDIA** | Exploração condicionada (requer pré-condição) ou impacto moderado. Mitigação recomendada; risco residual rastreado. |
| 🟢 **BAIXA** | Exploração difícil ou impacto baixo. Defense-in-depth; aceitável como residual com monitoramento. |

### Assets protegidos

| Asset | Sensibilidade | Onde vive |
| :--- | :--- | :--- |
| `client_secret` (credencial da aplicação) | **Crítico** — concede emissão de tokens | Keyring (D1) |
| `access_token` (Bearer OAuth2, `signature_session`) | **Crítico** — autoriza assinar em nome do titular | Keyring (D1), RAM |
| `otp` (one-time password Bird-ID) | **Crítico, efêmero** — janela curta, nunca persiste | RAM (transitório) |
| CPF/CNPJ do titular | **Alto (PII)** — LGPD | RAM, transitório em D1/D3 |
| `prepared_hash` (hash do documento) | **Alto** — integridade do que é assinado | RAM, trânsito |
| `raw_signature` (assinatura base64) | **Alto** — produto criptográfico | RAM, trânsito |
| Conteúdo do documento (contrato, doc médico) | **Alto (PII potencial)** | Filesystem (D2) |
| Documento assinado | **Alto** — valor jurídico/probatório | Filesystem (D2) |

### Atores (adversários modelados)

| Ator | Capacidade | Modelado? |
| :--- | :--- | :--- |
| **Atacante de rede** (MITM passivo/ativo na LAN ou no caminho até a internet) | Intercepta/altera tráfego HTTP(S), tenta downgrade TLS | ✅ Sim (foco Spoofing/Tampering) |
| **Processo local não-privilegiado** (outro app do mesmo usuário) | Lê `/proc/<pid>`, core dumps, arquivos do usuário, barra D-Bus | ✅ Sim (foco Information Disclosure / EoP) |
| **Operador descuidado** (o próprio usuário / suporte com acesso ao log) | Lê logs, screenshots, cola payloads | ✅ Sim (foco Information Disclosure via observabilidade) |
| **Serviço comprometido / malicioso** (CESS ou Bird-ID respondendo payload hostil) | Resposta JSON adulterada, path-traversal no `result`, campos injetados | ✅ Sim (foco EoP / Tampering) |
| **Malware com root no host / atacante com acesso físico** | Controle total do SO | ❌ Não (risco residual aceito — §6) |

---

## 2. DFD Nível 0 (visão macro)

```mermaid
flowchart LR
    U([👤 Usuário<br/>CPF + OTP])
    APP[🖥️ App Desktop<br/>Assinador Bird-ID<br/>C++23 / GTK4]
    BIRD[(☁️ Bird-ID Cloud API<br/>api.birdid.com.br)]
    CESS[(🏢 CESS Local<br/>cess.local)]

    U -->|credenciais, arquivo| APP
    APP -->|OAuth2 + assinar hash<br/>HTTPS| BIRD
    APP -->|preparar / juntar / baixar<br/>HTTP ou HTTPS| CESS
    APP -->|documento assinado| U
```

**Leitura:** o App é o **único componente sob nosso controle**. Bird-ID Cloud e CESS são
sistemas externos (trust boundary de organização). O App orquestra os dois e nunca confia
integralmente em nenhum (defense in depth).

---

## 3. DFD Nível 1 com Trust Boundaries

Processos (P), datastores (D) e entidades externas (E) com as 4 camadas do app e as fronteiras
de confiança. As fronteiras tracejadas marcam onde o dado **cruza um limite de confiança** —
todo cruzamento é um ponto de ameaça.

```mermaid
flowchart TB
    subgraph TB_USER["🔒 Trust Boundary: Processo do Usuário (mesmo PID)"]
        direction TB
        P1["P1 · UI<br/>(Front · src/ui/<br/>GTK4 / libadwaita)"]
        P2["P2 · Orquestrador I1<br/>(Mid · src/app/<br/>SAGA / FlowState)"]
        P3["P3 · HTTP Client<br/>(Foundation · src/platform/<br/>libcurl wrapper)"]
        P4["P4 · Secret Store Adapter<br/>(Foundation · src/platform/<br/>libsecret)"]
        LOG["F5 · ILogger + Redactor<br/>(único caminho de saída)"]
        P1 <-->|"progresso / comandos"| P2
        P2 -->|"requests"| P3
        P2 <-->|"gravar/ler secrets"| P4
        P1 -.->|"sanitizado"| LOG
        P2 -.->|"sanitizado"| LOG
        P3 -.->|"sanitizado"| LOG
    end

    subgraph TB_KEYRING["🔒 Trust Boundary: Keyring (D-Bus)"]
        D1["D1 · GNOME Keyring<br/>(client_secret, access_token<br/>+ expires_at)"]
    end

    subgraph TB_FS["🔒 Trust Boundary: Filesystem (perms do usuário)"]
        D2["D2 · Documentos<br/>(arquivo a assinar /<br/>documento assinado)"]
        D3["D3 · XDG Config/State<br/>(~/.config, ~/.local/state<br/>config NÃO-secreta + log)"]
    end

    E1([👤 E1 · Usuário<br/>CPF, OTP via teclado])
    LOGSINK[/"📄 Log file<br/>$XDG_STATE_HOME"/]

    subgraph TB_NET_BIRD["🌐 Trust Boundary: Internet / Org Bird-ID"]
        E2[(E2 · Bird-ID Cloud API<br/>HTTPS · TLS 1.2+)]
    end

    subgraph TB_NET_CESS["🌐 Trust Boundary: Rede local / Org CESS"]
        E3[(E3 · CESS<br/>HTTP loopback ou HTTPS)]
    end

    E1 ==>|"① CPF, OTP"| P1
    P4 <==>|"② client_secret,<br/>access_token"| D1
    P3 ==>|"③ OAuth2 req<br/>(client_secret, CPF,<br/>OTP, access_token)"| E2
    E2 ==>|"④ access_token,<br/>raw_signature"| P3
    P3 ==>|"⑤ upload, GET hash,<br/>POST raw_signature"| E3
    E3 ==>|"⑥ tcn, prepared_hash,<br/>doc assinado"| P3
    P2 ==>|"⑦ ler doc a assinar"| D2
    P2 ==>|"⑧ escrever doc assinado"| D2
    P2 <-->|"⑨ config não-secreta"| D3
    LOG --> LOGSINK
```

### Fluxos críticos numerados (mapeados ao fluxo de 9 etapas)

| # | Fluxo | Etapas do protocolo | Dados em trânsito | Cruza boundary? |
| :--- | :--- | :--- | :--- | :--- |
| ① | E1 → P1 | login | CPF, **OTP** | usuário → processo |
| ② | P4 ↔ D1 | persistência sessão | `client_secret`, `access_token`, `expires_at` | processo → **keyring** |
| ③ | P3 → E2 | 1 (discovery), 2 (`pwd_authorize`), 7 (`signature`) | `client_secret`, CPF, OTP, `access_token`, `prepared_hash` | processo → **internet** |
| ④ | E2 → P3 | 2, 3 (cert discovery), 7 | `access_token`, PEM, `raw_signature` | **internet** → processo |
| ⑤ | P3 → E3 | 4 (criar TCN), 5 (upload), 8 (join) | arquivo, TCN, `raw_signature`, PEM | processo → **rede CESS** |
| ⑥ | E3 → P3 | 6 (`prepared_hash`), 9 (download) | `prepared_hash`, bytes do doc assinado, `result` URL | **rede CESS** → processo |
| ⑦ | P2 → D2 (read) | 5 (upload origem) | conteúdo do documento (PII) | **filesystem** → processo |
| ⑧ | P2 → D2 (write) | 9 (download destino) | documento assinado | processo → **filesystem** |
| ⑨ | P2 ↔ D3 | config | URLs, ambiente, flags (NÃO secret) | processo → **filesystem** |

> **Invariante de observabilidade (ADR-006):** todo log passa por `F5 · ILogger` com
> `Redactor::sanitize()`. Nenhum componente escreve em disco/stdout fora desse caminho. O log
> é o **único sink** — fechar esse caminho fecha a maior superfície de vazamento.

---

## 4. Análise STRIDE por trust boundary / fluxo

### 4.1 — Spoofing (falsificação de identidade)

| TB / Fluxo | Ameaça | Componente | Descrição | Mitigação | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 🌐 Internet (③④) | **🔴 ALTA** — MITM falsifica `api.birdid.com.br` | P3 → E2 | Atacante no caminho apresenta cert forjado/CA comprometida e captura `client_secret`+OTP, ou injeta `raw_signature` falsa. | TLS `VERIFYPEER=1`+`VERIFYHOST=2` **sempre, sem toggle** (ADR-006, F2); **public-key pinning** `CURLOPT_PINNEDPUBLICKEY` para `api.birdid.com.br` (**S2**) com rotação documentada; TLS 1.2 mín. (sem downgrade SSL/1.0/1.1). | ⏳ ADR-006+S2 |
| 🌐 Rede CESS (⑤⑥) | **🔴 ALTA** — MITM falsifica o CESS | P3 → E3 | Em homologação (`cess.lab.vaultid.com.br`) ou on-prem com HTTPS, cert forjado captura `access_token`/`raw_signature`. Em `http://cess.local` **fora de loopback**, tráfego em claro. | TLS hardened com `CAINFO` configurável p/ CA interna do CESS homolog (ADR-006, F2); **HTTP só permitido em loopback**; fora de loopback exige **opt-in explícito + `AdwBanner` de aviso persistente** (ADR-006, G3); avaliar **mTLS no CESS** (S2). | ⏳ ADR-006+S2+G3 |
| 🔒 Usuário (①) | **🟡 MÉDIA** — phishing/UI spoofing capta OTP | E1 → P1 | App falso ou overlay imita a janela e captura CPF/OTP. | Distribuição por pacote nativo assinado (RPM/DEB/PKGBUILD, ADR-011); `AdwAboutWindow` com identidade/licença (G10); fora do controle do app contra malware local (residual §6). | ⏳ J2/G10 |
| 🔒 Keyring (②) | **🟢 BAIXA** — app impostor lê secrets do keyring | P4 ↔ D1 | Outro app do mesmo usuário consulta a mesma collection libsecret. | Schema/label próprio por atributo de aplicação no libsecret (F6); isolamento real depende do keyring/SO (residual §6). | ⏳ F6 |

### 4.2 — Tampering (adulteração)

| TB / Fluxo | Ameaça | Componente | Descrição | Mitigação | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 🌐 Rede (③⑤⑥) | **🔴 ALTA** — `prepared_hash` alterado em trânsito | P3 ↔ E2/E3 | Atacante troca o hash entre CESS (etapa 6) e Bird-ID (etapa 7): assina-se documento diferente do que o usuário viu. | TLS hardened + pinning (S2) garante integridade do canal; **validar `prepared_checksum`** retornado pelo CESS (C3); `signature_format=CMS` + verificação opcional em C7. | ⏳ S2+C3+C7 |
| 🌐 Rede (⑥) | **🟡 MÉDIA** — bytes do documento assinado corrompidos | E3 → P3 | Download (etapa 9) corrompido/adulterado em trânsito. | TLS; checksum de transação do CESS (`checksum`/`prepared_checksum`); validação de sanidade C7 (não substitui ITI). | ⏳ C3+C7 |
| 🔒 Filesystem (⑦⑧) | **🟡 MÉDIA** — arquivo a assinar/assinado adulterado em D2 | P2 ↔ D2 | Processo local altera o arquivo entre seleção e upload, ou o assinado após gravação. | Permissões do usuário; assinatura cobre o conteúdo no momento do upload (TOCTOU minimizado: ler→hashear→assinar em janela curta); fora do controle contra root local (§6). | ⏳ C2/C6 |
| 🔒 Filesystem (⑨) | **🟡 MÉDIA** — config adulterada em D3 (CESS URL trocada) | P2 ↔ D3 | Atacante reescreve `~/.config/.../config` apontando CESS para host hostil (redireção). | Config **não-secreta** em XDG com perms do usuário; URL fora de loopback exige opt-in+banner (G3); pinning protege Bird-ID independente da config (S2); **validação de entrada da config** (S5). | ⏳ G3+S2+S5 |
| 🔒 Processo (interno) | **🟢 BAIXA** — adulteração de `access_token` lido do keyring | P4 → P2 | Token corrompido/expirado reutilizado. | Checagem de `expires_at` ao reusar (G8/F6); **fail-secure**: token inválido → re-autenticar, não prosseguir (ADR-006). | ⏳ F6+G8 |

### 4.3 — Repudiation (repúdio)

| TB / Fluxo | Ameaça | Componente | Descrição | Mitigação | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| App (todas) | **🟡 MÉDIA** — usuário nega ter assinado / falta de trilha local | P2 → LOG | Sem registro de qual TCN/documento/timestamp foi assinado, não há trilha para diagnóstico ou disputa do lado cliente. | `ILogger` registra eventos de fluxo (TCN, tipo, status, checksum, timestamp) **sem secrets** (Redactor, F5); tela de resultado com checksum (G7). **Nota:** não-repúdio jurídico **forte** vem da própria assinatura ICP-Brasil + **carimbo de tempo (TSA)** — depende de **S7** (decidir AD_RB vs AD_RT/AD_RA+TSA). | ⏳ F5+G7 / **S7** |
| App | **🟢 BAIXA** — log adulterado/apagado localmente | LOG → D3 | Usuário/processo edita o log em `$XDG_STATE_HOME`. | Log é diagnóstico do cliente, **não** é fonte de não-repúdio legal (essa é a assinatura+TSA). Trilha probatória oficial é externa (ITI/TSA). Aceito como residual (§6). | ✅ por design |

> **Ponto de atenção (S7):** a política de assinatura padrão **AD_RB** (referência básica) **não
> inclui carimbo de tempo TSA**. Para não-repúdio robusto (prova de *quando* assinou),
> **AD_RT** (com TSA) ou **AD_RA** é recomendável. Decisão pendente com o líder supremo (S7,
> W16). Esta é a principal lacuna de *Repudiation* — ver §8.

### 4.4 — Information Disclosure (vazamento de informação)

| TB / Fluxo | Ameaça | Componente | Descrição | Mitigação | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| App → LOG | **🔴 ALTA** — OTP/`access_token`/`client_secret`/`raw_signature` no log | P3 → LOG | Logar request/response cru vaza credenciais e a assinatura. | **`Redactor::sanitize()`** no único sink (F5) cobrindo `{access_token, Authorization/Bearer, client_secret, otp, password, raw_signature, CPF/CNPJ mascarado, VCSchema*, code/code_verifier, JWT, PEM}` (ADR-006). | ⏳ ADR-006+F5 |
| App → LOG | **🔴 ALTA** — `CURLOPT_VERBOSE` vaza headers `Authorization` | P3 | Verbose do libcurl imprime headers/handshake com Bearer token em stderr. | **Proibir `CURLOPT_VERBOSE` em release** (ADR-006, F2/F5); checado em S4 (build) e revisão. | ⏳ ADR-006+F2 |
| 🔒 Processo (RAM) | **🔴 ALTA** — core dump / `/proc/<pid>/mem` com secrets em RAM | P2/P3/P4 | Crash gera core dump com OTP/token/secret; processo irmão lê memória. | **`SecureString`/`SecureBuffer`** (**S1**) com `explicit_bzero` (**NUNCA `std::fill`** — CWE-14), `mlock` (no-swap), `prctl(PR_SET_DUMPABLE,0)` (sem core dump / `ptrace`) (ADR-006). | ⏳ ADR-006+S1 |
| 🔒 Filesystem | **🟡 MÉDIA** — CPF/secret persistido em disco | P2/P4 → D2/D3 | Secret gravado em arquivo de config/estado, ou no repo git público + pasta sync IDrive. | Secrets **só no keyring** (D1), nunca em arquivo; **degradação segura**: sem keyring → **recusa**, não cai para arquivo (ADR-006, F6); config/estado em XDG **nunca relativo ao repo** (ADR-006); OTP nunca persiste. | ⏳ ADR-006+F6 |
| 🔒 Repo / VCS | **🟡 MÉDIA** — secret commitado acidentalmente | dev | `client_secret`/token hardcoded vaza no repo público. | **`gitleaks`** em pre-commit + CI bloqueando merge, baseline do histórico, allowlist p/ payloads-exemplo do `CLAUDE.md` (**S3**). | ⏳ S3 |
| App → cliente | **🟡 MÉDIA** — mensagem de erro vaza detalhe sensível | P1 ← P2 | Erro do gateway exibe corpo bruto da resposta (com token/headers) na UI. | `StepError` mapeia erro para mensagem acionável **sem** dado sensível (F2b); detalhe completo só no log sanitizado (F5). | ⏳ F2b+F5 |

### 4.5 — Denial of Service (negação de serviço)

| TB / Fluxo | Ameaça | Componente | Descrição | Mitigação | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 🌐 Rede CESS (⑤⑥) | **🟡 MÉDIA** — CESS local offline trava o fluxo | P3 → E3 | CESS indisponível: app pendura sem feedback. | Timeouts `CONNECTTIMEOUT`/`TIMEOUT` (ADR-004, F2); classificação `StepError {rede-indisponível}` + **mensagem acionável** quando CESS offline (F2b); **cancelamento cooperativo** via `stop_token` + botão Cancelar (G6). | ⏳ F2+F2b+G6 |
| 🌐 Internet (③) | **🟢 BAIXA** — rate-limit do Bird-ID | P3 → E2 | Bird-ID limita requisições; app trata como erro permanente errado. | `StepError {transiente}` + **retry só em GET idempotente** com backoff exponencial+jitter (ADR-005, F2b); `pwd_authorize`/`signature` **não** são retried automaticamente (efeito colateral). | ⏳ F2b |
| 🔒 Filesystem / App | **🟡 MÉDIA** — upload de arquivo gigante (OOM/exaustão) | P2 → D2 → P3 | Usuário seleciona arquivo enorme; leitura em memória esgota RAM ou trava UI. | **Teto de tamanho de upload** na borda (**S5**, C2); leitura/streaming controlado; trabalho de I/O fora do main thread (ADR-004). | ⏳ S5+C2 |
| App | **🟢 BAIXA** — JSON gigante/aninhado do serviço (parser DoS) | P3 → P2 | Resposta do CESS com JSON patológico consome CPU/RAM no parse. | **Parse JSON defensivo** com limites (try/catch, valida tipo/tamanho, fail-secure) (**S5**, F3). | ⏳ S5+F3 |

### 4.6 — Elevation of Privilege (elevação de privilégio)

| TB / Fluxo | Ameaça | Componente | Descrição | Mitigação | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 🌐 Rede CESS → FS (⑥⑧) | **🔴 ALTA** — path traversal no download (CWE-22) | E3 → P2 → D2 | CESS (comprometido/malicioso) retorna `original_file_name`/`result` com `../../` e o app grava fora do destino, sobrescrevendo arquivo arbitrário do usuário. | **Anti path-traversal** (**S5**, C6): `basename` + sanitização + `realpath` **contido no diretório destino**; rejeitar componentes `..`/absolutos; nunca usar nome do servidor sem normalizar. | ⏳ S5+C6 |
| App (parse) | **🔴 ALTA** — JSON malicioso do CESS/Bird-ID | E2/E3 → P3 → P2 | Resposta hostil força tipo inesperado, campo ausente, ou valor que dispara comportamento não previsto (ex.: `status` fora de domínio, `result` URL hostil). | **Parse JSON defensivo / fail-secure** (**S5**, F3): valida presença, tipo, tamanho, domínio de enum; campo inesperado → erro, **não** prossegue. Tolerar família 2xx mas validar corpo (F2/C3). | ⏳ S5+F3 |
| App (injeção) | **🟡 MÉDIA** — injeção via campo `alias`/metadados do certificado | E2 → P2 → (UI/CESS) | `certificate_alias`/CN/DN do certificado (ex.: `"CERT TESTE:CPF"`) refletido em request ao CESS ou na UI sem tratamento. | Tratar metadados de cert como **dado não-confiável**: validar/escapar antes de reusar; UI via gtkmm (sem HTML injection); JSON serializado por lib (nlohmann/json — sem concatenação de string). | ⏳ F3+G5 |
| 🔒 Processo / SO | **🟢 BAIXA** — app exige/roda com privilégio excessivo | processo | App pediria root/capabilities desnecessárias. | **Least privilege**: app roda como usuário comum, sem setuid, sem capabilities; só acessa keyring (D-Bus), rede e arquivos do usuário. | ✅ por design |
| App (deps) | **🟡 MÉDIA** — dependência vulnerável (RCE via libcurl/parser) | toda a stack | CVE crítico em dependência transitiva permite EoP. | **Supply chain** (**S6**): `FetchContent` por **commit SHA**/`URL_HASH` (não tag mutável); **SCA** no CI (Trivy/Grype/OSV) bloqueando CVE crítico/alto; **SBOM** (Syft→CycloneDX) no release; **hardening flags** (S4) mitigam exploração de memória. | ⏳ S6+S4 |

---

## 5. Controles: implementados vs. pendentes (rastreabilidade)

Cada controle do ADR-006 e das tasks S1–S7, com a camada/arquivo onde vive. Status reflete o
`TODO.md` (todos os itens ainda ⏳ Pendente — projeto em fase de fundação).

| Controle | Origem | Onda | Camada / arquivo previsto | Mitiga (STRIDE) | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SecureString`/`SecureBuffer` (`explicit_bzero`, `mlock`, `PR_SET_DUMPABLE`) | ADR-006 / **S1** | W2 | Foundation · `src/platform/secure_string.*` | Info Disclosure (RAM/core) | ⏳ |
| Public-key pinning `api.birdid.com.br` + rotação | **S2** | W3 | Foundation · `src/platform/http_client.*` (`CURLOPT_PINNEDPUBLICKEY`) | Spoofing, Tampering (canal) | ⏳ |
| `gitleaks` pre-commit + CI + baseline + allowlist | **S3** | W2 | `.pre-commit-config.yaml`, CI (F8) | Info Disclosure (VCS) | ⏳ |
| Hardening flags (`_FORTIFY_SOURCE=3`, stack-protector, RELRO, PIE, CET) + ASAN/UBSan | **S4** | W2 | `CMakeLists.txt` (release/test targets) | EoP (memória), Info Disclosure | ⏳ |
| Validação de entrada: anti path-traversal (CWE-22), parse JSON defensivo, teto de upload | **S5** | W12 | Mid/Foundation · `src/app/`, `src/platform/`, C2/C6 | EoP, DoS, Tampering | ⏳ |
| Supply chain: FetchContent por SHA, SCA, SBOM | ADR-002 / **S6** | W2 | `CMakeLists.txt`, CI (F8), release | EoP (deps) | ⏳ |
| Conformidade ICP-Brasil + **decisão política TSA (AD_RB vs AD_RT/AD_RA)** | **S7** | W16 | C1 (`policy`), docs (G7/D1) | **Repudiation** (não-repúdio temporal) | 🎨 Pendente design |
| Secrets só no keyring (`client_secret`+`access_token`, `expires_at`, revoke logout, apaga na expiração) | ADR-006 | W3 | Foundation · `src/platform/secret_store_libsecret.*` (F6) | Info Disclosure, Tampering | ⏳ |
| OTP nunca persiste | ADR-006 | W4 | Mid/Front (A2/G2), `SecureString` | Info Disclosure | ⏳ |
| TLS `VERIFYPEER=1`+`VERIFYHOST=2` sempre (sem toggle), `CAINFO`, TLS 1.2 mín. | ADR-006 | W2 | Foundation · `src/platform/http_client.*` (F2) | Spoofing, Tampering | ⏳ |
| HTTP só em loopback; fora de loopback = opt-in + `AdwBanner` | ADR-006 | W4 | Front · `src/ui/` (G3) + F2 | Spoofing, Tampering | ⏳ |
| `ILogger` único sink + `Redactor::sanitize()` (lista de campos) | ADR-006 | W2 | Foundation · `src/platform/logger.*` + `redactor.*` (F5) | Info Disclosure | ⏳ |
| Proibir `CURLOPT_VERBOSE` em release | ADR-006 | W2 | F2/F5 + revisão | Info Disclosure | ⏳ |
| Config/estado em XDG, **nunca relativo ao repo** | ADR-006 | W1 | `src/platform/` paths (F1) | Info Disclosure | ⏳ |
| Timeouts + cancelamento cooperativo (`stop_token` + `XFERINFOFUNCTION`) | ADR-004 | W2 | Foundation · `src/platform/http_client.*` (F2) | DoS | ⏳ |
| `StepError` {transiente, permanente, rede-indisponível} + retry só GET idempotente | ADR-005 | W3 | Foundation/Mid (F2b, I1) | DoS | ⏳ |
| Fail-secure: token inválido/expirado → re-autenticar, não prosseguir | ADR-006 | W3 | Mid (I1), F6/G8 | Tampering, EoP | ⏳ |
| SAGA com inventário explícito de compensações (revoke condicional, checkpoint idempotente) | ADR-005 | W13 | Mid · `src/app/` (I1) | Tampering (estado), DoS | ⏳ |
| Validação de sanidade da assinatura (não substitui ITI) | — | W14 | C7 | Tampering (detecção) | ⏳ |

**Observação:** nenhum controle está marcado "implementado" — o threat model é produzido **na
fase de fundação (W1)**, antes do código. Esta é a postura correta (*secure by design*): as
ameaças e mitigações estão definidas **antes** da implementação, e cada task S1–S7 carrega seu
controle. O status migra para ✅ conforme as ondas avançam.

---

## 6. Riscos residuais (aceitos / fora de escopo)

| # | Risco residual | Severidade | Justificativa / condição de aceite |
| :--- | :--- | :--- | :--- |
| R1 | **Malware com root / acesso físico ao host** lê RAM, keyring desbloqueado, arquivos. | 🔴 (impacto) mas **fora de escopo** | Nenhum app userspace defende contra root local. `SecureString`+`mlock`+`PR_SET_DUMPABLE` (S1) elevam o custo (sem swap, sem core dump, sem `ptrace` trivial), mas não derrotam root. **Aceito.** Mitigação é do SO (disk encryption, hardening, EDR). |
| R2 | **Keyring desbloqueado por terceiro** na sessão do usuário (máquina destravada e sem supervisão). | 🟡 | Secret no keyring fica acessível se a sessão está aberta. `expires_at` + revoke-no-logout limitam a janela do `access_token`; `client_secret` permanece. **Aceito** — mitigação é higiene de sessão (lock screen). Recomendar `lifetime` conservador. |
| R3 | **Comprometimento do próprio CESS ou Bird-ID** (sistemas de terceiros). | 🟡 | Fora do nosso controle. Defendemos a **borda**: pinning (S2), validação defensiva de resposta (S5), anti path-traversal (S5/C6), fail-secure. Não podemos garantir a integridade interna do serviço. **Aceito** com defense-in-depth na borda. |
| R4 | **Trilha de não-repúdio local é diagnóstica, não probatória.** | 🟢 | O log do app não é prova legal. A prova é a assinatura ICP-Brasil (+ TSA se S7 escolher AD_RT/AD_RA) validada no **Verificador ITI**. **Aceito por design.** |
| R5 | **HTTP em claro para `cess.local` em loopback.** | 🟢 | Tráfego loopback não trafega na rede; risco de sniffing é só de processo local (que, com root, já venceu — R1). Fora de loopback é **bloqueado por padrão** (opt-in+banner, G3). **Aceito** restrito a loopback. |
| R6 | **TOCTOU entre selecionar e assinar o arquivo** (D2 alterado na janela). | 🟢 | Janela curta (ler→hashear→upload). Root local poderia explorar (cai em R1). **Aceito** para adversário não-privilegiado. |
| R7 | **Phishing / UI spoofing** por app malicioso imitando a janela. | 🟡 | Pacote nativo assinado (J2) + identidade no About (G10) ajudam, mas não impedem malware local (R1). **Aceito** — mitigação é confiança na fonte de instalação. |

---

## 7. Gate de revisão (pré-requisito de T1 / release)

**S8 (este documento) é pré-requisito de T1 e do release.** O `security-review` deve rodar
antes de T1 (testes de integração em homologação — `cess.lab.vaultid.com.br` +
`apihom.birdid.com.br`).

### Controles que DEVEM estar implementados **antes de T1**

> Racional: T1 envia credenciais e documentos reais de homologação pela rede. Os controles que
> protegem **secret em memória/VCS**, **integridade do binário** e **cadeia de dependências**
> precisam existir antes de qualquer tráfego com dado sensível.

| Task | Controle | Onda | Bloqueia T1? |
| :--- | :--- | :--- | :--- |
| **S1** | `SecureString`/`SecureBuffer` (sem secret em RAM/core) | W2 | ✅ **Sim** |
| **S3** | `gitleaks` (sem secret no repo) | W2 | ✅ **Sim** |
| **S4** | Hardening flags de build | W2 | ✅ **Sim** |
| **S6** | Supply chain (SHA pin + SCA + SBOM) | W2 | ✅ **Sim** |

### Controles que DEVEM estar implementados **antes do release** (além dos de T1)

| Task | Controle | Onda | Observação |
| :--- | :--- | :--- | :--- |
| **S2** | Public-key pinning `api.birdid.com.br` | W3 | Mitiga MITM 🔴 ALTA em produção. **Recomendação forte:** habilitar antes de T1 também, já que T1 usa rede real. Ver §8. |
| **S5** | Validação de entrada (path-traversal, JSON, teto upload) | W12 | Bloqueia EoP 🔴 ALTA. Obrigatório antes do release; idealmente antes de T1 (T1 exercita download real → C6). |
| **S7** | Decisão política ICP-Brasil (AD_RB vs TSA) | W16 | Decisão do líder supremo. Afeta não-repúdio. Pode ser pós-T1, mas **antes do 1.0**. |

### Checklist de saída do gate S8 → T1

- [ ] S1 implementado e com teste (zeragem comprovada — sem `std::fill`)
- [ ] S3 ativo em pre-commit **e** CI (baseline limpo)
- [ ] S4 flags ativas no target release; ASAN/UBSan no target de teste
- [ ] S6 SCA no CI sem CVE crítico/alto pendente; FetchContent 100% por SHA/`URL_HASH`
- [ ] (recomendado) S2 pinning ativo para `api.birdid.com.br`
- [ ] (recomendado) S5 anti path-traversal em C6 antes de exercitar download real
- [ ] `Redactor::sanitize()` (F5) cobre a lista de campos do ADR-006 e tem teste
- [ ] `CURLOPT_VERBOSE` confirmadamente ausente do build release
- [ ] Threat model (este doc) revisado e versão batendo com o estado dos ADRs

---

## 8. Inconsistências e pontos a endereçar

Itens detectados durante a modelagem que merecem decisão/ajuste. **Nenhum bloqueia a criação
do documento**, mas devem entrar no `TODO.md` / serem decididos pelo líder supremo.

| # | Item | Tipo | Recomendação |
| :--- | :--- | :--- | :--- |
| I-1 | **S2 (pinning) está em W3, depois do gate de T1.** O gate exige S1/S3/S4/S6 (W2), mas T1 (W14) usa **rede real de homologação** — sem pinning, T1 e qualquer execução de produção ficam expostos a MITM 🔴 ALTA até W3 ser concluída. | Sequenciamento | S2 já está em W3 (cedo). **Garantir que S2 seja concluído antes de T1** (é — W3 ≪ W14). Sinalizado como "recomendado antes de T1" no gate (§7). Sem mudança de ordem necessária; apenas reforço de gate. |
| I-2 | **S7 (TSA / política de assinatura) é a principal lacuna de não-repúdio** e está em W16 (depois de T1 em W14). AD_RB **não** carimba tempo. | Decisão pendente | **Decisão do líder supremo** (já marcada 🎨 em S7). Recomendação técnica: **AD_RT** (com TSA) como padrão para valor probatório temporal, especialmente em docs jurídicos/médicos. Não bloqueia T1, mas **deve preceder o 1.0**. |
| I-3 | **S5 (validação de entrada) está em W12**, mas o anti path-traversal protege **C6 (download, W11)** e o parse defensivo protege **todas** as respostas JSON desde C1 (W6). A consolidação em S5 vem tarde em relação à primeira superfície exposta. | Sequenciamento | A mitigação **vive em C6/C2/F3** (que são pré-requisitos de S5). Recomenda-se que C6 já nasça com a sanitização (não esperar S5 para "adicionar depois" — anti-pattern "segurança depois"). S5 então **audita/formaliza**. Reforçar na descrição de C6. |
| I-4 | **Repudiation está sub-coberto** no conjunto S1–S7 fora de S7. O log local é explicitamente não-probatório (correto), e o não-repúdio forte depende inteiramente da assinatura+TSA. | Cobertura | Aceitável **se** S7 escolher política com TSA. Caso AD_RB seja mantido, documentar claramente em G7/D1 que a prova temporal não está embutida (depende de validação ITI no momento certo). |
| I-5 | **mTLS no CESS** é mencionado em S2 como "avaliar", sem decisão. Em homologação/on-prem com HTTPS, mTLS fortaleceria autenticação mútua contra MITM no CESS. | Decisão aberta | Manter como avaliação em S2. Baixa prioridade enquanto CESS for majoritariamente loopback; relevante se on-prem expuser CESS em rede compartilhada. |

> Nenhum item acima contradiz o ADR-006 — os controles do ADR-006 estão **consistentes e
> completos** para as ameaças de Spoofing/Tampering/Information Disclosure. As lacunas são de
> **Repudiation** (depende de S7) e de **sequenciamento** de mitigações que já existem nas
> tasks, mas em ondas posteriores à primeira exposição. Recomenda-se incorporar as mitigações
> de borda (S5) já no nascimento de C2/C6 em vez de tratá-las como passo separado tardio.

---

## 9. Referências

- **ADR-006 (Segurança, REVISADO)** — `TODO.md`, header de ADRs (fonte canônica)
- **ADR-001/004/005** — camadas, threading, FlowState+SAGA — `TODO.md`
- Tasks **S1–S7**, **F2/F5/F6**, **C2/C3/C6/C7**, **G3/G7/G8** — `TODO.md`
- **CLAUDE.md** (raiz do projeto) — fluxo de 9 etapas, APIs Bird-ID Cloud e CESS
- **CWE-14** (Compiler Removal of Code to Clear Buffers), **CWE-22** (Path Traversal),
  **CWE-89/319/532** (Injection / Cleartext Transmission / Information Exposure through Log)
- **STRIDE** (Microsoft Threat Modeling) — taxonomia de ameaças por componente
- **Verificador ICP-Brasil (ITI)** — `verificador.iti.gov.br` (validação oficial; o app faz só sanidade)

---

*Documento gerado para a task S8. Revisar a cada mudança de design (ADR novo/revisado) ou de
fluxo. Próxima revisão obrigatória: antes de T1.*
