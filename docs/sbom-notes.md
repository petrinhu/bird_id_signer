<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# SBOM — estratégia de Software Bill of Materials (item S6)

Notas de planejamento para a geração de **SBOM** (Software Bill of Materials) do
`bird_id_signer`. Faz parte de **S6 — supply chain** (onda W2 no `TODO.md`). A
geração efetiva é acoplada ao **release** (J2 / W15), não ao CI de cada push —
um SBOM só é significativo sobre um artefato versionado e congelado.

> Hub-and-spoke: este doc é o detalhamento de S6/SBOM. A linha canônica de
> pendência continua em `TODO.md` (S6, F8, J2); aqui não se duplica escopo, só
> se aprofunda o *como*.

---

## Por que SBOM

Um SBOM é o inventário verificável de tudo que compõe o binário entregue
(dependências diretas e transitivas, versões, licenças). Ele é o que torna a
resposta a um CVE *acionável*: quando sair o próximo "Log4Shell", a pergunta
"a versão X da lib Y está no nosso release 1.2.0?" se responde consultando o
SBOM daquele release, em segundos, sem reconstruir nada. É também requisito
crescente de compliance de supply chain (NIS2, ordens executivas de SBOM,
exigências de clientes corporativos).

Para um app que assina documentos com certificado ICP-Brasil, a integridade da
cadeia de build é parte da postura de segurança: o usuário confia que o binário
que recebeu é o que o código-fonte (AGPL-3.0) descreve.

---

## Ferramenta

| Item | Escolha |
|------|---------|
| Gerador | **syft** (Anchore) — FOSS, maduro, multi-ecossistema |
| Formato | **CycloneDX** JSON (e opcionalmente XML) — padrão OWASP, foco em segurança/VEX |
| Versão CycloneDX | 1.6 (default do syft atual) |
| Pin do syft | por versão exata no workflow de release (supply chain do próprio tooling) |

Por que CycloneDX e não SPDX: ambos servem; CycloneDX é mantido pela OWASP, tem
suporte de primeira classe a **VEX** (Vulnerability Exploitability eXchange) e
integra bem com OSV-Scanner / Grype para consumir o SBOM e cruzar com CVEs.
SPDX-JSON pode ser emitido em paralelo se algum consumidor exigir (`syft` gera
os dois numa só invocação).

---

## Trigger e saída

- **Trigger:** push de tag de release `v*` (mesmo gatilho do empacotamento J2).
- **Output:** `bird_id_signer-<version>-sbom.cdx.json`
- **Publicação:** anexado como **artefato da release** no Codeberg, ao lado dos
  pacotes RPM/DEB/PKGBUILD (ADR-011). Fica versionado e imutável junto do binário
  que descreve.

### Comando

Sintaxe atual do syft (subcomando `scan`):

```sh
# Sobre a árvore de fontes + deps resolvidas:
syft scan dir:. -o cyclonedx-json=bird_id_signer-${VERSION}-sbom.cdx.json

# (forma legada equivalente, ainda aceita)
syft dir:. -o cyclonedx-json > bird_id_signer-sbom.cdx.json
```

Para o SBOM mais fiel ao que é entregue, gerar sobre o **artefato empacotado**
(o binário/instalado), não só sobre o fonte — captura o que de fato saiu do
build. Avaliar em J2 escanear o staging do pacote:

```sh
syft scan dir:${DESTDIR} -o cyclonedx-json=bird_id_signer-${VERSION}-sbom.cdx.json
```

Emitir SPDX em paralelo, se necessário:

```sh
syft scan dir:. \
  -o cyclonedx-json=bird_id_signer-${VERSION}-sbom.cdx.json \
  -o spdx-json=bird_id_signer-${VERSION}-sbom.spdx.json
```

---

## Cobertura das dependências (estado atual)

- **Deps vendoradas** (nlohmann/json, GoogleTest) — pinadas por **commit SHA +
  `URL_HASH` SHA-256** via CMake `FetchContent` (ADR-002, já implementado em F1).
  Esse é o pé de supply chain que mais importa: a fonte é imutável e verificada
  por hash no download.
- **Deps de sistema** (gtkmm-4.0, libadwaita-1, libcurl, libsecret-1) — resolvidas
  pelo gerenciador de pacotes da distro; entram no SBOM do **pacote nativo** (J2)
  via os metadados de dependência do RPM/DEB, não via FetchContent.
- **Limitação conhecida:** o `FetchContent` por SHA não é um manifest que o syft
  ou o OSV-Scanner parseiem nativamente. Por isso o SBOM gerado sobre a árvore de
  fontes hoje lista poucos/zero componentes resolvidos. Mitigações em J2:
  1. gerar o SBOM sobre o **artefato instalado** (pega libs linkadas);
  2. listar explicitamente as deps vendoradas + versão num input ao syft, ou
     declará-las nos metadados do pacote nativo (fonte de verdade do RPM/DEB).

---

## Integração futura (assinatura e proveniência)

Planejado para o workflow de release (J2/W15), além do SBOM:

- **Assinar** o SBOM e os pacotes com **cosign** (sigstore) — `cosign sign-blob`
  / `cosign attest` anexando o SBOM como atestação assinada.
- **Proveniência SLSA** — emitir atestação de build (de onde/como o artefato foi
  produzido), mirando SLSA nível ≥ 2.
- **Consumo do SBOM** — rodar `osv-scanner --sbom=<arquivo>.cdx.json` ou `grype
  sbom:<arquivo>` no CI pós-release, fechando o ciclo: o mesmo SBOM publicado é
  reescaneado periodicamente contra novos CVEs (um CVE que não existia no dia do
  release pode surgir depois).

Esses itens são incrementos sobre S6/J2 e devem virar linhas próprias no
`TODO.md` quando priorizados — aqui ficam registrados como direção, não como
escopo já comprometido.

---

## Checklist de execução (quando J2 rodar)

- [ ] syft pinado por versão no workflow de release
- [ ] SBOM CycloneDX-JSON gerado sobre o artefato empacotado (não só fonte)
- [ ] Deps vendoradas (FetchContent) refletidas no SBOM (via artefato ou input explícito)
- [ ] SBOM anexado à release `v*` no Codeberg, ao lado de RPM/DEB/PKGBUILD
- [ ] (incremento) SBOM assinado com cosign
- [ ] (incremento) atestação de proveniência SLSA
- [ ] (incremento) reescaneio periódico do SBOM publicado contra OSV/Grype
