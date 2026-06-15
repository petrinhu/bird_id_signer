<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Pedido de acesso de homologação à VaultID/Soluti (Bird-ID Cloud + CESS)

Modelo de solicitação para destravar o **IMP-T1** (integração em homologação). Baseado
na documentação oficial (`docs.vaultid.com.br`, crawl 2026-06-15).

## O que a doc oficial revelou (resumo do caminho)

- **CESS é gated por comercial/Soluti:** a imagem do **BirdID Pro/CESS** fica num registry
  privado (`harbor.lab.vaultid.com.br`; compose em `github.com/VaultID/docker-cess`, repo
  restrito). É preciso **solicitar acesso à equipe de integração da Soluti** (via gerente
  de conta).
- **MAS homologação NÃO precisa de licença:** _"Quando o cess estiver em modo homologação...
  não será necessário licenciamento."_ → com a imagem em mãos, roda-se o CESS local em modo
  homologação apontando para `cess.lab.vaultid.com.br` / `apihom.birdid.com.br`, **sem comprar
  licença**.
- **`client_id`/`client_secret`:** existe auto-cadastro "público", mas ele exige assinar um JWS
  com **certificado SSL ICP-Brasil** (não confirmado que um **e-CPF pessoal** sirva). Caminho
  seguro = **pedir as credenciais de aplicação de homologação à Soluti** junto com a imagem.
- **Autenticação do usuário:** seu **Bird-ID pessoal (CPF + OTP)** serve no _password grant_
  com escopo `signature_session` contra a homologação. Provider de teste: `SOLUTIHOM`/`VAULTIDHOM`.

**Conclusão:** um único contato com a **integração Soluti** pedindo (i) imagem do CESS +
(ii) credenciais de aplicação de homologação fecha o fluxo, **sem contrato de produção nem
compra de licença**, usando o certificado que você já tem.

## Achados empíricos (2026-06-15, testados nos servidores reais de homologação)

Verificado por requisição direta (deste ambiente, com egress + TLS válido):

- **O CESS de homologação JÁ ESTÁ HOSPEDADO e no ar:** `https://cess.lab.vaultid.com.br` responde
  HTTP 200 — _"Welcome to Bird ID Pro - CESS"_, versão **v1.12.5**, API 1.5.0; `/oauth` existe
  (405 = POST-only), `/certificate-service` existe (403 = exige auth). **Logo, talvez NÃO seja
  preciso rodar a imagem Docker** — dá para apontar o app direto para o CESS hospedado. (Confirmar
  com a Soluti se a conta pessoal pode usá-lo e se há liberação de rede/IP necessária.)
- **Autoregistro de `client_id` confirmado bloqueado:** `POST https://apihom.birdid.com.br/v0/oauth/application`
  com corpo vazio devolve **`{"status":"error","message":"Invalid signature content"}`** (HTTP 400) —
  ou seja, o endpoint é anônimo-acessível mas **exige a assinatura JWS com certificado SSL ICP-Brasil**,
  que um e-CPF pessoal não satisfaz. Self-service sem o SSL é inviável (provado no servidor real).

**Bloqueio remanescente real = só o `client_id`/`client_secret` de homologação.** O pedido abaixo
pode focar nisso (a imagem do CESS vira opcional/fallback se o hospedado servir).

> **Segurança:** nada de segredo neste arquivo. As credenciais que vierem vão por **variável
> de ambiente / keyring**, NUNCA no repositório (público + sync — ADR-006). Ver `scripts/run_t1.sh`.

---

## Pedido (preencher os `[colchetes]` e enviar ao seu gerente de conta / integração Soluti)

**Para:** equipe de integração da Soluti / gerente de conta VaultID
**Assunto:** Acesso de **homologação** Bird-ID Cloud + CESS (imagem BirdID Pro + credenciais de aplicação)

Prezados,

Sou **[seu nome]**, assinante Bird-ID (CPF **[seu CPF]**, conta **[sua conta]**), médico. Estou
desenvolvendo, para **uso próprio**, uma aplicação desktop (software livre, AGPL-3.0) que assina
meus próprios documentos integrando-se à **API Bird-ID Cloud** e ao **CESS**. Quero validar o
fluxo em **homologação** (sem gerar assinaturas com valor jurídico) e, pela documentação, entendo
que **o CESS em modo homologação dispensa licenciamento**. Solicito, então:

1. **(Principal) Credenciais de aplicação de homologação** (`client_id` + `client_secret`) para
   `apihom.birdid.com.br`, habilitadas para **OAuth2 _password grant_**, escopo **`signature_session`**.
   (Verifiquei que o autoregistro público exige certificado SSL ICP-Brasil, que não possuo — por isso
   peço as credenciais diretamente.)
2. **Uso do CESS de homologação `https://cess.lab.vaultid.com.br`** (que está hospedado e no ar,
   Bird ID Pro CESS v1.12.5): confirmação de que minha conta pode usá-lo e eventual liberação de
   rede/IP. **Só se o hospedado não servir**, então acesso ao repositório de imagens do BirdID Pro
   (`harbor.lab.vaultid.com.br` / `VaultID/docker-cess`) para subir o CESS local em modo homologação.
3. **Cadeia de confiança (truststore) de homologação** / a CA `.pem` necessária para o CESS e
   para a verificação TLS do cliente (minha aplicação exige TLS verificado, sem desligar).
4. Confirmação de que minha **conta/CPF Bird-ID pessoal** pode autenticar em homologação
   (provider `SOLUTIHOM`/`VAULTIDHOM`), com OTP via app, e de qual `provider`/slot usar.

Endpoints que a aplicação utiliza (para dimensionar):
- **Bird-ID Cloud:** `POST /v0/oauth/pwd_authorize`, `POST /v0/oauth/signature`.
- **CESS:** `POST /signature-service`, `POST /file-transfer/...`, `GET /signature-service/<tcn>`,
  `POST /join-signature/<tcn>`, `POST /validator-service`, `POST /oauth`, `POST /revoke`.

Fico à disposição para assinar termos de integração/homologação e para detalhes técnicos.

Atenciosamente,
**[seu nome / CPF / contato]**

---

## Quando vier o acesso

1. Subir o CESS local em **modo homologação** (docker-compose da Soluti; descomentar o truststore
   de homologação; sem inspeção SSL/TLS no caminho CESS↔endpoints).
2. Rodar o harness já pronto (`T1`) — não precisa tocar em código:

```sh
export BIDS_T1_CLIENT_ID="<id do app homolog>"
read -rs BIDS_T1_CLIENT_SECRET && export BIDS_T1_CLIENT_SECRET   # não vai pro history
export BIDS_T1_USERNAME="<CPF/CNPJ>"
export BIDS_CESS_BASE="http://localhost:<porta-do-cess-local>"   # ou https://cess.lab.vaultid.com.br
export BIDS_CESS_CAINFO="$HOME/cess-homolog-ca.pem"
scripts/run_t1.sh        # pede o OTP no stdin (efêmero); roda os 9 passos
```

Endereços de referência (`CLAUDE.md`):

| Ambiente | URL |
|----------|-----|
| Bird-ID homologação | `https://apihom.birdid.com.br` |
| VaultID Cloud homologação | `https://apicloudid.hom.vaultid.com.br` |
| CESS homologação | `https://cess.lab.vaultid.com.br` |
