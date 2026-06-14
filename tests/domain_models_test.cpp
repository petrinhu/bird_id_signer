// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q3 — Modelos de domínio (Back / src/core/models/, ADR-001 / ADR-005 / ADR-006).
//
// Estes testes travam os INVARIANTES dos modelos de domínio puros — o coração
// neutro do app, sem plataforma. Cada caso amarra um contrato real lido do
// header correspondente; nada de espelhar implementação privada.
//
// Cobertura por modelo:
//   - OAuthToken::is_valid_at  — validade × expiração via IClock injetado
//     (FakeClock), com boundary off-by-one (now < expires_at, estrito) e a
//     defesa "token vazio nunca é válido" (ADR-006/ADR-008).
//   - FlowState                — a máquina de estados do pipeline (ADR-005). O
//     enum NÃO carrega função de transição no produto (ver ACHADO-Q3-1); o
//     contrato documentado no header (Idle → … → Done | Error) é codificado
//     AQUI como tabela e validado por state-transition testing — transições
//     legais aceitas, ilegais recusadas.
//   - StepError / StepErrorKind — política de resiliência (F2b): só
//     Transient/NetworkUnavailable são retриáveis; mensagem é dado, não exceção.
//   - Document                 — file_name() deriva do path; tipo default
//     PdfSignature (ADR-013: PDF por extensão).
//   - Certificate              — struct de dados públicos, copiável.
//   - TransactionContext       — acúmulo da SAGA; MOVE-ONLY (segredo dentro,
//     ADR-006) verificado em compile time; ordem documents↔raw_signatures.
//   - SignaturePart / Join...  — move-only por conter SecureString.

#include <chrono>
#include <filesystem>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "core/interfaces/i_cess_gateway.h"
#include "core/models/certificate.h"
#include "core/models/document.h"
#include "core/models/flow_state.h"
#include "core/models/flow_state_machine.h"
#include "core/models/oauth_token.h"
#include "core/models/transaction_context.h"
#include "platform/test_doubles/fake_clock.h"
#include "shared/secure_string.h"

namespace {

using bids::core::Certificate;
using bids::core::CessDocument;
using bids::core::Document;
using bids::core::DocumentType;
using bids::core::FlowState;
using bids::core::JoinSignatureRequest;
using bids::core::OAuthToken;
using bids::core::SignaturePart;
using bids::core::StepError;
using bids::core::StepErrorKind;
using bids::core::TransactionContext;
using bids::platform::test_doubles::FakeClock;
using bids::shared::SecureString;

using namespace std::chrono_literals;

// ===========================================================================
// OAuthToken::is_valid_at — validade da sessão contra o relógio injetado
// ===========================================================================
//
// Contrato (oauth_token.h): `is_valid_at(now) == !access_token.empty() && now <
// expires_at`. O `<` é estrito ⇒ no instante exato de expires_at já é inválido
// (fail-secure). O relógio NUNCA é lido direto; vem de IClock (FakeClock aqui).

TEST(OAuthToken, ComSegredoEPrazoFuturoEhValidoAgora) {
    // arrange
    FakeClock clock;
    OAuthToken token;
    token.access_token = SecureString{std::string_view{"access-token-de-sessao"}};
    token.expires_at = clock.now() + 3600s;

    // act / assert
    EXPECT_TRUE(token.is_valid_at(clock.now()));
}

TEST(OAuthToken, BoundaryOffByOneNoInstanteExatoDeExpiresAtJaEhInvalido) {
    // O caso clássico de off-by-one: 1s antes vale; no segundo exato não vale.
    // arrange
    FakeClock clock;
    OAuthToken token;
    token.access_token = SecureString{std::string_view{"tk"}};
    token.expires_at = clock.now() + 3600s;

    // act / assert — 1s ANTES: válido
    clock.advance_seconds(3599);
    EXPECT_TRUE(token.is_valid_at(clock.now()));

    // NO instante exato (now == expires_at): inválido (estrito `<`)
    clock.advance_seconds(1);
    EXPECT_FALSE(token.is_valid_at(clock.now()));

    // 1s DEPOIS: inválido
    clock.advance_seconds(1);
    EXPECT_FALSE(token.is_valid_at(clock.now()));
}

TEST(OAuthToken, TokenComSegredoVazioNuncaEhValidoMesmoComPrazoLargo) {
    // Defesa (ADR-006): um expires_at no futuro distante não salva um token sem
    // segredo. Não se assina com vazio.
    // arrange
    FakeClock clock;
    OAuthToken token;  // access_token default = vazio
    token.expires_at = clock.now() + 999999s;

    // act / assert
    EXPECT_FALSE(token.is_valid_at(clock.now()));
}

TEST(OAuthToken, ExpiresAtDefaultEpochComSegredoEhInvalidoParaQualquerNowAtual) {
    // expires_at default = epoch (time_point{}). Para um `now` realista (> epoch)
    // o token vence imediatamente, mesmo tendo segredo — evita "sessão eterna"
    // por esquecer de preencher expires_at.
    // arrange
    FakeClock clock;
    clock.set_now(std::chrono::system_clock::time_point{} + 24h);  // bem após epoch
    OAuthToken token;
    token.access_token = SecureString{std::string_view{"tk"}};
    // expires_at fica no default (epoch)

    // act / assert
    EXPECT_FALSE(token.is_valid_at(clock.now()));
}

TEST(OAuthToken, MoveTransfereSegredoEPreservaValidade) {
    // OAuthToken é move-only (contém SecureString). O move deve preservar o
    // segredo e o expires_at para que a validade continue correta no destino.
    // arrange
    FakeClock clock;
    OAuthToken origem;
    origem.access_token = SecureString{std::string_view{"segredo-bearer"}};
    origem.expires_in = 3600;
    origem.expires_at = clock.now() + 3600s;
    origem.provider = "SOLUTIHOM";

    // act
    OAuthToken destino{std::move(origem)};

    // assert — destino herda tudo e continua válido
    EXPECT_EQ(destino.access_token.view(), "segredo-bearer");
    EXPECT_EQ(destino.expires_in, 3600);
    EXPECT_EQ(destino.provider, "SOLUTIHOM");
    EXPECT_TRUE(destino.is_valid_at(clock.now()));
}

// OAuthToken contém SecureString ⇒ deve ser move-only (sem cópia de segredo).
static_assert(!std::is_copy_constructible_v<OAuthToken>,
              "OAuthToken NAO pode ser copiavel (segredo dentro — ADR-006)");
static_assert(!std::is_copy_assignable_v<OAuthToken>,
              "OAuthToken NAO pode ser copy-assignable (ADR-006)");
static_assert(std::is_nothrow_move_constructible_v<OAuthToken>,
              "OAuthToken deve ser nothrow-move-constructible");
static_assert(std::is_nothrow_move_assignable_v<OAuthToken>,
              "OAuthToken deve ser nothrow-move-assignable");
// NB: o argumento vem de std::declval (noexcept por definição, contexto não
// avaliado), NÃO de `time_point{}`: nesta libstdc++ o ctor default de
// system_clock::time_point não é marcado noexcept, e construí-lo DENTRO do
// noexcept(...) contaminaria a medição com o noexcept do ctor do argumento —
// mascarando que o que se quer afirmar é só que a CHAMADA de is_valid_at é
// noexcept. Com declval no argumento, isola-se exatamente isso.
static_assert(noexcept(std::declval<const OAuthToken&>().is_valid_at(
                  std::declval<std::chrono::system_clock::time_point>())),
              "is_valid_at deve ser noexcept (consultado em caminhos quentes)");

// ===========================================================================
// FlowState — máquina de estados do pipeline de assinatura (ADR-005, Q5(a))
// ===========================================================================
//
// AUTORIDADE CANÔNICA (resolve ACHADO-Q3-1 via F1/Q5(a)): a regra de transição
// agora vive no Back, em core/models/flow_state_machine.h, como
// `bids::core::can_transition(from, to)`. Estes testes CONSOMEM essa fonte única
// — não há mais helper local `transicao_legal` (que era fonte paralela passível
// de drift). O orquestrador I1 (Mid) consome a MESMA função. DRY garantido.

using bids::core::can_transition;
using bids::core::is_retryable;
using bids::core::is_terminal;
using bids::core::next_on_success;

TEST(FlowStateMaquina, HappyPathCompletoEhSequenciaDeTransicoesLegais) {
    // O caminho feliz documentado: cada passo é sucessor legal do anterior.
    // arrange
    const FlowState caminho[] = {
        FlowState::Idle,
        FlowState::Authenticating,
        FlowState::PreparingTransaction,
        FlowState::Uploading,
        FlowState::GettingHash,
        FlowState::SigningHash,
        FlowState::JoiningSignature,
        FlowState::Downloading,
        FlowState::Done,
    };

    // act / assert — cada par consecutivo é uma transição legal
    for (std::size_t i = 0; i + 1 < std::size(caminho); ++i) {
        EXPECT_TRUE(can_transition(caminho[i], caminho[i + 1]))
            << "passo " << i << " deveria ser transicao legal";
    }
}

TEST(FlowStateMaquina, NextOnSuccessSegueOHappyPathSemRamoDeErro) {
    // next_on_success encadeia o caminho feliz a partir de Authenticating
    // (Idle tem DOIS sucessores possíveis — Authenticating OU PreparingTransaction
    // pela sessão reusada — então o início canônico de next_on_success é
    // Authenticating; o atalho de Idle é decisão do Mid, ver §3.1).
    EXPECT_EQ(next_on_success(FlowState::Authenticating), FlowState::PreparingTransaction);
    EXPECT_EQ(next_on_success(FlowState::PreparingTransaction), FlowState::Uploading);
    EXPECT_EQ(next_on_success(FlowState::Uploading), FlowState::GettingHash);
    EXPECT_EQ(next_on_success(FlowState::GettingHash), FlowState::SigningHash);
    EXPECT_EQ(next_on_success(FlowState::SigningHash), FlowState::JoiningSignature);
    EXPECT_EQ(next_on_success(FlowState::JoiningSignature), FlowState::Downloading);
    EXPECT_EQ(next_on_success(FlowState::Downloading), FlowState::Done);
    // Idle começa em Authenticating (início canônico do happy path).
    EXPECT_EQ(next_on_success(FlowState::Idle), FlowState::Authenticating);
    // Cada sucessor declarado por next_on_success é, de fato, uma transição legal.
    const FlowState origens[] = {
        FlowState::Idle, FlowState::Authenticating, FlowState::PreparingTransaction,
        FlowState::Uploading, FlowState::GettingHash, FlowState::SigningHash,
        FlowState::JoiningSignature, FlowState::Downloading,
    };
    for (const auto de : origens) {
        EXPECT_TRUE(can_transition(de, next_on_success(de)))
            << "next_on_success deve devolver um sucessor legal";
    }
}

TEST(FlowStateMaquina, IdlePulaParaPreparingTransactionComSessaoReusada) {
    // Transição NOVA (§1.3 / ADR-008 / G8): com sessão válida no keyring, o I1
    // pula Authenticating e abre direto em PreparingTransaction. Sem isto todo
    // fluxo forçaria re-login mesmo com token válido.
    EXPECT_TRUE(can_transition(FlowState::Idle, FlowState::PreparingTransaction));
}

TEST(FlowStateMaquina, QualquerEstadoDeTrabalhoPodeAbortarParaError) {
    // Falha em qualquer etapa de trabalho leva a Error (ADR-005: aborta a SAGA).
    // arrange
    const FlowState trabalho[] = {
        FlowState::Authenticating,
        FlowState::PreparingTransaction,
        FlowState::Uploading,
        FlowState::GettingHash,
        FlowState::SigningHash,
        FlowState::JoiningSignature,
        FlowState::Downloading,
    };

    // act / assert
    for (const auto estado : trabalho) {
        EXPECT_TRUE(can_transition(estado, FlowState::Error))
            << "estado de trabalho deveria poder ir a Error";
    }
}

TEST(FlowStateMaquina, EstadosTerminaisNaoAvancamNemReabortam) {
    // Done e Error são terminais: não avançam para outro estado de trabalho nem
    // (no caso de Error) re-disparam Error. Só reset explícito a Idle é legal.
    // act / assert — terminais não vão para estados de trabalho
    EXPECT_FALSE(can_transition(FlowState::Done, FlowState::Downloading));
    EXPECT_FALSE(can_transition(FlowState::Done, FlowState::Authenticating));
    EXPECT_FALSE(can_transition(FlowState::Error, FlowState::SigningHash));
    EXPECT_FALSE(can_transition(FlowState::Error, FlowState::Error));
    EXPECT_FALSE(can_transition(FlowState::Done, FlowState::Error));

    // reset legal para reiniciar um novo fluxo
    EXPECT_TRUE(can_transition(FlowState::Done, FlowState::Idle));
    EXPECT_TRUE(can_transition(FlowState::Error, FlowState::Idle));
}

TEST(FlowStateMaquina, IsTerminalReconheceDoneEError) {
    // is_terminal: autoridade canônica de "estado final" (Done ou Error).
    EXPECT_TRUE(is_terminal(FlowState::Done));
    EXPECT_TRUE(is_terminal(FlowState::Error));
    // estados de trabalho e Idle não são terminais
    EXPECT_FALSE(is_terminal(FlowState::Idle));
    EXPECT_FALSE(is_terminal(FlowState::Authenticating));
    EXPECT_FALSE(is_terminal(FlowState::PreparingTransaction));
    EXPECT_FALSE(is_terminal(FlowState::Uploading));
    EXPECT_FALSE(is_terminal(FlowState::GettingHash));
    EXPECT_FALSE(is_terminal(FlowState::SigningHash));
    EXPECT_FALSE(is_terminal(FlowState::JoiningSignature));
    EXPECT_FALSE(is_terminal(FlowState::Downloading));
}

TEST(FlowStateMaquina, PulosDeEtapaSaoTransicoesIlegais) {
    // Não se pode pular etapas (ex.: autenticar e já "Done", ou preparar e já
    // assinar sem upload/hash). State-transition: transições fora da ordem são
    // recusadas.
    // act / assert
    EXPECT_FALSE(can_transition(FlowState::Authenticating, FlowState::Downloading));
    EXPECT_FALSE(can_transition(FlowState::PreparingTransaction, FlowState::SigningHash));
    EXPECT_FALSE(can_transition(FlowState::Uploading, FlowState::JoiningSignature));
    EXPECT_FALSE(can_transition(FlowState::Idle, FlowState::Done));
    // Idle só pula etapa para PreparingTransaction (sessão reusada); não além.
    EXPECT_FALSE(can_transition(FlowState::Idle, FlowState::Uploading));
    EXPECT_FALSE(can_transition(FlowState::Idle, FlowState::SigningHash));
    // não se "anda para trás" no happy path
    EXPECT_FALSE(can_transition(FlowState::SigningHash, FlowState::Uploading));
}

TEST(FlowStateMaquina, IdlePodeReiniciarParaAuthenticating) {
    // Um novo fluxo começa de Idle → Authenticating.
    EXPECT_TRUE(can_transition(FlowState::Idle, FlowState::Authenticating));
    // Idle parado (sem ação) "permanece" Idle é legal (no-op de reset).
    EXPECT_TRUE(can_transition(FlowState::Idle, FlowState::Idle));
    // mas Idle não dispara Error (nada em andamento p/ abortar)
    EXPECT_FALSE(can_transition(FlowState::Idle, FlowState::Error));
}

TEST(FlowStateMaquina, CanTransitionEhNoexcept) {
    // É chamável em caminho quente e em assert do orquestrador (§3.1).
    static_assert(noexcept(can_transition(FlowState::Idle, FlowState::Idle)),
                  "can_transition deve ser noexcept");
    static_assert(noexcept(next_on_success(FlowState::Idle)),
                  "next_on_success deve ser noexcept");
    static_assert(noexcept(is_terminal(FlowState::Idle)),
                  "is_terminal deve ser noexcept");
    SUCCEED();
}

// ===========================================================================
// StepError / StepErrorKind — política de resiliência (F2b / ADR-005, Q5(a))
// ===========================================================================
//
// AUTORIDADE CANÔNICA (resolve ACHADO-Q3-2 via F1/Q5(a)): a elegibilidade a
// retry agora é `bids::core::is_retryable(kind)` no Back (flow_state_machine.h).
// Estes testes consomem essa fonte — não há mais helper local `elegivel_a_retry`.
// Só Transient e NetworkUnavailable são retриáveis; Permanent nunca.

TEST(StepErrorPolitica, ApenasTransientENetworkUnavailableSaoRetriaveis) {
    // Equivalence partitioning sobre os 3 valores do enum.
    EXPECT_TRUE(is_retryable(StepErrorKind::Transient));
    EXPECT_TRUE(is_retryable(StepErrorKind::NetworkUnavailable));
    EXPECT_FALSE(is_retryable(StepErrorKind::Permanent));
}

TEST(StepErrorPolitica, DefaultEhPermanentEPortantoNaoRetriavel) {
    // Fail-secure: um StepError sem kind explícito assume Permanent (default no
    // header) — não se faz retry "por acidente" de um erro não classificado.
    // arrange
    StepError err;

    // act / assert
    EXPECT_EQ(err.kind, StepErrorKind::Permanent);
    EXPECT_FALSE(is_retryable(err.kind));
    EXPECT_FALSE(err.compensatable);  // default: sem compensação inventariada
}

TEST(StepErrorPolitica, MensagemEhDadoComponivelNaoExcecao) {
    // StepError carrega a mensagem acionável como campo (std::expected, ADR-005),
    // não via exceção. Apenas garante que o struct preserva o que se põe nele.
    // arrange / act
    StepError err{StepErrorKind::Transient, "timeout no CESS; tentando de novo", true};

    // assert
    EXPECT_EQ(err.kind, StepErrorKind::Transient);
    EXPECT_EQ(err.message, "timeout no CESS; tentando de novo");
    EXPECT_TRUE(err.compensatable);
    EXPECT_TRUE(is_retryable(err.kind));
}

TEST(StepErrorPolitica, IsRetryableEhNoexcept) {
    static_assert(noexcept(is_retryable(StepErrorKind::Transient)),
                  "is_retryable deve ser noexcept (consultado em caminho quente)");
    SUCCEED();
}

// ===========================================================================
// Document — amarra path local ao DocumentType (G4 / ADR-013)
// ===========================================================================

TEST(Document, FileNameRetornaApenasONomeSemDiretorios) {
    // file_name() é usado na UI e no upload (C2): só o basename.
    // arrange
    Document doc;
    doc.path = std::filesystem::path{"/home/petrus/Documentos/contrato medico.pdf"};

    // act / assert
    EXPECT_EQ(doc.file_name(), "contrato medico.pdf");
}

TEST(Document, TipoDefaultEhPdfSignature) {
    // ADR-013: PDF é o caminho principal; o default do struct reflete isso.
    // arrange / act
    Document doc;

    // assert
    EXPECT_EQ(doc.type, DocumentType::PdfSignature);
}

TEST(Document, FileNameDePathSemDiretorioEhOProprioArquivo) {
    // Boundary: path relativo sem componente de diretório.
    // arrange
    Document doc;
    doc.path = std::filesystem::path{"foto.png"};
    doc.type = DocumentType::CmsAttached;

    // act / assert
    EXPECT_EQ(doc.file_name(), "foto.png");
    EXPECT_EQ(doc.type, DocumentType::CmsAttached);
}

// Document não contém segredo ⇒ deve ser copiável (vocabulário público).
static_assert(std::is_copy_constructible_v<Document>,
              "Document deve ser copiavel (sem segredo)");

// ===========================================================================
// Certificate — dados públicos, copiável
// ===========================================================================

TEST(Certificate, ConstruidoPorAgregadoPreservaCampos) {
    // arrange / act
    const Certificate cert{
        .alias = "CERTIFICADO TESTE:12345678900",
        .pem = "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----",
        .cn = "FULANO DE TAL:12345678900",
    };

    // assert
    EXPECT_EQ(cert.alias, "CERTIFICADO TESTE:12345678900");
    EXPECT_EQ(cert.cn, "FULANO DE TAL:12345678900");
    EXPECT_NE(cert.pem.find("BEGIN CERTIFICATE"), std::string::npos);
}

// O PEM é público (certificado, não chave privada) ⇒ Certificate é copiável.
static_assert(std::is_copy_constructible_v<Certificate>,
              "Certificate deve ser copiavel (so dados publicos)");

// ===========================================================================
// TransactionContext — acúmulo da SAGA; MOVE-ONLY (segredo dentro, ADR-006)
// ===========================================================================

// O contexto contém raw_signatures (SecureString) ⇒ NUNCA copiável (multiplicar
// segredo em RAM). Verificado em compile time — é o invariante de segurança.
static_assert(!std::is_copy_constructible_v<TransactionContext>,
              "TransactionContext NAO pode ser copiavel (segredos dentro — ADR-006)");
static_assert(!std::is_copy_assignable_v<TransactionContext>,
              "TransactionContext NAO pode ser copy-assignable (ADR-006)");
static_assert(std::is_nothrow_move_constructible_v<TransactionContext>,
              "TransactionContext deve ser nothrow-move-constructible");
static_assert(std::is_nothrow_move_assignable_v<TransactionContext>,
              "TransactionContext deve ser nothrow-move-assignable");

TEST(TransactionContext, AcumulaEstadoDasEtapasNaOrdemDaSaga) {
    // Simula o preenchimento incremental: C1 põe tcn+alias; C3 põe documents;
    // C4 põe raw_signatures NA MESMA ORDEM de documents.
    // arrange
    TransactionContext ctx;
    ctx.tcn = "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74";
    ctx.certificate_alias = "CERTIFICADO TESTE:12345678900";

    CessDocument d0;
    d0.id = 0;
    d0.original_file_name = "contrato.pdf";
    d0.status = "PENDING";
    d0.prepared_hash = "aabbccdd";
    ctx.documents.push_back(d0);

    ctx.raw_signatures.emplace_back(std::string_view{"assinatura-base64-doc0"});

    // assert — índices casados documents[i] ↔ raw_signatures[i]
    ASSERT_EQ(ctx.documents.size(), 1u);
    ASSERT_EQ(ctx.raw_signatures.size(), 1u);
    EXPECT_EQ(ctx.documents[0].id, 0);
    EXPECT_EQ(ctx.documents[0].prepared_hash, "aabbccdd");
    EXPECT_EQ(ctx.raw_signatures[0].view(), "assinatura-base64-doc0");
}

TEST(TransactionContext, MovePreservaConteudoEEsvaziaOrigem) {
    // Move-only: o move transfere documents e os segredos, deixando a origem
    // vazia (sem duplicar raw_signatures em RAM).
    // arrange
    TransactionContext origem;
    origem.tcn = "tcn-123";
    CessDocument d;
    d.id = 0;
    d.prepared_hash = "deadbeef";
    origem.documents.push_back(d);
    origem.raw_signatures.emplace_back(std::string_view{"sig-secreta"});

    // act
    TransactionContext destino{std::move(origem)};

    // assert — destino herdou tudo
    EXPECT_EQ(destino.tcn, "tcn-123");
    ASSERT_EQ(destino.documents.size(), 1u);
    EXPECT_EQ(destino.documents[0].prepared_hash, "deadbeef");
    ASSERT_EQ(destino.raw_signatures.size(), 1u);
    EXPECT_EQ(destino.raw_signatures[0].view(), "sig-secreta");
    // a origem ficou vazia (vetores movidos)
    EXPECT_TRUE(origem.documents.empty());        // NOLINT(bugprone-use-after-move)
    EXPECT_TRUE(origem.raw_signatures.empty());   // NOLINT(bugprone-use-after-move)
}

TEST(TransactionContext, MultiplosDocumentosEmLoteMantemOrdem) {
    // Assinatura em lote (até 10 — ver memória de design). A ordem
    // documents[i] ↔ raw_signatures[i] precisa se manter para o join casar
    // assinatura ao documento certo.
    // arrange
    TransactionContext ctx;
    for (int i = 0; i < 3; ++i) {
        CessDocument d;
        d.id = i;
        d.original_file_name = "doc" + std::to_string(i) + ".pdf";
        ctx.documents.push_back(d);
        const std::string sig = "sig-" + std::to_string(i);
        ctx.raw_signatures.emplace_back(std::string_view{sig});
    }

    // assert — cada assinatura corresponde ao seu documento por índice
    ASSERT_EQ(ctx.documents.size(), 3u);
    ASSERT_EQ(ctx.raw_signatures.size(), 3u);
    for (int i = 0; i < 3; ++i) {
        EXPECT_EQ(ctx.documents[i].id, i);
        EXPECT_EQ(ctx.raw_signatures[i].view(), "sig-" + std::to_string(i));
    }
}

// ===========================================================================
// SignaturePart / JoinSignatureRequest — move-only (SecureString dentro)
// ===========================================================================

static_assert(!std::is_copy_constructible_v<SignaturePart>,
              "SignaturePart NAO pode ser copiavel (raw_signature secreta — ADR-006)");
static_assert(std::is_nothrow_move_constructible_v<SignaturePart>,
              "SignaturePart deve ser nothrow-move-constructible");
static_assert(!std::is_copy_constructible_v<JoinSignatureRequest>,
              "JoinSignatureRequest NAO pode ser copiavel (segredos dentro — ADR-006)");
static_assert(std::is_nothrow_move_constructible_v<JoinSignatureRequest>,
              "JoinSignatureRequest deve ser nothrow-move-constructible");

TEST(SignaturePart, ConstrutorComIdInicializaDocIdEDeixaAssinaturaVazia) {
    // Contrato (i_cess_gateway.h): explicit SignaturePart(int id).
    // arrange / act
    SignaturePart part{5};

    // assert
    EXPECT_EQ(part.doc_id, 5);
    EXPECT_TRUE(part.raw_signature.empty());
}

TEST(JoinSignatureRequest, MontaParesDocumentoAssinaturaECadeiaDeCertificados) {
    // Monta o request como a etapa C5 faria: parts move-in + PEM(s) da cadeia.
    // arrange
    JoinSignatureRequest req;
    SignaturePart p0{0};
    p0.raw_signature = SecureString{std::string_view{"raw-sig-doc0-base64"}};
    req.parts.push_back(std::move(p0));
    req.certificates.push_back("-----BEGIN CERTIFICATE-----...");

    // assert
    ASSERT_EQ(req.parts.size(), 1u);
    EXPECT_EQ(req.parts[0].doc_id, 0);
    EXPECT_EQ(req.parts[0].raw_signature.view(), "raw-sig-doc0-base64");
    ASSERT_EQ(req.certificates.size(), 1u);
    EXPECT_NE(req.certificates[0].find("BEGIN CERTIFICATE"), std::string::npos);
}

}  // namespace
