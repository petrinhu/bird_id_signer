// SPDX-License-Identifier: AGPL-3.0-or-later
//
// I1 — SignOrchestrator: SAGA de assinatura completa. Ver sign_orchestrator.h.
//
// run() encadeia as etapas (fatias F4–F11 do design doc i1-orquestrador.md):
//   - F4: autenticação (ReusableSession reusa a sessão do keyring; PasswordLogin
//         chama pwd_authorize). `created_this_flow` governa o revoke condicional.
//   - F5: C1 create_transaction (type G4 + policy AD_RB) → C2 upload_document.
//   - F6: C3 get_transaction com POLLING do prepared_hash (backoff via IClock,
//         retry só neste GET idempotente — Q5(a)).
//   - F7: C4 sign_hash (Bird-ID) → C5 join_signature com GUARD de idempotência
//         (§2.3: GET confirma SIGNED antes de re-tentar → effectively-once).
//   - F8: C6 download com a API evoluída (§10.1: base confiável + filename do
//         CESS, contenção CWE-22 fail-secure no Back + base validada 1x no Mid).
//   - F9: compensação SAGA reversa (revoke condicional + artefatos do CESS
//         deixados expirar) + persistência da sessão reutilizável no keyring.
//   - F10: cancelamento cooperativo ponta-a-ponta (stop_token) entre etapas e no
//          polling; o ciclo de vida da thread fica em SignFlowRunner.
//   - F11: watchdog global total_deadline (§10.2: 5 min) via IClock.
//
// Zeragem de segredos (ADR-006/§6): SessionState e TransactionContext são LOCAIS
// e move-only; seus SecureString zeram nos destrutores em QUALQUER caminho de
// saída — sucesso, erro, cancelamento, tempo excedido e unwinding.

#include "app/sign_orchestrator.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <optional>
#include <stop_token>  // std::stop_token propagado às etapas (ADR-004/S15)
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>

#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_cess_gateway.h"
#include "core/models/flow_state.h"
#include "core/models/flow_state_machine.h"
#include "platform/logger.h"

namespace bids::app {

namespace {

using bids::core::ApiError;
using bids::core::CessError;
using bids::core::FlowState;
using bids::core::StepError;
using bids::core::StepErrorKind;

// Chaves do keyring p/ a sessão reutilizável (ADR-006/008). Alinhadas à
// convenção observável dos testes de sessão (session_access_token). O G8
// (LoginView) lê ambas e reconstrói o OAuthToken (is_valid_at).
constexpr std::string_view kSessionTokenKey = "session_access_token";
constexpr std::string_view kSessionExpiresAtKey = "session_expires_at";
// S13 — credencial pronta do CESS (VCSchema; SEGREDO — só no keyring, ADR-006) e
// provider (não-secreto). Persistidas junto da sessão criada neste fluxo para que
// uma reutilização posterior (via PasswordLogin que virou sessão) leve o
// authorization/provider — senão o ReusableSession chegaria com authorization vazio
// e o CESS poderia recusar. Best-effort como o resto da persistência.
constexpr std::string_view kSessionAuthorizationKey = "session_authorization";
constexpr std::string_view kSessionProviderKey = "session_provider";

// Traduz o ApiError do Bird-ID em StepErrorKind, consumindo a mesma semântica
// de resiliência da F2b (status 0 = pré-transporte/rede; 5xx = transitório;
// 4xx/negócio = permanente). is_retryable() (Q5(a)) decide o resto.
[[nodiscard]] StepErrorKind classify_api_error(const ApiError& e) noexcept {
    if (e.status_code == 0) {
        return StepErrorKind::NetworkUnavailable;  // não conectou (DNS/recusa)
    }
    if (e.status_code >= 500) {
        return StepErrorKind::Transient;  // falha momentânea do servidor
    }
    return StepErrorKind::Permanent;  // 4xx, negócio, dado inválido (fail-secure)
}

// Mesma política de resiliência para o CessError (mesma semântica de status que
// o ApiError — ver i_cess_gateway.h: status 0 = pré-transporte; 5xx = transitório;
// 4xx/negócio = permanente). Mantém uma única regra de classificação no Mid.
[[nodiscard]] StepErrorKind classify_cess_error(const CessError& e) noexcept {
    if (e.status_code == 0) {
        return StepErrorKind::NetworkUnavailable;
    }
    if (e.status_code >= 500) {
        return StepErrorKind::Transient;
    }
    return StepErrorKind::Permanent;
}

}  // namespace

SignOrchestrator::SignOrchestrator(bids::core::IBirdIdGateway& bird,
                                   bids::core::ICessGateway& cess,
                                   bids::core::ISecretStore& secrets,
                                   bids::core::IClock& clock,
                                   bids::platform::ILogger& logger,
                                   OrchestratorConfig config) noexcept
    : bird_(bird),
      cess_(cess),
      secrets_(secrets),
      clock_(clock),
      logger_(logger),
      config_(config) {}

bool SignOrchestrator::is_cancelled(const std::stop_token& stop) noexcept {
    return stop.stop_requested();
}

StepError SignOrchestrator::cancelled_error() {
    // Cancelamento é modelado como StepError→Error (§4): sem FlowState::Cancelled.
    // compensatable=true: o caminho de cancelamento passa pela MESMA compensação
    // + zeragem do caminho de erro (§4/§6).
    return StepError{StepErrorKind::Transient, "Operacao cancelada pelo usuario",
                     true};
}

bool SignOrchestrator::deadline_exceeded(
    std::chrono::system_clock::time_point deadline) const noexcept {
    // total_deadline == 0 desliga o watchdog (deadline == start). Só estoura com
    // teto positivo e o relógio (IClock) tendo passado dele.
    return config_.total_deadline.count() > 0 && clock_.now() >= deadline;
}

StepError SignOrchestrator::deadline_error() {
    // Watchdog global (§10.2: 5 min). Transient + compensável: o usuário pode
    // tentar de novo e o caminho passa pela compensação/zeragem (§4/§6).
    return StepError{StepErrorKind::Transient,
                     "Tempo excedido. Tente novamente.", true};
}

void SignOrchestrator::emit(FlowState& current,
                            FlowState target,
                            double fraction,
                            std::string message,
                            const ProgressCallback& progress,
                            int poll_attempt) const {
    // Programação defensiva (Q5(a)): uma transição ilegal é bug de orquestração,
    // não erro de negócio. Se ocorrer, registra e NÃO emite (preserva `current`).
    if (!bids::core::can_transition(current, target)) {
        logger_.error("SignOrchestrator: transicao de estado ilegal bloqueada "
                      "(bug de orquestracao)");
        return;
    }
    current = target;
    if (progress) {
        ProgressEvent ev;
        ev.state = target;
        ev.fraction = fraction;
        ev.message = std::move(message);
        ev.poll_attempt = poll_attempt;
        progress(ev);
    }
}

std::expected<SignOrchestrator::SessionState, StepError>
SignOrchestrator::authenticate(SignFlowRequest& request,
                               FlowState& current,
                               const ProgressCallback& progress,
                               const std::stop_token& stop) {
    // --- Caminho A: sessão reaproveitada do keyring (G8 / ADR-008) ----------
    if (std::holds_alternative<ReusableSession>(request.session)) {
        auto& reusable = std::get<ReusableSession>(request.session);
        // Atalho da máquina de estados (§1.3): pula Authenticating.
        emit(current, FlowState::PreparingTransaction, 0.10,
             "Usando sessao ativa", progress);
        // Ponto de checagem de cancelamento APÓS a primeira transição (§4): o
        // estado corrente nunca é Idle quando se aborta (Idle->Error é ilegal).
        if (is_cancelled(stop)) {
            return std::unexpected(cancelled_error());
        }
        SessionState state;
        state.access_token = std::move(reusable.access_token);
        state.authorization = std::move(reusable.authorization);
        state.provider = std::move(reusable.provider);
        state.created_this_flow = false;  // pertence ao usuario → NUNCA revoga
        logger_.info("SignOrchestrator: sessao reaproveitada (sem novo login)");
        return state;
    }

    // --- Caminho B: autenticar agora (CPF+OTP via pwd_authorize) ------------
    auto& login = std::get<PasswordLogin>(request.session);
    emit(current, FlowState::Authenticating, 0.05, "Autenticando", progress);

    // Cancelamento antes de tocar a rede (§4): aborta sem chamar o gateway.
    if (is_cancelled(stop)) {
        return std::unexpected(StepError{
            StepErrorKind::Transient, "Operacao cancelada pelo usuario", true});
    }

    // Monta o request movendo os segredos do login (move-only — ADR-006).
    bids::core::PwdAuthorizeRequest req;
    req.client_id = std::move(login.client_id);
    req.client_secret = std::move(login.client_secret);
    req.cpf = std::move(login.cpf);
    req.otp = std::move(login.otp);
    req.provider = std::move(login.provider);
    req.scope = "signature_session";  // ADR-008: reutilizável p/ desktop

    auto auth = bird_.pwd_authorize(req, stop);  // S15: stop ponta-a-ponta
    if (!auth) {
        // NÃO loga o ApiError.body cru (pode conter eco de credencial); loga só
        // o status e uma nota sanitizada. O usuário recebe mensagem sem jargão.
        logger_.warn("SignOrchestrator: falha na autenticacao (status " +
                     std::to_string(auth.error().status_code) + ")");
        return std::unexpected(StepError{
            classify_api_error(auth.error()),
            "Nao foi possivel autenticar. Verifique CPF/OTP e a conexao.",
            false});
    }

    // Token OK → C1 a seguir.
    emit(current, FlowState::PreparingTransaction, 0.10,
         "Autenticado", progress);
    SessionState state;
    state.access_token = std::move(auth->access_token);
    state.authorization = std::move(auth->authorization);
    state.provider = std::move(auth->provider);
    state.expires_in = auth->expires_in;  // p/ compor expires_at na persistência (F9)
    state.created_this_flow = true;  // criado NESTE fluxo → candidato a revoke (F9)
    logger_.info("SignOrchestrator: autenticado com sucesso (sessao nova)");
    return state;
}

// --- Etapa 4 (F5): C1 create_transaction -----------------------------------
std::expected<void, StepError>
SignOrchestrator::create_transaction(const SignFlowRequest& request,
                                     bids::core::TransactionContext& ctx,
                                     const std::stop_token& stop) {
    bids::core::CreateTransactionRequest req;
    req.certificate_alias = request.certificate_alias;  // G5
    req.type = request.document.type;                   // G4
    // policy AD_RB e hash_algorithm SHA256 são defaults do Back (ADR-013); não
    // sobrescrevemos. signature_settings (G9) só faz sentido p/ PDF — o Back
    // ignora para tipos não-PDF (ver cess_gateway.cpp), mas só repassamos quando
    // presente para manter o request limpo.
    if (request.signature_settings.has_value()) {
        req.signature_settings = *request.signature_settings;
    }

    auto resp = cess_.create_transaction(req, stop);  // S15: stop ponta-a-ponta
    if (!resp) {
        logger_.warn("SignOrchestrator: falha ao criar transacao no CESS (status " +
                     std::to_string(resp.error().status_code) + ")");
        return std::unexpected(StepError{
            classify_cess_error(resp.error()),
            "Nao foi possivel iniciar a assinatura. Tente novamente.",
            true});  // compensável (passiva: o TCN expira sozinho — §2.2)
    }

    ctx.tcn = std::move(resp->tcn);
    ctx.certificate_alias = std::move(resp->certificate_alias);
    // tcn é UUID (não-segredo) — pode ir ao log p/ correlação (ADR-006).
    logger_.info("SignOrchestrator: transacao criada (tcn=" + ctx.tcn + ")");
    return {};
}

// --- Etapa 5 (F5): C2 upload_document ---------------------------------------
std::expected<void, StepError>
SignOrchestrator::upload(const SignFlowRequest& request,
                         const bids::core::TransactionContext& ctx,
                         const std::stop_token& stop) {
    // O contrato da porta recebe file_path por string_view; a impl converte o
    // path. eot default "default"/"eot" é tratado na borda do gateway (C2). Um
    // documento por fluxo no 1.0 (lote = I2 pós-1.0) → sig_id "default".
    const std::string file_path = request.document.path.string();
    // S15: repassa o stop (upload é a transferência mais longa → mais importante
    // de cancelar em curso). sig_id explícito p/ posicionar o stop como 4º arg.
    auto resp = cess_.upload_document(ctx.tcn, file_path, "default", stop);
    if (!resp) {
        logger_.warn("SignOrchestrator: falha no upload do documento (status " +
                     std::to_string(resp.error().status_code) + ")");
        return std::unexpected(StepError{
            classify_cess_error(resp.error()),
            "Nao foi possivel enviar o documento. Verifique o arquivo e a conexao.",
            true});  // compensável (passiva — §2.2)
    }
    logger_.info("SignOrchestrator: documento enviado (tcn=" + ctx.tcn +
                 ", eot=" + (resp->eot ? "true" : "false") + ")");
    return {};
}

namespace {

// O documento alvo do fluxo (1 documento por fluxo no 1.0 — lote = I2 pós-1.0).
// Preferimos id==0 (o que o app enviou em sig_id "default"); na ausência, o
// primeiro. nullptr se a lista estiver vazia.
[[nodiscard]] const bids::core::CessDocument*
target_document(const bids::core::TransactionStatus& st) noexcept {
    for (const auto& d : st.documents) {
        if (d.id == 0) {
            return &d;
        }
    }
    return st.documents.empty() ? nullptr : &st.documents.front();
}

// prepared_hash pronto? (documento alvo existe e tem hash não-vazio). O `status`
// textual do CESS (PENDING/SIGNED/...) é informativo; a CONDIÇÃO de parada por
// sucesso é o hash não-vazio (o que a etapa C4 precisa) — robusto à anomalia de
// status do CESS (ver §11.1 risco 1).
[[nodiscard]] bool hash_ready(const bids::core::TransactionStatus& st) noexcept {
    const auto* d = target_document(st);
    return d != nullptr && !d->prepared_hash.empty();
}

}  // namespace

// --- Etapa 6 (F6): C3 get_transaction com POLLING do prepared_hash ----------
std::expected<void, StepError>
SignOrchestrator::poll_prepared_hash(
    bids::core::TransactionContext& ctx, const std::stop_token& stop,
    std::chrono::system_clock::time_point deadline) {
    const bool has_deadline = config_.total_deadline.count() > 0;

    std::chrono::milliseconds delay = config_.poll_initial_delay;
    const int max_attempts = std::max(1, config_.poll_max_attempts);

    for (int attempt = 1; attempt <= max_attempts; ++attempt) {
        // Watchdog global (§10.2/F11): se já estourou o deadline antes de tentar,
        // aborta como timeout (mesma forma do estouro de tentativas).
        if (has_deadline && clock_.now() >= deadline) {
            logger_.warn("SignOrchestrator: tempo total excedido durante o "
                         "preparo do documento");
            return std::unexpected(StepError{
                StepErrorKind::Transient,
                "Tempo excedido ao preparar o documento. Tente novamente.", true});
        }

        auto resp = cess_.get_transaction(ctx.tcn, stop);  // S15: stop no GET
        if (resp) {
            if (hash_ready(*resp)) {
                ctx.documents = std::move(resp->documents);
                logger_.info("SignOrchestrator: prepared_hash pronto (tcn=" +
                             ctx.tcn + ", tentativa " + std::to_string(attempt) +
                             ")");
                return {};
            }
            // Ainda PENDING (sem hash): segue para o backoff e re-tenta.
        } else {
            // Erro de transporte/HTTP. Só o GET idempotente é retentável, e só se
            // o erro for retentável (Q5(a)/is_retryable — fail-secure).
            const StepErrorKind kind = classify_cess_error(resp.error());
            if (!bids::core::is_retryable(kind)) {
                logger_.warn("SignOrchestrator: falha definitiva ao consultar a "
                             "transacao (status " +
                             std::to_string(resp.error().status_code) + ")");
                return std::unexpected(StepError{
                    kind,
                    "Nao foi possivel preparar o documento. Tente novamente.",
                    true});
            }
            logger_.info("SignOrchestrator: erro transitorio ao consultar a "
                         "transacao; re-tentando (tentativa " +
                         std::to_string(attempt) + ")");
            // erro retentável: cai no backoff e re-tenta.
        }

        // Não foi a última tentativa: espera o backoff e checa cancelamento.
        if (attempt < max_attempts) {
            // Espera o backoff. Nos testes delay=0ms ⇒ sem espera real (não
            // dormimos de verdade — o tempo é controlado pelo IClock/§F11). Em
            // produção é uma espera curta e crescente (jitter implícito do agendador).
            if (delay.count() > 0) {
                std::this_thread::sleep_for(delay);
                // backoff exponencial saturado em poll_max_delay (§5.2).
                delay = std::min(delay * 2, config_.poll_max_delay);
            }
            // Cancelamento cooperativo ENTRE tentativas (§4): aborta sem nova
            // chamada de rede.
            if (is_cancelled(stop)) {
                return std::unexpected(cancelled_error());
            }
            // Watchdog também após a espera (a espera pode ter cruzado o deadline).
            if (has_deadline && clock_.now() >= deadline) {
                logger_.warn("SignOrchestrator: tempo total excedido durante o "
                             "preparo do documento");
                return std::unexpected(StepError{
                    StepErrorKind::Transient,
                    "Tempo excedido ao preparar o documento. Tente novamente.",
                    true});
            }
        }
    }

    // Esgotou as tentativas sem o hash ficar pronto.
    logger_.warn("SignOrchestrator: prepared_hash nao ficou pronto apos " +
                 std::to_string(max_attempts) + " tentativas");
    return std::unexpected(StepError{
        StepErrorKind::Transient,
        "O documento demorou demais para ficar pronto. Tente novamente.", true});
}

namespace {

// Documento alvo dentro do contexto acumulado (mesma regra de target_document:
// id==0 preferido, senão o primeiro). nullptr se vazio.
[[nodiscard]] const bids::core::CessDocument*
target_document_ctx(const bids::core::TransactionContext& ctx) noexcept {
    for (const auto& d : ctx.documents) {
        if (d.id == 0) {
            return &d;
        }
    }
    return ctx.documents.empty() ? nullptr : &ctx.documents.front();
}

// Algum documento da resposta já está SIGNED? (guard de idempotência — §2.3).
[[nodiscard]] bool already_signed(const bids::core::TransactionStatus& st) noexcept {
    const auto* d = target_document(st);
    return d != nullptr && d->status == "SIGNED";
}

}  // namespace

// --- Etapa 7 (F7): C4 sign_hash no Bird-ID ----------------------------------
std::expected<void, StepError>
SignOrchestrator::sign_hash(const SessionState& session,
                            bids::core::TransactionContext& ctx,
                            const std::stop_token& stop) {
    const auto* doc = target_document_ctx(ctx);
    if (doc == nullptr || doc->prepared_hash.empty()) {
        // Defensivo: o polling deveria garantir o hash; se chegou aqui sem ele, é
        // bug de orquestração (não erro de negócio). Fail-secure.
        logger_.error("SignOrchestrator: sign_hash sem prepared_hash (bug de "
                      "orquestracao)");
        return std::unexpected(StepError{
            StepErrorKind::Permanent,
            "Falha interna ao preparar a assinatura.", false});
    }

    bids::core::SignHashRequest req;
    // Cópia protegida do token de sessão: novo SecureString (mlock'd) a partir do
    // view; zera ao destruir o request. NÃO movemos o token de sessão (ele é
    // necessário depois para o revoke condicional — §2.2/§6).
    req.access_token = bids::shared::SecureString{session.access_token.view()};
    req.certificate_alias = ctx.certificate_alias;
    req.hash = doc->prepared_hash;
    // hash_algorithm OID SHA-256 e signature_format "CMS" (detached, p/ o join)
    // são defaults do Back; não sobrescrevemos.

    auto resp = bird_.sign_hash(req, stop);  // S15: stop ponta-a-ponta
    if (!resp) {
        logger_.warn("SignOrchestrator: falha na assinatura do hash (status " +
                     std::to_string(resp.error().status_code) + ")");
        return std::unexpected(StepError{
            classify_api_error(resp.error()),
            "Nao foi possivel assinar o documento. Tente novamente.", true});
    }

    // Guarda a raw_signature (SEGREDO — ADR-006) no contexto, na MESMA ordem de
    // documents. Move-only: zera na destruição do contexto (§6). Um documento no
    // 1.0 → uma assinatura.
    ctx.raw_signatures.clear();
    ctx.raw_signatures.push_back(std::move(resp->raw_signature));
    logger_.info("SignOrchestrator: hash assinado pelo Bird-ID (tcn=" + ctx.tcn +
                 ")");
    return {};
}

// --- Etapa 8 (F7): C5 join_signature com GUARD de idempotência (§2.3) -------
std::expected<void, StepError>
SignOrchestrator::join_with_idempotency(bids::core::TransactionContext& ctx,
                                        const std::stop_token& stop) {
    const auto* doc = target_document_ctx(ctx);
    if (doc == nullptr || ctx.raw_signatures.empty()) {
        logger_.error("SignOrchestrator: join sem raw_signature (bug de "
                      "orquestracao)");
        return std::unexpected(StepError{
            StepErrorKind::Permanent, "Falha interna ao juntar a assinatura.",
            false});
    }
    const int doc_id = doc->id;

    // Monta o request de join uma única vez e o REUSA nas re-tentativas (§2.3): a
    // raw_signature vive em memória; não se re-assina. SecureString é move-only, e
    // o gateway recebe o request por const& — então construímos uma cópia
    // protegida da raw_signature aqui (zera com o request ao fim da função).
    bids::core::JoinSignatureRequest req;
    {
        bids::core::SignaturePart part{doc_id};
        part.raw_signature =
            bids::shared::SecureString{ctx.raw_signatures.front().view()};
        req.parts.push_back(std::move(part));
    }
    // certificates: a cadeia PEM iria aqui (de certificate_discovery / A5). No
    // 1.0 o CESS já tem o certificado da sessão; deixamos vazio (o gateway monta
    // o corpo sem a cadeia quando ausente). Ponto de extensão documentado.

    // Pequeno número de tentativas do join, tornado seguro pelo guard (§2.3):
    // a cada falha transiente, um GET confirma se já está SIGNED (effectively-once);
    // se não, re-tenta o join reusando a mesma raw_signature.
    constexpr int kMaxJoinAttempts = 3;
    std::chrono::milliseconds delay = config_.poll_initial_delay;

    for (int attempt = 1; attempt <= kMaxJoinAttempts; ++attempt) {
        auto resp = cess_.join_signature(ctx.tcn, req, stop);  // S15: stop no join
        if (resp) {
            logger_.info("SignOrchestrator: assinatura juntada (tcn=" + ctx.tcn +
                         ", tentativa " + std::to_string(attempt) + ")");
            return {};
        }

        const StepErrorKind kind = classify_cess_error(resp.error());
        if (!bids::core::is_retryable(kind)) {
            // Falha definitiva (4xx/negócio): aborta sem guard (fail-secure).
            logger_.warn("SignOrchestrator: falha definitiva ao juntar a "
                         "assinatura (status " +
                         std::to_string(resp.error().status_code) + ")");
            return std::unexpected(StepError{
                kind, "Nao foi possivel concluir a assinatura. Tente novamente.",
                true});
        }

        // Falha TRANSIENTE: guard de idempotência (§2.3). A resposta pode ter se
        // perdido com o servidor JÁ tendo assinado. GET confirma:
        logger_.info("SignOrchestrator: join transitorio; verificando se o "
                     "documento ja foi assinado (guard de idempotencia)");
        auto check = cess_.get_transaction(ctx.tcn, stop);  // S15: stop no guard
        if (check && already_signed(*check)) {
            // effectively-once: o servidor já assinou. PULA o re-join e segue.
            logger_.info("SignOrchestrator: documento ja estava assinado "
                         "(effectively-once); join concluido sem re-tentar");
            return {};
        }

        // Ainda não assinado (ou o GET de guard falhou). Se não foi a última
        // tentativa, espera o backoff, checa cancelamento e re-tenta o join.
        if (attempt < kMaxJoinAttempts) {
            if (delay.count() > 0) {
                std::this_thread::sleep_for(delay);
                delay = std::min(delay * 2, config_.poll_max_delay);
            }
            if (is_cancelled(stop)) {
                return std::unexpected(cancelled_error());
            }
        }
    }

    logger_.warn("SignOrchestrator: nao foi possivel juntar a assinatura apos " +
                 std::to_string(kMaxJoinAttempts) + " tentativas");
    return std::unexpected(StepError{
        StepErrorKind::Transient,
        "Nao foi possivel concluir a assinatura. Tente novamente.", true});
}

// --- Etapa 9 (F8): C6 download_document (API evoluída §10.1) ----------------
std::expected<void, StepError>
SignOrchestrator::download(const SignFlowRequest& request,
                           const bids::core::TransactionContext& ctx,
                           SignFlowResult& out, const std::stop_token& stop) {
    namespace fs = std::filesystem;

    const auto* doc = target_document_ctx(ctx);
    if (doc == nullptr) {
        logger_.error("SignOrchestrator: download sem documento no contexto (bug "
                      "de orquestracao)");
        return std::unexpected(StepError{
            StepErrorKind::Permanent, "Falha interna ao salvar o documento.",
            false});
    }

    // Nome do arquivo a salvar: o usuário pode ter renomeado no save (G7); senão,
    // usa o original_file_name vindo do CESS; fallback final = nome do arquivo de
    // origem. Este nome é NÃO-confiável (a defesa CWE-22 está na borda do Back —
    // F8/§10.1). Aqui só escolhemos a fonte.
    std::string filename = request.override_file_name.value_or(
        doc->original_file_name.empty() ? request.document.file_name()
                                        : doc->original_file_name);

    // Defense-in-depth no Mid (§10.1): resolve/valida a base CONFIÁVEL 1x. Realpath
    // (weakly_canonical) + exige diretório real, recusando uma base que não existe
    // ou um symlink que aponte p/ fora ANTES de baixar PII. O Back ainda aplica a
    // contenção fail-secure (defesa dupla) — mas validar a base aqui evita gastar
    // o download e concentra a regra de "base confiável" no orquestrador.
    std::error_code ec;
    const fs::path canon_base =
        fs::weakly_canonical(request.destination_dir, ec);
    if (ec || canon_base.empty() || !fs::is_directory(canon_base, ec)) {
        logger_.warn("SignOrchestrator: diretorio de destino invalido ou "
                     "inexistente");
        return std::unexpected(StepError{
            StepErrorKind::Permanent,
            "A pasta de destino e invalida. Escolha outra pasta.", false});
    }

    // C6 com a API evoluída: base confiável (resolvida) + filename não-confiável.
    // S15: repassa o stop (download é transferência longa → cancelável em curso).
    auto r = cess_.download_document(ctx.tcn, doc->id, canon_base.string(),
                                     filename, stop);
    if (!r) {
        logger_.warn("SignOrchestrator: falha ao baixar o documento assinado "
                     "(status " + std::to_string(r.error().status_code) + ")");
        return std::unexpected(StepError{
            classify_cess_error(r.error()),
            "Nao foi possivel salvar o documento assinado. Tente novamente.",
            true});  // C6 é compensável-local (o Back remove o parcial; §2.2)
    }

    // Resultado (sem segredo — §6/ADR-006): caminho salvo + correlação. O
    // saved_path é o destino aparente (base/filename); o Back gravou no caminho
    // canônico equivalente.
    out.saved_path = canon_base / fs::path{filename};
    out.checksum = doc->prepared_checksum;
    out.certificate_alias = ctx.certificate_alias;
    out.tcn = ctx.tcn;
    logger_.info("SignOrchestrator: documento assinado salvo (tcn=" + ctx.tcn +
                 ")");
    return {};
}

// --- Compensação SAGA reversa (§2 / F9) -------------------------------------
void SignOrchestrator::compensate(const SessionState& session) {
    // Revoke CONDICIONAL (§2.2/ADR-005/008): revoga SOMENTE o token criado NESTE
    // fluxo. Um token reaproveitado (ReusableSession/G8) pertence ao usuário e
    // vale p/ próximos fluxos → NUNCA revoga. Artefatos do CESS (TCN, arquivos)
    // são deixados EXPIRAR (compensação passiva — não há delete no contrato).
    if (!session.created_this_flow) {
        return;  // sessão reaproveitada: nada a compensar (passivo)
    }
    if (session.access_token.empty()) {
        return;  // sem token materializado: nada a revogar
    }
    // O revoke é best-effort: a falha não tem ação de recuperação (o token expira
    // pelo lifetime de qualquer forma). Loga sem vazar o token (ADR-006).
    // S15: a compensação NÃO recebe o stop_token do fluxo de propósito — a limpeza
    // (revoke) deve rodar mesmo quando o usuário cancelou; cancelá-la pelo mesmo
    // token deixaria a sessão órfã. Usa o default {} (sem cancelamento).
    auto r = cess_.revoke_session(session.access_token);
    if (!r) {
        logger_.warn("SignOrchestrator: revoke da sessao falhou (status " +
                     std::to_string(r.error().status_code) +
                     "); o token expira pelo lifetime");
        return;
    }
    logger_.info("SignOrchestrator: sessao revogada na compensacao");
}

// --- Persistência da sessão no keyring (F9 / ADR-006/008) -------------------
void SignOrchestrator::persist_session(const SessionState& session) {
    // Só persistimos token criado NESTE fluxo (signature_session reutilizável —
    // ADR-008). Token reusado já está no keyring (não re-grava). Sem token, nada.
    if (!session.created_this_flow || session.access_token.empty()) {
        return;
    }

    // expires_at absoluto = agora (IClock) + expires_in. Persistimos como epoch
    // seconds numa chave separada; o G8 (LoginView) lê ambas e reconstrói o
    // OAuthToken para checar is_valid_at. NUNCA grava em arquivo de texto — só no
    // keyring (ISecretStore); se o keyring estiver indisponível, degrada (loga e
    // segue: a assinatura já foi concluída).
    const auto expires_at = clock_.now() + std::chrono::seconds{session.expires_in};
    const auto epoch_seconds =
        std::chrono::duration_cast<std::chrono::seconds>(
            expires_at.time_since_epoch())
            .count();

    auto w1 = secrets_.write(kSessionTokenKey, session.access_token.view());
    if (!w1) {
        // NÃO loga o valor (ADR-006); só o fato e o tipo de erro.
        logger_.warn("SignOrchestrator: nao foi possivel salvar a sessao no "
                     "keyring; a assinatura foi concluida mesmo assim");
        return;
    }
    auto w2 =
        secrets_.write(kSessionExpiresAtKey, std::to_string(epoch_seconds));
    if (!w2) {
        // Token gravado mas sem validade: remove o token p/ não deixar uma sessão
        // sem expires_at (fail-secure — uma sessão sem validade seria ambígua). O
        // rollback é best-effort; se ELE falhar, registra (não há mais o que fazer
        // — a próxima sessão sobrescreve a chave; o G8 checa expires_at de todo modo).
        if (auto rollback = secrets_.remove(kSessionTokenKey); !rollback) {
            logger_.warn("SignOrchestrator: rollback do token no keyring tambem "
                         "falhou; G8 validara por expires_at ausente");
        }
        logger_.warn("SignOrchestrator: nao foi possivel salvar a validade da "
                     "sessao no keyring; sessao nao persistida");
        return;
    }

    // S13 — authorization (VCSchema, SEGREDO) + provider (não-secreto). São
    // COMPLEMENTARES: a sessão (token+expires_at) já está válida acima; se estes
    // não gravarem, NÃO invalidamos a sessão (degradação: uma reutilização futura
    // pode chegar sem authorization e o CESS recusar — preferível a perder a
    // sessão recém-criada). Só gravamos o authorization quando não-vazio (um
    // caminho QR pode tê-lo vazio); o provider grava mesmo vazio (sobrescreve
    // resíduo de sessão anterior). NUNCA loga o valor do authorization (ADR-006).
    if (!session.authorization.empty()) {
        if (auto wa = secrets_.write(kSessionAuthorizationKey,
                                     session.authorization);
            !wa) {
            logger_.warn("SignOrchestrator: nao foi possivel salvar o "
                         "authorization da sessao no keyring (reutilizacao pode "
                         "exigir novo login no CESS)");
        }
    }
    if (auto wp = secrets_.write(kSessionProviderKey, session.provider); !wp) {
        logger_.warn("SignOrchestrator: nao foi possivel salvar o provider da "
                     "sessao no keyring");
    }

    logger_.info("SignOrchestrator: sessao persistida no keyring (reutilizavel)");
}

std::expected<SignFlowResult, StepError>
SignOrchestrator::run(SignFlowRequest request,
                      const ProgressCallback& progress,
                      std::stop_token stop) {
    // Estado corrente da máquina (§1): toda transição passa por emit(), que a
    // valida contra can_transition (Q5(a)). Variável LOCAL: a zeragem dos
    // segredos (request + session_state + futuro TransactionContext) é por RAII
    // ao sair desta função, em QUALQUER caminho (sucesso/erro/unwinding — §6).
    FlowState current = FlowState::Idle;

    // --- Etapa 2: autenticação (F4) -----------------------------------------
    auto session = authenticate(request, current, progress, stop);
    if (!session) {
        // A auth define o estado corrente (Authenticating ou PreparingTransaction
        // p/ sessão reusada cancelada); abortar leva a Error (transição legal a
        // partir de qualquer estado de trabalho).
        emit(current, FlowState::Error, 1.0, session.error().message, progress);
        return std::unexpected(session.error());
    }

    // Mantém a sessão viva no escopo de run() (zeragem RAII ao fim — §6). A flag
    // created_this_flow governa o revoke condicional da compensação (F9).
    SessionState session_state = std::move(*session);

    // S13 — propaga a credencial da sessão ao CESS ANTES de qualquer chamada CESS
    // (C1–C6). Sem isso, create_transaction/upload/... sairiam sem Authorization em
    // produção. Passa o authorization PRONTO (VCSchema, de A2/keyring); quando
    // vazio, o gateway cai no Bearer <token>. Cópia protegida do token via
    // SecureString{...view()} (mesmo padrão de sign_hash — NÃO movemos o token, que
    // segue necessário para o revoke condicional na compensação, §2.2/§6). O
    // authorization é SEGREDO (embute o token) — nunca logado (ADR-006).
    cess_.set_session_auth(
        bids::shared::SecureString{session_state.access_token.view()},
        session_state.authorization);

    // Contexto acumulado da SAGA: tcn (C1), documents+prepared_hash (C3),
    // raw_signatures (C4). Variável LOCAL move-only: as raw_signatures (SEGREDO)
    // zeram na destruição em QUALQUER caminho de saída (sucesso/erro/unwinding —
    // §6/ADR-006). Junto com session_state, é a base da zeragem determinística.
    bids::core::TransactionContext ctx;

    // Watchdog global (§10.2/F11): deadline absoluto = agora + total_deadline.
    // Medido pelo IClock (injetável → testável sem esperar 5 min). total_deadline
    // == 0 desliga o teto (sem deadline; usado em testes que não exercem o watchdog).
    const auto deadline = clock_.now() + config_.total_deadline;

    // Helper de aborto: emite Error (sanitizado), dispara a compensação reversa
    // (§2) — que inclui o revoke condicional e deixa os artefatos do CESS expirar
    // — e devolve o StepError. Os segredos zeram via RAII ao retornar (§6). Todo
    // caminho de falha/cancelamento/tempo-excedido passa por aqui (sem atalho que
    // pule a compensação/zeragem — §4).
    auto fail = [&](StepError err) -> std::expected<SignFlowResult, StepError> {
        emit(current, FlowState::Error, 1.0, err.message, progress);
        compensate(session_state);
        return std::unexpected(std::move(err));
    };

    // Ponto de checagem ENTRE etapas (§4 + §10.2): cancelamento cooperativo E
    // watchdog global de tempo. Granularidade fina sem poluir: chamado em cada gap.
    // Devolve um std::optional com o resultado de fail() se deve abortar; nullopt
    // se está tudo certo p/ prosseguir. (O cancelamento tem prioridade na mensagem.)
    auto checkpoint = [&]() -> std::optional<std::expected<SignFlowResult, StepError>> {
        if (is_cancelled(stop)) {
            return fail(cancelled_error());
        }
        if (deadline_exceeded(deadline)) {
            logger_.warn("SignOrchestrator: tempo total excedido (watchdog global)");
            return fail(deadline_error());
        }
        return std::nullopt;
    };

    if (auto abort = checkpoint()) {
        return std::move(*abort);
    }

    // --- Etapa 4: C1 create_transaction (F5) --------------------------------
    // S15: o MESMO stop_token do run() flui a cada etapa de rede; uma transferência
    // em curso aborta no cancelamento (ADR-004), não só ENTRE etapas (checkpoint).
    if (auto r = create_transaction(request, ctx, stop); !r) {
        return fail(std::move(r).error());
    }
    if (auto abort = checkpoint()) {
        return std::move(*abort);
    }

    // --- Etapa 5: C2 upload_document (F5) ------------------------------------
    emit(current, FlowState::Uploading, 0.25, "Enviando o documento", progress);
    if (auto r = upload(request, ctx, stop); !r) {
        return fail(std::move(r).error());
    }
    if (auto abort = checkpoint()) {
        return std::move(*abort);
    }

    // --- Etapa 6: C3 polling do prepared_hash (F6) ---------------------------
    // O polling tem seu PRÓPRIO watchdog interno (entre tentativas), além deste.
    emit(current, FlowState::GettingHash, 0.45, "Preparando o documento", progress);
    if (auto r = poll_prepared_hash(ctx, stop, deadline); !r) {
        return fail(std::move(r).error());
    }
    if (auto abort = checkpoint()) {
        return std::move(*abort);
    }

    // --- Etapa 7: C4 sign_hash no Bird-ID (F7) -------------------------------
    emit(current, FlowState::SigningHash, 0.65, "Assinando o documento", progress);
    if (auto r = sign_hash(session_state, ctx, stop); !r) {
        return fail(std::move(r).error());
    }
    if (auto abort = checkpoint()) {
        return std::move(*abort);
    }

    // --- Etapa 8: C5 join_signature com guard de idempotência (F7) -----------
    emit(current, FlowState::JoiningSignature, 0.80, "Finalizando a assinatura",
         progress);
    if (auto r = join_with_idempotency(ctx, stop); !r) {
        return fail(std::move(r).error());
    }
    if (auto abort = checkpoint()) {
        return std::move(*abort);
    }

    // --- Etapa 9: C6 download_document (F8) ----------------------------------
    emit(current, FlowState::Downloading, 0.92, "Salvando o documento assinado",
         progress);
    SignFlowResult result;
    if (auto r = download(request, ctx, result, stop); !r) {
        return fail(std::move(r).error());
    }

    // --- Sucesso: Done -------------------------------------------------------
    // O fluxo concluiu. O token, se criado neste fluxo, NÃO é revogado (a sessão
    // signature_session é reutilizável — ADR-008) — em vez disso é persistido no
    // keyring (F9). Falha de keyring degrada (loga e segue): a assinatura já está
    // pronta. Os segredos do contexto (raw_signatures) e o token em memória zeram
    // via RAII ao retornar (§6).
    persist_session(session_state);
    emit(current, FlowState::Done, 1.0, "Documento assinado com sucesso", progress);
    logger_.info("SignOrchestrator: fluxo concluido com sucesso (tcn=" +
                 result.tcn + ")");
    return result;
}

}  // namespace bids::app
