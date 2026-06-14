// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F3/F4 — SignOrchestrator: esqueleto da SAGA + etapa de autenticação.
//
// Escopo desta entrega (bloco F1–F4 do design doc i1-orquestrador.md):
//   - F3: construção, run() executável, emit() defensivo (valida transições
//         contra a autoridade canônica can_transition — Q5(a)).
//   - F4: etapa de autenticação (ReusableSession reusa sessão; PasswordLogin
//         chama pwd_authorize). Registra `created_this_flow` para o revoke
//         CONDICIONAL da compensação (a EXECUÇÃO do revoke + persistência no
//         keyring é a fatia F9 — ver TODO abaixo).
//
// Pendente (fatias F5–F11, fora deste bloco):
//   - C1 create / C2 upload / C3 polling / C4 sign / C5 join / C6 download;
//   - compensação reversa completa + revoke condicional + persistência keyring;
//   - cancelamento ponta-a-ponta (stop_token propagado aos gateways) + deadline.
// Até lá, após a auth ter sucesso e transitar a PreparingTransaction, run()
// devolve um StepError "etapa nao implementada" (placeholder honesto de F3).

#include "app/sign_orchestrator.h"

#include <string>
#include <utility>
#include <variant>

#include "core/interfaces/i_bird_id_gateway.h"
#include "core/models/flow_state.h"
#include "core/models/flow_state_machine.h"
#include "platform/logger.h"

namespace bids::app {

namespace {

using bids::core::ApiError;
using bids::core::FlowState;
using bids::core::StepError;
using bids::core::StepErrorKind;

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
            return std::unexpected(StepError{
                StepErrorKind::Transient, "Operacao cancelada pelo usuario", true});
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

    auto auth = bird_.pwd_authorize(req);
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
    state.created_this_flow = true;  // criado NESTE fluxo → candidato a revoke (F9)
    // TODO(F9): persistir access_token+expires_at no keyring (ISecretStore) via
    // clock_.now()+expires_in; e, na compensação, revogar SE created_this_flow e
    // a sessão não for reaproveitada (revoke condicional — §2.2/§6).
    logger_.info("SignOrchestrator: autenticado com sucesso (sessao nova)");
    return state;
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

    // --- Etapas 4–9 (C1–C6): fatias F5–F11 ----------------------------------
    // Placeholder honesto: a auth concluiu e o estado é PreparingTransaction; as
    // demais etapas ainda não existem nesta fatia. NÃO emite Error aqui (o fluxo
    // não falhou — está incompleto); devolve um StepError de "não implementado"
    // para o chamador, sem fingir sucesso.
    (void)session_state;  // F9 consumirá (keyring + revoke condicional)
    logger_.info("SignOrchestrator: autenticacao concluida; etapas C1+ pendentes "
                 "(fatias F5+)");
    return std::unexpected(StepError{
        StepErrorKind::Permanent,
        "Fluxo de assinatura ainda nao implementado a partir de C1 (fatias F5+).",
        false});
}

}  // namespace bids::app
