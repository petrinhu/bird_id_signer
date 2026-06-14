// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// I1 — Orquestrador concreto da SAGA de assinatura (Mid / src/app/).
//
// Implementa ISignOrchestrator. Recebe as PORTAS por referência (injeção de
// dependência — ADR-001): testável sem rede/relógio/keyring (F4b). NÃO inclui
// gtkmm. NÃO possui as portas (não-owning refs); o tempo de vida é garantido por
// quem a constrói (a composição-raiz em main.cpp / MainWindow).
//
// A SAGA é síncrona dentro da thread chamadora (§7): sem corrotinas, sem
// callbacks aninhados — legível e fácil de testar. Cada etapa é uma função
// privada que retorna std::expected<void, StepError> (ADR-005) e escreve seu
// resultado no estado local de run(). Toda zeragem de segredo é por RAII em
// escopo local de run() (§6): cobre sucesso, erro, cancelamento e unwinding.
//
// run() executa o fluxo completo (fatias F4–F11 do design doc i1-orquestrador):
//   auth (F4) → C1 create (F5) → C2 upload (F5) → C3 polling do prepared_hash
//   (F6) → C4 sign_hash (F7) → C5 join com guard de idempotência (F7) → C6
//   download com a API evoluída §10.1 (F8) → Done.
// Transversais: compensação SAGA reversa + revoke condicional + persistência da
// sessão no keyring (F9); cancelamento cooperativo ponta-a-ponta via stop_token
// (F10); watchdog global total_deadline = 5 min via IClock (F11). O ciclo de vida
// da worker thread fica em SignFlowRunner (sign_flow_runner.h, F10/ADR-004).

#include <chrono>
#include <expected>
#include <stop_token>
#include <string>

#include "app/i_sign_orchestrator.h"
#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_cess_gateway.h"
#include "core/interfaces/i_clock.h"         // p/ deadline/backoff testáveis
#include "core/interfaces/i_secret_store.h"  // revoke/keyring (compensação)
#include "core/models/flow_state.h"
#include "core/models/transaction_context.h"  // estado acumulado da SAGA (C1–C6)
#include "shared/secure_string.h"

namespace bids::platform {
class ILogger;
}

namespace bids::app {

class SignOrchestrator final : public ISignOrchestrator {
public:
    SignOrchestrator(bids::core::IBirdIdGateway& bird,
                     bids::core::ICessGateway& cess,
                     bids::core::ISecretStore& secrets,
                     bids::core::IClock& clock,
                     bids::platform::ILogger& logger,
                     OrchestratorConfig config = {}) noexcept;

    [[nodiscard]] std::expected<SignFlowResult, bids::core::StepError>
    run(SignFlowRequest request,
        const ProgressCallback& progress,
        std::stop_token stop) override;

private:
    // Estado da sessão resolvido pela etapa de auth (F4). Move-only: carrega o
    // access_token (SecureString — ADR-006). A flag controla o revoke
    // CONDICIONAL da compensação (§2.2): só se o token foi criado NESTE fluxo e
    // a sessão não for reaproveitada é que se revoga. Reaproveitado (G8) → NÃO
    // revoga (pertence ao usuário — ADR-008).
    struct SessionState {
        bids::shared::SecureString access_token;  // bearer da sessão (ADR-006)
        std::string authorization;  // header VCSchema p/ o CESS (de A2/A3)
        std::string provider;
        int expires_in{0};  // validade em segundos (só p/ token criado neste fluxo)
        bool created_this_flow{false};  // true ⇒ candidato a revoke na compensação

        SessionState() = default;
        SessionState(SessionState&&) noexcept = default;
        SessionState& operator=(SessionState&&) noexcept = default;
        SessionState(const SessionState&) = delete;
        SessionState& operator=(const SessionState&) = delete;
    };

    // Etapa 2 da SAGA (F4): resolve a sessão. Reusa ReusableSession (sem chamar
    // pwd_authorize) OU autentica via PasswordLogin (pwd_authorize). Em sucesso,
    // emite Authenticating→PreparingTransaction (ou Idle→PreparingTransaction se
    // reusada) e devolve o SessionState. Em falha, devolve StepError (o chamador
    // transita p/ Error).
    [[nodiscard]] std::expected<SessionState, bids::core::StepError>
    authenticate(SignFlowRequest& request,
                 bids::core::FlowState& current,
                 const ProgressCallback& progress,
                 const std::stop_token& stop);

    // Etapa 4 (F5): C1 create_transaction. Monta CreateTransactionRequest com o
    // type (G4), policy AD_RB (default do Back/ADR-013) e SignatureSettings (G9,
    // só PDF). Em sucesso preenche ctx.tcn/ctx.certificate_alias e NÃO transita
    // (o caller transita a Uploading antes de C2). Em falha → StepError.
    // stop: propagado ao gateway (cancelamento cooperativo em curso — ADR-004/S15).
    [[nodiscard]] std::expected<void, bids::core::StepError>
    create_transaction(const SignFlowRequest& request,
                       bids::core::TransactionContext& ctx,
                       const std::stop_token& stop);

    // Etapa 5 (F5): C2 upload_document (multipart). Envia o arquivo do disco
    // (Document.path) vinculado ao ctx.tcn. Em falha → StepError (compensação
    // passiva: o TCN expira sozinho — §2.2). stop: propagado ao gateway (S15).
    [[nodiscard]] std::expected<void, bids::core::StepError>
    upload(const SignFlowRequest& request, const bids::core::TransactionContext& ctx,
           const std::stop_token& stop);

    // Etapa 6 (F6): C3 get_transaction com POLLING do prepared_hash. Em modo
    // async o documento pode voltar PENDING sem hash; faz backoff exponencial
    // (config_) limitado pelo deadline. Só este GET é retentável (idempotente).
    // Em sucesso preenche ctx.documents (com prepared_hash não-vazio).
    [[nodiscard]] std::expected<void, bids::core::StepError>
    poll_prepared_hash(bids::core::TransactionContext& ctx,
                       const std::stop_token& stop,
                       std::chrono::system_clock::time_point deadline);

    // Etapa 7 (F7): C4 sign_hash no Bird-ID. Assina o prepared_hash do documento
    // alvo; preenche ctx.raw_signatures (SecureString — ADR-006). signature_format
    // CMS (detached, p/ o join). Em falha → StepError. stop: propagado ao gateway
    // (S15).
    [[nodiscard]] std::expected<void, bids::core::StepError>
    sign_hash(const SessionState& session, bids::core::TransactionContext& ctx,
              const std::stop_token& stop);

    // Etapa 8 (F7): C5 join_signature com GUARD de idempotência (§2.3). Antes de
    // re-tentar o join verifica via C3 se o documento JÁ está SIGNED (join
    // anterior pode ter sucedido com a resposta perdida) → exactly-once sob
    // resposta perdida. Em falha → StepError.
    [[nodiscard]] std::expected<void, bids::core::StepError>
    join_with_idempotency(bids::core::TransactionContext& ctx,
                          const std::stop_token& stop);

    // Etapa 9 (F8): C6 download_document. Resolve/valida a base_dir 1× (CWE-22
    // defense-in-depth no Mid) + delega a contenção fail-secure ao Back (a API
    // recebe base confiável + filename do CESS). Grava o arquivo assinado e
    // preenche `out` (SignFlowResult). Em falha → StepError. stop: propagado ao
    // gateway (S15).
    [[nodiscard]] std::expected<void, bids::core::StepError>
    download(const SignFlowRequest& request, const bids::core::TransactionContext& ctx,
             SignFlowResult& out, const std::stop_token& stop);

    // Compensação SAGA reversa (§2 / F9). Executada em QUALQUER caminho de falha
    // ou cancelamento. Revoke CONDICIONAL: revoga só o token criado NESTE fluxo e
    // não-reaproveitado (§2.2). Artefatos do CESS são deixados expirar (passivo).
    void compensate(const SessionState& session);

    // Persiste o access_token de sessão no keyring com expires_at (F9 / ADR-006).
    // Só para token criado neste fluxo (signature_session reutilizável — ADR-008);
    // token reusado já está no keyring. Falha de keyring é logada e NÃO aborta o
    // fluxo (degradação: a assinatura já está pronta — só não fica a sessão salva).
    void persist_session(const SessionState& session);

    // Emite um ProgressEvent para `target`, validando a transição contra a
    // autoridade canônica (can_transition — Q5(a)). Programação defensiva: uma
    // transição ilegal é bug de orquestração, não erro de negócio — registra no
    // log e NÃO emite (mantém `current` íntegro). Atualiza `current` ao emitir.
    void emit(bids::core::FlowState& current,
              bids::core::FlowState target,
              double fraction,
              std::string message,
              const ProgressCallback& progress,
              int poll_attempt = 0) const;

    // Ponto de checagem de cancelamento cooperativo (§4). true ⇒ stop pedido.
    [[nodiscard]] static bool is_cancelled(const std::stop_token& stop) noexcept;

    // Watchdog global (§10.2/F11): o deadline absoluto já estourou? deadline==0
    // (total_deadline desligado) ⇒ nunca estoura. Mede pelo IClock (testável).
    [[nodiscard]] bool
    deadline_exceeded(std::chrono::system_clock::time_point deadline) const noexcept;

    // StepError de cancelamento (mesma forma em todos os pontos de checagem, §4).
    [[nodiscard]] static bids::core::StepError cancelled_error();

    // StepError de tempo excedido (watchdog global — §10.2). Transient: o usuário
    // pode tentar de novo. Compensável (passa pela mesma compensação do erro).
    [[nodiscard]] static bids::core::StepError deadline_error();

    bids::core::IBirdIdGateway& bird_;
    bids::core::ICessGateway& cess_;
    bids::core::ISecretStore& secrets_;
    bids::core::IClock& clock_;
    bids::platform::ILogger& logger_;
    OrchestratorConfig config_;
};

}  // namespace bids::app
