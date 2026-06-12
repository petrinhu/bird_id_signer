// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// A1 — FlowState + StepError (Back / ADR-001, ADR-005).
//
// FlowState é a máquina de estados do pipeline de assinatura (I1, Mid). Cada
// estado corresponde a uma etapa do fluxo completo documentado no CLAUDE.md:
//   Idle → Authenticating → PreparingTransaction → Uploading → GettingHash
//        → SigningHash → JoiningSignature → Downloading → Done | Error
//
// StepError é o erro retornado por cada etapa via std::expected<void, StepError>
// (ADR-005). A classificação em {Transient, Permanent, NetworkUnavailable}
// alimenta a política de resiliência (F2b): só Transient/NetworkUnavailable são
// candidatos a retry — e mesmo assim apenas em etapas GET idempotentes.
// `compensatable` marca se a SAGA tem ação de compensação inventariada para a
// etapa que falhou (inventário explícito — ADR-005).
//
// Header-only, sem dependência de plataforma (ADR-001: Back puro).

#include <string>

namespace bids::core {

// Estado corrente do pipeline de assinatura (ADR-005). A UI (G6) traduz cada
// estado em texto de progresso; o orquestrador I1 (Mid) faz as transições.
enum class FlowState {
    Idle,                  // nada em andamento
    Authenticating,        // pwd_authorize no Bird-ID (etapa 2)
    PreparingTransaction,  // POST /signature-service no CESS → tcn (etapa 4)
    Uploading,             // POST /file-transfer (etapa 5)
    GettingHash,           // GET /signature-service/<tcn> → prepared_hash (etapa 6)
    SigningHash,           // POST /v0/oauth/signature no Bird-ID (etapa 7)
    JoiningSignature,      // POST /join-signature/<tcn> (etapa 8)
    Downloading,           // GET /file-transfer/<tcn>/<doc_id> (etapa 9)
    Done,                  // fluxo completo com sucesso
    Error,                 // fluxo abortado; ver StepError da etapa que falhou
};

// Classificação de erro de etapa para a política de resiliência (F2b/ADR-005).
enum class StepErrorKind {
    Transient,           // falha momentânea (timeout, 5xx esporádico) — retry possível
    Permanent,           // falha definitiva (4xx, dado inválido, negócio) — sem retry
    NetworkUnavailable,  // rede/serviço fora (DNS, conexão recusada, CESS offline)
};

// Erro de uma etapa do pipeline (ADR-005). message deve ser acionável para o
// usuário e SANITIZADA (sem access_token/otp/raw_signature/PII — ADR-006).
struct StepError {
    StepErrorKind kind{StepErrorKind::Permanent};
    std::string message;
    bool compensatable{false};  // a SAGA tem compensação inventariada p/ a etapa?
};

}  // namespace bids::core
