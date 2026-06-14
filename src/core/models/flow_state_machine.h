// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// F1 / Q5(a) — Máquina de estados canônica do FlowState (Back / ADR-001, ADR-005).
//
// AUTORIDADE ÚNICA de transição e de elegibilidade a retry do pipeline de
// assinatura. Antes, a regra vivia (a) como comentário em flow_state.h e (b)
// como helper local `transicao_legal`/`elegivel_a_retry` em
// tests/domain_models_test.cpp — uma fonte paralela passível de drift
// (ACHADO-Q3-1 / ACHADO-Q3-2). Este header concentra a regra; o orquestrador I1
// (Mid) E os testes consomem ESTAS funções. DRY / single source of truth.
//
// Por que aqui e não em flow_state.h: aquele arquivo guarda os TIPOS (enum +
// StepError); a LÓGICA de transição/retry fica neste header separado para não
// inchar o de tipos e para o nome anunciar a intenção (§1.1 do design doc).
//
// Header-only (sem .cpp): funções puras, noexcept, sem alocação — chamáveis em
// caminho quente e em assert de programação defensiva do orquestrador.
// Back puro, sem dependência de plataforma (ADR-001).

#include "core/models/flow_state.h"

namespace bids::core {

// ---------------------------------------------------------------------------
// Tabela canônica de transição (§1.4 do design doc i1-orquestrador).
//
//   Idle → Authenticating | PreparingTransaction (sessão reusada, ADR-008/G8)
//   Authenticating → PreparingTransaction
//   PreparingTransaction → Uploading
//   Uploading → GettingHash
//   GettingHash → SigningHash
//   SigningHash → JoiningSignature
//   JoiningSignature → Downloading
//   Downloading → Done
//
// Regras transversais:
//   (a) qualquer estado de TRABALHO (não-Idle, não-terminal) pode ir a Error;
//   (b) Done e Error são terminais — só `→ Idle` (reset de novo fluxo) sai deles;
//   (c) Idle pode permanecer Idle (no-op de reset);
//   (d) sem pulos de etapa e sem andar para trás no happy path.
// ---------------------------------------------------------------------------

// Estado terminal? (Done ou Error). Autoridade única de "fim de fluxo".
[[nodiscard]] inline bool is_terminal(FlowState s) noexcept {
    return s == FlowState::Done || s == FlowState::Error;
}

// Autoridade ÚNICA de transição (Q5(a)). I1 e testes consomem ESTA função.
// Pura, noexcept, sem alocação.
[[nodiscard]] inline bool can_transition(FlowState from, FlowState to) noexcept {
    // Reset de novo fluxo: terminais (e o próprio Idle) podem voltar a Idle.
    if (to == FlowState::Idle) {
        return from == FlowState::Done || from == FlowState::Error ||
               from == FlowState::Idle;
    }
    // Aborto: qualquer estado de TRABALHO (não-Idle, não-terminal) pode ir a Error.
    if (to == FlowState::Error) {
        return from != FlowState::Idle && !is_terminal(from);
    }
    // Avanço do happy path (sucessor imediato declarado na tabela §1.4).
    switch (from) {
        case FlowState::Idle:
            // Início canônico (Authenticating) OU atalho de sessão reusada
            // (PreparingTransaction — §1.3 / ADR-008 / G8). Decisão de QUAL usar
            // é do Mid (depende do estado de sessão); a regra apenas declara que
            // AMBAS são transições legais a partir de Idle.
            return to == FlowState::Authenticating ||
                   to == FlowState::PreparingTransaction;
        case FlowState::Authenticating:       return to == FlowState::PreparingTransaction;
        case FlowState::PreparingTransaction: return to == FlowState::Uploading;
        case FlowState::Uploading:            return to == FlowState::GettingHash;
        case FlowState::GettingHash:          return to == FlowState::SigningHash;
        case FlowState::SigningHash:          return to == FlowState::JoiningSignature;
        case FlowState::JoiningSignature:     return to == FlowState::Downloading;
        case FlowState::Downloading:          return to == FlowState::Done;
        case FlowState::Done:                 return false;  // terminal (só →Idle, tratado acima)
        case FlowState::Error:                return false;  // terminal (só →Idle, tratado acima)
    }
    return false;  // exaustivo; defensivo p/ valor fora do enum
}

// Sucessor do happy-path a partir de `from` (sem ramo de erro). Útil para o
// orquestrador avançar sem hardcode da ordem. Idle→Authenticating é o início
// canônico; o atalho Idle→PreparingTransaction (sessão reusada) é decidido pelo
// I1 (depende do estado de sessão, que é do Mid), não aqui. Estados terminais
// não têm sucessor de trabalho: retornam a si mesmos (no-op seguro).
[[nodiscard]] inline FlowState next_on_success(FlowState from) noexcept {
    switch (from) {
        case FlowState::Idle:                 return FlowState::Authenticating;
        case FlowState::Authenticating:       return FlowState::PreparingTransaction;
        case FlowState::PreparingTransaction: return FlowState::Uploading;
        case FlowState::Uploading:            return FlowState::GettingHash;
        case FlowState::GettingHash:          return FlowState::SigningHash;
        case FlowState::SigningHash:          return FlowState::JoiningSignature;
        case FlowState::JoiningSignature:     return FlowState::Downloading;
        case FlowState::Downloading:          return FlowState::Done;
        case FlowState::Done:                 return FlowState::Done;   // terminal: no-op
        case FlowState::Error:                return FlowState::Error;  // terminal: no-op
    }
    return FlowState::Error;  // defensivo
}

// Autoridade ÚNICA de elegibilidade a retry (Q5(a) — ACHADO-Q3-2). Só Transient
// e NetworkUnavailable; Permanent nunca (fail-secure). I1 e testes consomem
// ESTA função. Mantém alinhada à política de resiliência da F2b.
[[nodiscard]] inline bool is_retryable(StepErrorKind kind) noexcept {
    return kind == StepErrorKind::Transient ||
           kind == StepErrorKind::NetworkUnavailable;
}

}  // namespace bids::core
