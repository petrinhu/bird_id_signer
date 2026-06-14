// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// F2 — Progresso e resultado do orquestrador I1 (Mid / src/app/, ADR-001/004/006).
//
// ProgressEvent é emitido a CADA mudança de estado e em marcos internos (ex.:
// tentativa de polling). NÃO contém segredo nem PII (ADR-006): a `message` já
// vem sanitizada. A Front liga isto ao Glib::Dispatcher (ADR-004) e traduz para
// set_status_text / set_progress / append_log da ProgressView. O Mid NÃO inclui
// gtkmm: este struct é POD-like e neutro (copiável — nenhum SecureString).
//
// ProgressCallback é chamado NA WORKER THREAD (§7): o handler da Front DEVE só
// empacotar e sinalizar o Glib::Dispatcher; NUNCA tocar widget aqui (ADR-004).

#include <filesystem>
#include <functional>
#include <string>

#include "core/models/flow_state.h"

namespace bids::app {

// Evento de progresso. Copiável de propósito (empacotado num buffer e cruzado
// para o main thread). Nenhum SecureString embutido — invariante de segurança
// (ADR-006): o que a UI vê nunca carrega segredo.
struct ProgressEvent {
    bids::core::FlowState state{bids::core::FlowState::Idle};
    double fraction{0.0};  // 0.0–1.0 p/ a barra (etapa atual / total)
    std::string message;   // texto sem jargão p/ o usuário (já sanitizado)
    int poll_attempt{0};   // >0 durante o polling do prepared_hash (C3)
};

// Callback de progresso. Invocado na worker thread (ver ADR-004 / §7).
using ProgressCallback = std::function<void(const ProgressEvent&)>;

// Resultado do fluxo bem-sucedido. Sem segredo: o token foi para o keyring ou
// foi revogado; a raw_signature foi zerada (§6). Só dados de correlação e o
// path do arquivo gravado.
struct SignFlowResult {
    std::filesystem::path saved_path;  // arquivo assinado no disco do usuário
    std::string checksum;              // checksum do CESS (prepared/result)
    std::string certificate_alias;     // alias efetivamente usado
    std::string tcn;                   // p/ correlação/diagnóstico (não-segredo)
};

}  // namespace bids::app
