// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// A1 — Document (Back / ADR-001).
//
// Documento local escolhido pelo usuário para assinatura (G4). Amarra o path
// no disco ao tipo de assinatura que será pedido ao CESS (DocumentType — o
// seletor da UI alimenta este campo; C1 o mapeia para o "type" do
// create_transaction).
//
// DocumentType vem da porta ICessGateway: é vocabulário do contrato CESS, e
// reutilizá-lo aqui evita um segundo enum paralelo que driftaria (DRY).
//
// Copiável: path e tipo não são segredos.
// Header-only, sem dependência de plataforma (ADR-001) — <filesystem> é
// biblioteca padrão, não plataforma.

#include <filesystem>

#include "core/interfaces/i_cess_gateway.h"

namespace bids::core {

struct Document {
    std::filesystem::path path;  // arquivo local a assinar
    DocumentType type{DocumentType::PdfSignature};  // tipo escolhido na UI (G4)

    // Nome do arquivo (sem diretórios) para exibição e para o upload (C2).
    [[nodiscard]] std::string file_name() const {
        return path.filename().string();
    }
};

}  // namespace bids::core
