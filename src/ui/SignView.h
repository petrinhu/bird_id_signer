// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <adwaita.h>
#include <gtk/gtk.h>
#include <filesystem>
#include <functional>
#include <string>

#include "core/interfaces/i_cess_gateway.h"

namespace ui {

// Tela de seleção de arquivo, tipo de assinatura e opções de assinatura visível
// (camada Front — ADR-001). A view é casca fina: coleta inputs e delega. Toda a
// regra de negócio de G9 (posição center-bottom, clamp, defaults) vive na função
// pura bids::core::montar_assinatura_visivel (Back), aqui apenas invocada.
class SignView {
public:
    SignView();

    GtkWidget* widget() const { return m_root; }

    using FilePicked = std::function<void(std::filesystem::path)>;
    using TypeChanged = std::function<void(std::string)>;

    void set_on_file_picked(FilePicked cb);
    void set_on_type_changed(TypeChanged cb);

    // G9 — opções de assinatura visível prontas para o CreateTransactionRequest
    // (C1, via orquestrador Mid futuro I1). Lê o estado atual dos controles e
    // delega à função pura do Back. Só faz sentido para PDF; o orquestrador
    // ignora quando o tipo não é PdfSignature/PAdES.
    //
    // TODO(G12): enquanto não há visualizador PDF embutido, a posição usa a
    // dimensão default A4 retrato (595 x 842 pt). G12 passará a dimensão real da
    // página e habilitará o arraste da rubrica, recalculando x/y.
    [[nodiscard]] bids::core::SignatureSettings current_signature_settings() const;

private:
    GtkWidget* m_root{nullptr};
    GtkWidget* m_file_label{nullptr};
    GtkWidget* m_type_combo{nullptr};

    // Controles do painel de assinatura visível (G9).
    GtkWidget* m_visivel_switch{nullptr};   // AdwSwitchRow "Mostrar assinatura…"
    GtkWidget* m_motivo_row{nullptr};        // AdwEntryRow "Motivo"
    GtkWidget* m_local_row{nullptr};         // AdwEntryRow "Local"
    GtkWidget* m_contato_row{nullptr};       // AdwEntryRow "Contato"
    GtkWidget* m_pagina_spin{nullptr};       // AdwSpinRow "Página"
    GtkWidget* m_imagem_row{nullptr};        // AdwActionRow imagem (Avançado)
    std::filesystem::path m_imagem_png_path; // PNG opcional escolhido (override)

    FilePicked  m_on_file_picked;
    TypeChanged m_on_type_changed;

    // Chamado pelo GtkFileDialog ao concluir a seleção do documento.
    static void on_file_dialog_response(GObject* src, GAsyncResult* res, gpointer self);

    // Chamado pela AdwComboRow ao mudar de item.
    static void on_combo_notify_selected(GObject* obj, GParamSpec* pspec, gpointer self);

    // Chamado pelo botão "Escolher…" do documento.
    static void on_choose_clicked(GtkButton* btn, gpointer self);

    // Chamado pelo botão "Escolher imagem…" (sub-seção Avançado).
    static void on_choose_image_clicked(GtkButton* btn, gpointer self);

    // Chamado pelo GtkFileDialog ao concluir a seleção da imagem PNG.
    static void on_image_dialog_response(GObject* src, GAsyncResult* res, gpointer self);

    // Constrói o grupo de opções de assinatura visível (G9). Extraído para
    // manter o construtor legível.
    void build_visible_signature_group(GtkWidget* page);
};

}  // namespace ui
