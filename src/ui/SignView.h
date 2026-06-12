// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <adwaita.h>
#include <gtk/gtk.h>
#include <filesystem>
#include <functional>
#include <string>

namespace ui {

// Tela de seleção de arquivo e tipo de assinatura (camada Front — ADR-001).
// Nenhum tipo de domínio; callbacks desacoplam a view do orquestrador Mid.
class SignView {
public:
    SignView();

    GtkWidget* widget() const { return m_root; }

    using FilePicked = std::function<void(std::filesystem::path)>;
    using TypeChanged = std::function<void(std::string)>;

    void set_on_file_picked(FilePicked cb);
    void set_on_type_changed(TypeChanged cb);

private:
    GtkWidget* m_root{nullptr};
    GtkWidget* m_file_label{nullptr};
    GtkWidget* m_type_combo{nullptr};

    FilePicked  m_on_file_picked;
    TypeChanged m_on_type_changed;

    // Chamado pelo GtkFileDialog ao concluir a seleção.
    static void on_file_dialog_response(GObject* src, GAsyncResult* res, gpointer self);

    // Chamado pela AdwComboRow ao mudar de item.
    static void on_combo_notify_selected(GObject* obj, GParamSpec* pspec, gpointer self);

    // Chamado pelo botão "Escolher…".
    static void on_choose_clicked(GtkButton* btn, gpointer self);
};

}  // namespace ui
