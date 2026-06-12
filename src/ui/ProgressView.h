// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <gtk/gtk.h>
#include <functional>
#include <string>

namespace ui {

// Tela de acompanhamento do fluxo de assinatura (camada Front — ADR-001).
// Todos os métodos públicos devem ser chamados APENAS do main thread (ADR-004).
// O worker comunica-se com esta view exclusivamente via Glib::Dispatcher.
class ProgressView {
public:
    ProgressView();

    GtkWidget* widget() const { return m_root; }

    // Define a fração de progresso [0.0, 1.0]. Se fraction < 0 ativa modo pulse.
    void set_progress(double fraction);

    // Texto de status exibido abaixo da barra de progresso.
    void set_status_text(const std::string& s);

    // Acrescenta uma linha ao log (GtkTextView com scroll automático para o fim).
    void append_log(const std::string& line);

    // Habilita ou desabilita o botão "Cancelar".
    void set_cancel_sensitive(bool sensitive);

    using CancelCallback = std::function<void()>;
    void set_on_cancel(CancelCallback cb);

private:
    GtkWidget*     m_root{nullptr};
    GtkWidget*     m_progress_bar{nullptr};
    GtkWidget*     m_status_label{nullptr};
    GtkWidget*     m_log_view{nullptr};
    GtkTextBuffer* m_log_buffer{nullptr};
    GtkWidget*     m_cancel_btn{nullptr};

    CancelCallback m_cancel_cb;

    static void on_cancel_clicked(GtkButton* btn, gpointer self);
};

}  // namespace ui
