// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/ProgressView.h"

namespace ui {

ProgressView::ProgressView() {
    // ── Raiz: caixa vertical com espaçamento padrão ──────────────────────────
    GtkWidget* vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(vbox, 24);
    gtk_widget_set_margin_bottom(vbox, 24);
    gtk_widget_set_margin_start(vbox, 24);
    gtk_widget_set_margin_end(vbox, 24);

    // ── Barra de progresso ───────────────────────────────────────────────────
    m_progress_bar = gtk_progress_bar_new();
    gtk_progress_bar_set_show_text(GTK_PROGRESS_BAR(m_progress_bar), FALSE);
    gtk_widget_set_hexpand(m_progress_bar, TRUE);
    gtk_box_append(GTK_BOX(vbox), m_progress_bar);

    // ── Rótulo de status ─────────────────────────────────────────────────────
    m_status_label = gtk_label_new("Aguardando…");
    gtk_label_set_wrap(GTK_LABEL(m_status_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(m_status_label), 0.0f);
    gtk_widget_add_css_class(m_status_label, "dim-label");
    gtk_box_append(GTK_BOX(vbox), m_status_label);

    // ── Área de log: ScrolledWindow + GtkTextView ────────────────────────────
    GtkWidget* scrolled = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scrolled),
                                   GTK_POLICY_AUTOMATIC,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(scrolled, TRUE);
    gtk_widget_set_hexpand(scrolled, TRUE);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(scrolled), 160);

    m_log_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(m_log_view), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(m_log_view), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(m_log_view), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(m_log_view), TRUE);
    gtk_widget_add_css_class(m_log_view, "card");

    m_log_buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(m_log_view));

    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scrolled), m_log_view);
    gtk_box_append(GTK_BOX(vbox), scrolled);

    // ── Botão Cancelar ───────────────────────────────────────────────────────
    m_cancel_btn = gtk_button_new_with_label("Cancelar");
    gtk_widget_add_css_class(m_cancel_btn, "destructive-action");
    gtk_widget_set_halign(m_cancel_btn, GTK_ALIGN_END);
    g_signal_connect(m_cancel_btn, "clicked", G_CALLBACK(on_cancel_clicked), this);

    gtk_box_append(GTK_BOX(vbox), m_cancel_btn);

    m_root = vbox;
}

void ProgressView::set_progress(double fraction) {
    if (fraction < 0.0) {
        gtk_progress_bar_pulse(GTK_PROGRESS_BAR(m_progress_bar));
    } else {
        // Garante [0.0, 1.0] mesmo se o caller errar.
        double clamped = fraction < 0.0 ? 0.0 : (fraction > 1.0 ? 1.0 : fraction);
        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(m_progress_bar), clamped);
    }
}

void ProgressView::set_status_text(const std::string& s) {
    gtk_label_set_text(GTK_LABEL(m_status_label), s.c_str());
}

void ProgressView::append_log(const std::string& line) {
    // Insere no fim do buffer; termina com newline para separar linhas.
    GtkTextIter end_iter;
    gtk_text_buffer_get_end_iter(m_log_buffer, &end_iter);

    std::string entry = line + "\n";
    gtk_text_buffer_insert(m_log_buffer, &end_iter, entry.c_str(),
                           static_cast<gint>(entry.size()));

    // Auto-scroll: move o cursor (e portanto o viewport) para o fim.
    gtk_text_buffer_get_end_iter(m_log_buffer, &end_iter);
    GtkTextMark* end_mark = gtk_text_buffer_get_insert(m_log_buffer);
    gtk_text_buffer_move_mark(m_log_buffer, end_mark, &end_iter);
    gtk_text_view_scroll_to_mark(GTK_TEXT_VIEW(m_log_view), end_mark,
                                 0.0,    // within_margin
                                 FALSE,  // use_align
                                 0.0,    // xalign (ignorado)
                                 1.0);   // yalign — fim
}

void ProgressView::set_cancel_sensitive(bool sensitive) {
    gtk_widget_set_sensitive(m_cancel_btn, sensitive ? TRUE : FALSE);
}

void ProgressView::set_on_cancel(CancelCallback cb) {
    m_cancel_cb = std::move(cb);
}

// static
void ProgressView::on_cancel_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<ProgressView*>(self_ptr);
    if (self->m_cancel_cb) {
        self->m_cancel_cb();
    }
}

}  // namespace ui
