// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/ResultView.h"

#include <string>

namespace ui {

namespace {

constexpr const char* kPageSuccess = "success";
constexpr const char* kPageError = "error";

// Cria uma AdwActionRow somente-leitura para exibir um par rotulo/valor do
// resumo (caminho, certificado, checksum, TCN). O valor copiavel ajuda o
// usuario a anexar a correlacao num suporte.
GtkWidget* make_detail_row(const char* title) {
    GtkWidget* row = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), "-");
    // Subtitulo selecionavel: o usuario pode copiar o caminho/checksum.
    adw_action_row_set_subtitle_selectable(ADW_ACTION_ROW(row), TRUE);
    return row;
}

}  // namespace

ResultView::ResultView() {
    m_root = gtk_stack_new();
    gtk_widget_set_vexpand(m_root, TRUE);
    gtk_widget_set_hexpand(m_root, TRUE);

    build_success_page();
    build_error_page();

    // Estado inicial neutro: sucesso (a MainWindow chama show_* antes de navegar,
    // entao a pagina correta ja estara visivel quando a view aparecer).
    gtk_stack_set_visible_child_name(GTK_STACK(m_root), kPageSuccess);
}

void ResultView::build_success_page() {
    m_success_page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(m_success_page),
                                  "emblem-ok-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(m_success_page),
                              "Documento assinado");
    adw_status_page_set_description(
        ADW_STATUS_PAGE(m_success_page),
        "Seu documento foi assinado e salvo com sucesso.");

    // Conteudo da status page: detalhes + botoes de acao numa caixa central.
    GtkWidget* content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);
    gtk_widget_set_halign(content, GTK_ALIGN_CENTER);

    GtkWidget* group = adw_preferences_group_new();
    gtk_widget_set_size_request(group, 360, -1);
    m_detail_path = make_detail_row("Salvo em");
    m_detail_cert = make_detail_row("Certificado");
    m_detail_checksum = make_detail_row("Verificacao (checksum)");
    m_detail_tcn = make_detail_row("Transacao");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), m_detail_path);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), m_detail_cert);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), m_detail_checksum);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), m_detail_tcn);
    gtk_box_append(GTK_BOX(content), group);

    // Botoes: acao primaria "Assinar outro documento" + secundarias de abrir.
    GtkWidget* btn_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_halign(btn_box, GTK_ALIGN_CENTER);

    GtkWidget* open_folder = gtk_button_new_with_label("Abrir pasta");
    gtk_widget_set_tooltip_text(open_folder, "Abrir a pasta onde o arquivo foi salvo");
    g_signal_connect(open_folder, "clicked", G_CALLBACK(on_open_folder_clicked), this);
    gtk_box_append(GTK_BOX(btn_box), open_folder);

    GtkWidget* open_file = gtk_button_new_with_label("Abrir arquivo");
    gtk_widget_set_tooltip_text(open_file, "Abrir o documento assinado");
    g_signal_connect(open_file, "clicked", G_CALLBACK(on_open_file_clicked), this);
    gtk_box_append(GTK_BOX(btn_box), open_file);

    GtkWidget* another = gtk_button_new_with_label("Assinar outro documento");
    gtk_widget_add_css_class(another, "suggested-action");
    gtk_widget_add_css_class(another, "pill");
    g_signal_connect(another, "clicked", G_CALLBACK(on_sign_another_clicked), this);
    gtk_box_append(GTK_BOX(btn_box), another);

    gtk_box_append(GTK_BOX(content), btn_box);

    adw_status_page_set_child(ADW_STATUS_PAGE(m_success_page), content);
    gtk_stack_add_named(GTK_STACK(m_root), m_success_page, kPageSuccess);
}

void ResultView::build_error_page() {
    m_error_page = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(m_error_page),
                                  "dialog-error-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(m_error_page),
                              "A assinatura falhou");
    adw_status_page_set_description(ADW_STATUS_PAGE(m_error_page), "");

    GtkWidget* btn_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_halign(btn_box, GTK_ALIGN_CENTER);

    GtkWidget* back = gtk_button_new_with_label("Voltar");
    gtk_widget_set_tooltip_text(back, "Voltar a tela de assinatura");
    g_signal_connect(back, "clicked", G_CALLBACK(on_back_clicked), this);
    gtk_box_append(GTK_BOX(btn_box), back);

    m_retry_btn = gtk_button_new_with_label("Tentar de novo");
    gtk_widget_add_css_class(m_retry_btn, "suggested-action");
    gtk_widget_add_css_class(m_retry_btn, "pill");
    g_signal_connect(m_retry_btn, "clicked", G_CALLBACK(on_retry_clicked), this);
    gtk_box_append(GTK_BOX(btn_box), m_retry_btn);

    adw_status_page_set_child(ADW_STATUS_PAGE(m_error_page), btn_box);
    gtk_stack_add_named(GTK_STACK(m_root), m_error_page, kPageError);
}

void ResultView::show_success(const bids::app::SignFlowResult& result) {
    // Toda a formatacao vem da funcao pura (testada): a casca so escreve nos widgets.
    const bids::ui::ResultSummary s = bids::ui::summarize_result(result);

    const std::string heading = "Documento assinado";
    adw_status_page_set_title(ADW_STATUS_PAGE(m_success_page), heading.c_str());

    adw_action_row_set_subtitle(ADW_ACTION_ROW(m_detail_path), s.saved_path.c_str());
    adw_action_row_set_subtitle(ADW_ACTION_ROW(m_detail_cert),
                                s.certificate_alias.c_str());
    adw_action_row_set_subtitle(ADW_ACTION_ROW(m_detail_checksum),
                                s.checksum.c_str());
    adw_action_row_set_subtitle(ADW_ACTION_ROW(m_detail_tcn), s.tcn.c_str());

    gtk_stack_set_visible_child_name(GTK_STACK(m_root), kPageSuccess);
}

void ResultView::show_error(const bids::core::StepError& error) {
    const bids::ui::ErrorPresentation p = bids::ui::describe_step_error(error);

    adw_status_page_set_title(ADW_STATUS_PAGE(m_error_page), p.title.c_str());
    adw_status_page_set_description(ADW_STATUS_PAGE(m_error_page), p.detail.c_str());

    // "Tentar de novo" so aparece quando repetir faz sentido (transitorio/rede).
    gtk_widget_set_visible(m_retry_btn, p.offer_retry ? TRUE : FALSE);

    gtk_stack_set_visible_child_name(GTK_STACK(m_root), kPageError);
}

void ResultView::set_on_open_folder(ActionCallback cb) { m_on_open_folder = std::move(cb); }
void ResultView::set_on_open_file(ActionCallback cb) { m_on_open_file = std::move(cb); }
void ResultView::set_on_sign_another(ActionCallback cb) { m_on_sign_another = std::move(cb); }
void ResultView::set_on_retry(ActionCallback cb) { m_on_retry = std::move(cb); }
void ResultView::set_on_back(ActionCallback cb) { m_on_back = std::move(cb); }

// static
void ResultView::on_open_folder_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<ResultView*>(self_ptr);
    if (self->m_on_open_folder) self->m_on_open_folder();
}

// static
void ResultView::on_open_file_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<ResultView*>(self_ptr);
    if (self->m_on_open_file) self->m_on_open_file();
}

// static
void ResultView::on_sign_another_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<ResultView*>(self_ptr);
    if (self->m_on_sign_another) self->m_on_sign_another();
}

// static
void ResultView::on_retry_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<ResultView*>(self_ptr);
    if (self->m_on_retry) self->m_on_retry();
}

// static
void ResultView::on_back_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<ResultView*>(self_ptr);
    if (self->m_on_back) self->m_on_back();
}

}  // namespace ui
