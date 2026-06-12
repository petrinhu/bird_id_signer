// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/MainWindow.h"

#include <memory>

#include "ui/SettingsDialog.h"

namespace ui {

namespace {

// Nomes das páginas do AdwViewStack. View ↔ nome em um único lugar para manter
// navigate_to() e a montagem do stack em sincronia.
constexpr const char* kViewLoginName  = "view-login";
constexpr const char* kViewSignName   = "view-sign";
constexpr const char* kViewResultName = "view-result";

// Abre o AdwAboutDialog com as informações do aplicativo.
// Requer libadwaita >= 1.4 (adw_show_about_dialog, disponível desde 1.4;
// adw_show_about_window foi depreciado na 1.6).
static void on_about_clicked(GtkButton* /*btn*/, gpointer window) {
    const char* developers[] = {"Petrus Silva Costa", nullptr};
    adw_show_about_dialog(
        GTK_WIDGET(window),
        "application-name", "Bird-ID Signer",
        "version",          "0.1.0-dev",
        "comments",         "Assine documentos com certificado digital Bird-ID (ICP-Brasil).",
        "website",          "https://codeberg.org/petrus/assinador_digital",
        "issue-url",        "https://codeberg.org/petrus/assinador_digital/issues",
        "license-type",     GTK_LICENSE_AGPL_3_0,
        "copyright",        "\xC2\xA9 2026 Petrus Silva Costa",  // © em UTF-8
        "developers",       developers,
        nullptr);
}

const char* view_name(View view) {
    switch (view) {
        case View::Login:
            return kViewLoginName;
        case View::Sign:
            return kViewSignName;
        case View::Result:
            return kViewResultName;
    }
    return kViewLoginName;
}

}  // namespace

MainWindow::MainWindow(GtkApplication* app, bids::core::ISecretStore* store)
    : m_store{store} {
    m_window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(m_window), "Assinador Digital Bird-ID");
    gtk_window_set_default_size(GTK_WINDOW(m_window), 720, 540);

    // AdwToolbarView: header(s) no topo + conteúdo abaixo, com o tratamento
    // adaptativo de barras da libadwaita.
    GtkWidget* toolbar_view = adw_toolbar_view_new();

    setup_header_bar(toolbar_view);
    setup_view_stack(toolbar_view);

    adw_application_window_set_content(ADW_APPLICATION_WINDOW(m_window),
                                       toolbar_view);
}

void MainWindow::setup_header_bar(GtkWidget* toolbar_view) {
    GtkWidget* header = adw_header_bar_new();

    // Título estático (texto fixo do app). AdwHeaderBar mostraria o título da
    // janela por padrão; aqui é explícito para deixar claro o widget de título.
    GtkWidget* title = gtk_label_new("Assinador Digital Bird-ID");
    gtk_widget_add_css_class(title, "title");
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header), title);

    // Subtítulo dinâmico no fim do header. Em G8 passa a refletir o estado da
    // sessão (badge "Sessão · Xd" / "Sem sessão"); por ora fica vazio.
    GtkWidget* dynamic_title = adw_window_title_new("", "");
    adw_header_bar_pack_end(ADW_HEADER_BAR(header), dynamic_title);

    // Botão "Sobre" — abre AdwAboutDialog (G10).
    GtkWidget* about_btn = gtk_button_new_from_icon_name("help-about-symbolic");
    gtk_widget_set_tooltip_text(about_btn, "Sobre");
    adw_header_bar_pack_end(ADW_HEADER_BAR(header), about_btn);
    g_signal_connect(about_btn, "clicked", G_CALLBACK(on_about_clicked), m_window);

    // Botão "Configurações" (G3) — abre o SettingsDialog. À esquerda do header.
    GtkWidget* settings_btn =
        gtk_button_new_from_icon_name("preferences-system-symbolic");
    gtk_widget_set_tooltip_text(settings_btn, "Configurações");
    adw_header_bar_pack_start(ADW_HEADER_BAR(header), settings_btn);
    g_signal_connect(settings_btn, "clicked", G_CALLBACK(on_settings_clicked),
                     this);

    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(toolbar_view), header);
}

// static
void MainWindow::on_settings_clicked(GtkButton* /*btn*/, gpointer data) {
    auto* self = static_cast<MainWindow*>(data);

    // O SettingsDialog é criado on-demand e apresentado modal. present() é
    // assíncrono (a libadwaita só fecha o diálogo depois), então o objeto C++
    // precisa sobreviver ao retorno desta função: um static local lhe dá
    // lifetime de processo. Reabrir substitui a instância anterior (o diálogo
    // antigo já foi fechado), evitando vazamento.
    static std::unique_ptr<ui::SettingsDialog> dlg;
    dlg = std::make_unique<ui::SettingsDialog>(GTK_WINDOW(self->m_window),
                                               self->m_store);
    dlg->present();
}

void MainWindow::setup_view_stack(GtkWidget* toolbar_view) {
    m_view_stack = adw_view_stack_new();

    adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                             make_login_placeholder(), kViewLoginName);
    adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                             make_sign_placeholder(), kViewSignName);
    adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                             make_result_placeholder(), kViewResultName);

    adw_view_stack_set_visible_child_name(ADW_VIEW_STACK(m_view_stack),
                                          view_name(m_current_view));

    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(toolbar_view), m_view_stack);
}

void MainWindow::present() {
    gtk_window_present(GTK_WINDOW(m_window));
}

void MainWindow::navigate_to(View view) {
    m_current_view = view;
    adw_view_stack_set_visible_child_name(ADW_VIEW_STACK(m_view_stack),
                                          view_name(view));
}

GtkWidget* MainWindow::make_login_placeholder() {
    GtkWidget* page = adw_status_page_new();
    adw_status_page_set_title(ADW_STATUS_PAGE(page), "Login");
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page),
                                  "dialog-password-symbolic");
    return page;
}

GtkWidget* MainWindow::make_sign_placeholder() {
    GtkWidget* page = adw_status_page_new();
    adw_status_page_set_title(ADW_STATUS_PAGE(page), "Assinar Documento");
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page),
                                  "document-send-symbolic");
    return page;
}

GtkWidget* MainWindow::make_result_placeholder() {
    GtkWidget* page = adw_status_page_new();
    adw_status_page_set_title(ADW_STATUS_PAGE(page), "Assinatura Concluída");
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page),
                                  "emblem-default-symbolic");
    return page;
}

}  // namespace ui
