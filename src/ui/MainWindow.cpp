// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/MainWindow.h"

namespace ui {

namespace {

// Nomes das páginas do AdwViewStack. View ↔ nome em um único lugar para manter
// navigate_to() e a montagem do stack em sincronia.
constexpr const char* kViewLoginName = "view-login";
constexpr const char* kViewSignName = "view-sign";
constexpr const char* kViewResultName = "view-result";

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

MainWindow::MainWindow(GtkApplication* app) {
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

    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(toolbar_view), header);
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
