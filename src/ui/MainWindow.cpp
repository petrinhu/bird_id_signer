// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/MainWindow.h"

#include <ctime>
#include <memory>
#include <string>

#include "platform/json_utils.h"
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

MainWindow::MainWindow(GtkApplication* app, bids::core::ISecretStore* store,
                       bids::core::IBirdIdGateway* gateway)
    : m_store{store}, m_gateway{gateway} {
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

    // G8 — decide a view inicial pelo estado da sessão persistida no keyring.
    check_session_on_startup();
}

void MainWindow::setup_header_bar(GtkWidget* toolbar_view) {
    GtkWidget* header = adw_header_bar_new();

    // Título estático (texto fixo do app). AdwHeaderBar mostraria o título da
    // janela por padrão; aqui é explícito para deixar claro o widget de título.
    GtkWidget* title = gtk_label_new("Assinador Digital Bird-ID");
    gtk_widget_add_css_class(title, "title");
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header), title);

    // Subtítulo dinâmico no fim do header. Reflete o estado da sessão (badge
    // "Sessão · Xd" / "Sem sessão"), preenchido por update_session_badge (G8).
    // Membro: precisa sobreviver ao construtor para ser atualizado em runtime.
    m_dynamic_title = adw_window_title_new("", "");
    adw_header_bar_pack_end(ADW_HEADER_BAR(header), m_dynamic_title);

    // Botão "Sobre" — abre AdwAboutDialog (G10).
    GtkWidget* about_btn = gtk_button_new_from_icon_name("help-about-symbolic");
    gtk_widget_set_tooltip_text(about_btn, "Sobre");
    adw_header_bar_pack_end(ADW_HEADER_BAR(header), about_btn);
    g_signal_connect(about_btn, "clicked", G_CALLBACK(on_about_clicked), m_window);

    // Botão "Sair" (G8) — remove o token do keyring e volta ao Login.
    m_logout_btn = gtk_button_new_from_icon_name("system-log-out-symbolic");
    gtk_widget_set_tooltip_text(m_logout_btn, "Sair");
    adw_header_bar_pack_end(ADW_HEADER_BAR(header), m_logout_btn);
    g_signal_connect(m_logout_btn, "clicked", G_CALLBACK(on_logout_clicked), this);

    // Botão "Configurações" (G3) — abre o SettingsDialog. À esquerda do header.
    GtkWidget* settings_btn =
        gtk_button_new_from_icon_name("preferences-system-symbolic");
    gtk_widget_set_tooltip_text(settings_btn, "Configurações");
    adw_header_bar_pack_start(ADW_HEADER_BAR(header), settings_btn);
    g_signal_connect(settings_btn, "clicked", G_CALLBACK(on_settings_clicked),
                     this);

    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(toolbar_view), header);
}

void MainWindow::open_settings() {
    // O SettingsDialog é criado on-demand e apresentado modal. present() é
    // assíncrono (a libadwaita só fecha o diálogo depois), então o objeto C++
    // precisa sobreviver ao retorno desta função: um static local lhe dá
    // lifetime de processo. Reabrir substitui a instância anterior (o diálogo
    // antigo já foi fechado), evitando vazamento.
    static std::unique_ptr<ui::SettingsDialog> dlg;
    dlg = std::make_unique<ui::SettingsDialog>(GTK_WINDOW(m_window), m_store);
    dlg->present();
}

// static
void MainWindow::on_settings_clicked(GtkButton* /*btn*/, gpointer data) {
    static_cast<MainWindow*>(data)->open_settings();
}

void MainWindow::setup_view_stack(GtkWidget* toolbar_view) {
    m_view_stack = adw_view_stack_new();

    // G2 — usa o LoginView real quando há gateway e store injetados; caso
    // contrário cai para o placeholder estático (testes / wiring incompleto).
    if (m_gateway && m_store) {
        m_login_view = std::make_unique<ui::LoginView>(m_gateway, m_store);
        m_login_view->set_on_login_success([this]() {
            // Re-lê o token do keyring, atualiza o badge e navega (G8).
            check_session_on_startup();
        });
        // Tela "Aplicativo não configurado": o botão "Abrir Configurações" leva
        // ao mesmo SettingsDialog do header (G3). Sem este wiring, o botão fica
        // inerte (a LoginView só o habilita quando há callback).
        m_login_view->set_on_open_settings([this]() { open_settings(); });
        adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                                 m_login_view->widget(), kViewLoginName);
    } else {
        adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                                 make_login_placeholder(), kViewLoginName);
    }
    // G4/G5/G9/G12 — tela de assinatura real (Layout B: viewer PDF + form). O
    // gateway A5 (certificate-discovery) alimenta o dropdown de certificado (G5);
    // sem ele, o dropdown fica desabilitado mas o resto da tela funciona.
    m_sign_view = std::make_unique<ui::SignView>(m_gateway);
    adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                             m_sign_view->widget(), kViewSignName);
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

void MainWindow::check_session_on_startup() {
    if (!m_store) {
        update_session_badge(false, 0);
        return;
    }
    auto result = m_store->read("access_token");
    if (!result) {
        update_session_badge(false, 0);
        return;
    }
    // Token persistido como JSON {"token":"...", "expires_at": unix_ts} (ADR-006).
    // O valor do token nunca é lido/logado aqui; só o expires_at importa ao badge.
    auto json = bids::json::parse_safe(*result);
    if (!json) {
        update_session_badge(false, 0);
        return;
    }
    auto expires_at = bids::json::get_int(*json, "expires_at");
    if (!expires_at) {
        update_session_badge(false, 0);
        return;
    }
    const long now = static_cast<long>(std::time(nullptr));
    const long remaining_secs = static_cast<long>(*expires_at) - now;
    if (remaining_secs <= 0) {
        // Token expirado: apagamento-na-expiração (ADR-006). O resultado do
        // remove é descartado deliberadamente — best-effort de limpeza; o badge
        // já reflete "sem sessão" independentemente do sucesso da remoção.
        static_cast<void>(m_store->remove("access_token"));  // NOLINT(bugprone-unused-return-value)
        update_session_badge(false, 0);
        return;
    }
    const int days = static_cast<int>(remaining_secs / 86400);
    update_session_badge(true, days);

    // G5 — sessão válida: lista os certificados (A5) para o dropdown da tela de
    // assinar. O token é lido aqui e repassado direto ao gateway via SignView;
    // não fica retido (ADR-006). Token ausente/malformado: a SignView segue com
    // o dropdown desabilitado (load não é chamado).
    if (m_sign_view) {
        auto token = bids::json::get_string(*json, "token");
        if (token) {
            m_sign_view->load_certificates(bids::shared::SecureString(*token));
        }
    }

    // Sessão reutilizável (signature_session, ADR-008): pula o Login.
    navigate_to(View::Sign);
}

void MainWindow::update_session_badge(bool has_session, int days) {
    if (!m_dynamic_title) {
        return;
    }
    if (has_session) {
        const std::string subtitle = "Sessão · " + std::to_string(days) + "d";
        adw_window_title_set_subtitle(ADW_WINDOW_TITLE(m_dynamic_title),
                                      subtitle.c_str());
    } else {
        adw_window_title_set_subtitle(ADW_WINDOW_TITLE(m_dynamic_title),
                                      "Sem sessão");
    }
}

// static
void MainWindow::on_logout_clicked(GtkButton* /*btn*/, gpointer data) {
    auto* self = static_cast<MainWindow*>(data);
    if (self->m_store) {
        // Logout é best-effort: ignora o resultado do remove (idempotente; a UI
        // volta ao Login de qualquer forma).
        static_cast<void>(self->m_store->remove("access_token"));  // NOLINT(bugprone-unused-return-value)
    }
    self->navigate_to(View::Login);
    self->update_session_badge(false, 0);
}

GtkWidget* MainWindow::make_login_placeholder() {
    GtkWidget* page = adw_status_page_new();
    adw_status_page_set_title(ADW_STATUS_PAGE(page), "Login");
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(page),
                                  "dialog-password-symbolic");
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
