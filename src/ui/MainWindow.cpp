// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/MainWindow.h"

#include <gio/gio.h>

#include <ctime>
#include <memory>
#include <string>
#include <utility>

#include <string.h>  // explicit_bzero (zeragem do buffer intermediário — ADR-006)

#include "platform/json_utils.h"
#include "ui/SettingsDialog.h"
#include "ui/login_logic.h"        // parse_session_json (esquema da sessão — S13)
#include "ui/sign_flow_ui_logic.h"

namespace ui {

namespace {

// Nomes das páginas do AdwViewStack. View ↔ nome em um único lugar para manter
// navigate_to() e a montagem do stack em sincronia.
constexpr const char* kViewLoginName    = "view-login";
constexpr const char* kViewSignName     = "view-sign";
constexpr const char* kViewProgressName = "view-progress";
constexpr const char* kViewResultName   = "view-result";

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
        case View::Progress:
            return kViewProgressName;
        case View::Result:
            return kViewResultName;
    }
    return kViewLoginName;
}

}  // namespace

MainWindow::MainWindow(GtkApplication* app, bids::core::ISecretStore* store,
                       bids::core::IBirdIdGateway* gateway,
                       bids::app::ISignOrchestrator* orchestrator)
    : m_store{store}, m_gateway{gateway}, m_orchestrator{orchestrator} {
    m_window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(m_window), "Assinador Digital Bird-ID");
    gtk_window_set_default_size(GTK_WINDOW(m_window), 720, 540);

    // Canal worker → main thread (ADR-004): o slot roda no main thread sempre que
    // o worker (SignFlowRunner) sinaliza o dispatcher. Conectado uma vez aqui.
    m_dispatcher.connect(sigc::mem_fun(*this, &MainWindow::on_flow_dispatch));

    // SignFlowRunner (F10) só existe quando há orquestrador injetado. RAII: o
    // destrutor faz cancel+join, garantindo que nenhum callback rode após a
    // janela sumir (segurança de lifetime do dispatcher).
    if (m_orchestrator) {
        m_runner = std::make_unique<bids::app::SignFlowRunner>(*m_orchestrator);
    }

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
    // G7 — o botão "Assinar documento" dispara o fluxo (monta o request + roda o I1).
    m_sign_view->set_on_sign([this]() { start_sign_flow(); });
    adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                             m_sign_view->widget(), kViewSignName);

    // G6 — tela de progresso. O botão Cancelar aciona o stop cooperativo do runner.
    m_progress_view = std::make_unique<ui::ProgressView>();
    m_progress_view->set_on_cancel([this]() {
        if (m_runner) {
            m_runner->cancel();
        }
        if (m_progress_view) {
            m_progress_view->set_cancel_sensitive(false);
            m_progress_view->set_status_text("Cancelando\xE2\x80\xA6");
        }
    });
    adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                             m_progress_view->widget(), kViewProgressName);

    // G7 — tela de resultado (sucesso/erro) com ações de recuperação.
    m_result_view = std::make_unique<ui::ResultView>();
    m_result_view->set_on_sign_another([this]() { navigate_to(View::Sign); });
    m_result_view->set_on_back([this]() { navigate_to(View::Sign); });
    m_result_view->set_on_retry([this]() { start_sign_flow(); });
    m_result_view->set_on_open_folder([this]() {
        if (!m_flow_result || !m_flow_result->has_value()) {
            return;
        }
        // Abre o gerenciador de arquivos na pasta de destino (a do arquivo salvo).
        // GtkFileLauncher::launch sobre o GFile do diretório abre a pasta no
        // navegador de arquivos do usuário (Files etc.), sem montar URI manual.
        const auto dir = (*m_flow_result)->saved_path.parent_path();
        GtkFileLauncher* launcher = gtk_file_launcher_new(nullptr);
        GFile* gdir = g_file_new_for_path(dir.c_str());
        gtk_file_launcher_set_file(launcher, gdir);
        gtk_file_launcher_launch(launcher, GTK_WINDOW(m_window), nullptr, nullptr,
                                 nullptr);
        g_object_unref(gdir);
        g_object_unref(launcher);
    });
    m_result_view->set_on_open_file([this]() {
        if (!m_flow_result || !m_flow_result->has_value()) {
            return;
        }
        const auto& path = (*m_flow_result)->saved_path;
        GtkFileLauncher* launcher = gtk_file_launcher_new(nullptr);
        GFile* file = g_file_new_for_path(path.c_str());
        gtk_file_launcher_set_file(launcher, file);
        gtk_file_launcher_launch(launcher, GTK_WINDOW(m_window), nullptr, nullptr,
                                 nullptr);
        g_object_unref(file);
        g_object_unref(launcher);
    });
    adw_view_stack_add_named(ADW_VIEW_STACK(m_view_stack),
                             m_result_view->widget(), kViewResultName);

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

// ── G7 — disparo e acompanhamento do fluxo de assinatura ───────────────────────

void MainWindow::reset_flow_buffers() {
    std::lock_guard<std::mutex> lk(m_flow_mutex);
    m_progress_queue.clear();
    m_flow_result.reset();
    m_pending_error.reset();
}

void MainWindow::start_sign_flow() {
    if (!m_runner || !m_orchestrator) {
        // Sem orquestrador injetado (wiring incompleto): não há o que disparar.
        return;
    }
    if (m_runner->running()) {
        return;  // um documento por vez no 1.0 (o runner já recusaria; evita ruído)
    }

    // Coleta o estado da UI (G4/G5/G9) num input puro e o valida (lógica testada).
    bids::ui::SignFlowUiInput in;
    in.file_path = m_sign_view->selected_file_path();
    in.certificate_alias = m_sign_view->current_certificate_alias();
    in.settings = m_sign_view->current_signature_settings();

    // Sessão reutilizável do keyring (ADR-008). Lemos da MESMA chave que o
    // check_session_on_startup usa ("access_token" JSON {token, expires_at,
    // authorization, provider}).
    //
    // S13 — extraímos também o authorization (header VCSchema PRONTO p/ o CESS) e o
    // provider, que o LoginView passou a persistir. Eles vão para o ReusableSession
    // (campos já existentes em SignFlowUiInput) e, daí, ao gateway via
    // set_session_auth no orquestrador — sem isso, as chamadas C1–C6 sairiam sem
    // Authorization. authorization/provider ausentes (sessão antiga ou caminho QR)
    // ficam vazios (o gateway cai no Bearer <token>) — não quebra. O parse vive em
    // login_logic.h (parse_session_json — defensivo/fail-secure, mesmo esquema da
    // escrita). O token é convertido p/ SecureString IMEDIATAMENTE (mlock + zeragem)
    // e o buffer std::string intermediário é zerado (janela mínima — ADR-006). O
    // authorization é SEGREDO — não logamos.
    if (m_store) {
        if (auto raw = m_store->read("access_token"); raw) {
            bids::ui::PersistedSession sess = bids::ui::parse_session_json(*raw);
            if (!sess.token.empty()) {
                in.access_token = bids::shared::SecureString(sess.token);
                // Zera o buffer intermediário do token (não é o keyring nem o
                // SecureString final): encurta a janela como std::string swappável.
                explicit_bzero(sess.token.data(), sess.token.size());
            }
            in.authorization = std::move(sess.authorization);
            in.provider = std::move(sess.provider);
        }
    }
    if (in.access_token.empty()) {
        // Sem sessão válida: volta ao login (não há como assinar).
        navigate_to(View::Login);
        return;
    }

    // Destino do save: a pasta do próprio documento de origem (decisão simples e
    // previsível no 1.0; um seletor de pasta dedicado é evolução de UX). O Back
    // valida a base (CWE-22) no download.
    in.destination_dir = in.file_path.parent_path();

    const auto v = bids::ui::validate_request_input(in);
    if (!v.ok) {
        // Estado inconsistente (botão deveria estar desabilitado): sinaliza na
        // própria tela de assinatura sem trocar de view.
        return;
    }

    // Prepara a tela de progresso e navega.
    reset_flow_buffers();
    m_sign_view->set_controls_sensitive(false);
    m_progress_view->set_progress(0.0);
    m_progress_view->set_status_text("Iniciando\xE2\x80\xA6");
    m_progress_view->set_cancel_sensitive(true);
    navigate_to(View::Progress);

    bids::app::SignFlowRequest request =
        bids::ui::build_sign_flow_request(std::move(in));

    // Dispara o runner. progress/done rodam NA WORKER THREAD: empacotamos no
    // buffer sob mutex e sinalizamos o dispatcher; o slot (main thread) atualiza
    // os widgets. `this` é capturado: o runner é membro e o destrutor faz
    // cancel+join antes de `this` sumir (sem callback órfão — F10/§7).
    m_runner->start(
        std::move(request),
        // ProgressCallback (worker thread):
        [this](const bids::app::ProgressEvent& ev) {
            {
                std::lock_guard<std::mutex> lk(m_flow_mutex);
                m_progress_queue.push_back(ev);
            }
            m_dispatcher.emit();
        },
        // DoneCallback (worker thread):
        [this](std::expected<bids::app::SignFlowResult, bids::core::StepError> r) {
            {
                std::lock_guard<std::mutex> lk(m_flow_mutex);
                m_flow_result = std::move(r);
            }
            m_dispatcher.emit();
        });
}

void MainWindow::on_flow_dispatch() {
    // Roda no MAIN THREAD (ADR-004). Drena a fila de progresso e, se o fluxo
    // terminou, transiciona para a tela de resultado. Toda manipulação de widget
    // acontece aqui — nunca na worker thread.
    std::deque<bids::app::ProgressEvent> events;
    std::optional<std::expected<bids::app::SignFlowResult, bids::core::StepError>>
        result;
    {
        std::lock_guard<std::mutex> lk(m_flow_mutex);
        events.swap(m_progress_queue);
        if (m_flow_result) {
            result = m_flow_result;  // copia p/ ação fora do lock (open_folder lê depois)
        }
    }

    for (const auto& ev : events) {
        if (m_progress_view) {
            m_progress_view->set_progress(ev.fraction);
            if (!ev.message.empty()) {
                m_progress_view->set_status_text(ev.message);
                m_progress_view->append_log(ev.message);
            }
        }
    }

    if (!result) {
        return;  // ainda em andamento
    }

    // Fluxo concluído. Reabilita os controles da tela de assinatura (para um
    // próximo documento) e mostra o resultado.
    if (m_sign_view) {
        m_sign_view->set_controls_sensitive(true);
    }
    if (result->has_value()) {
        if (m_result_view) {
            m_result_view->show_success(result->value());
        }
        navigate_to(View::Result);
    } else {
        if (m_result_view) {
            m_result_view->show_error(result->error());
        }
        navigate_to(View::Result);
    }
}

}  // namespace ui
