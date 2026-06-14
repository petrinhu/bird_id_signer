// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef BIRD_ID_SIGNER_UI_MAINWINDOW_H
#define BIRD_ID_SIGNER_UI_MAINWINDOW_H

#include <adwaita.h>
#include <glibmm/dispatcher.h>
#include <gtk/gtk.h>

#include <memory>

#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_secret_store.h"
#include "ui/LoginView.h"
#include "ui/SignView.h"

// Camada Front (ADR-001): apenas UI, nenhum tipo de domínio.
//
// A janela é uma AdwApplicationWindow (libadwaita), que ainda não possui wrapper
// gtkmm oficial — por isso é construída via a API C. O Glib::Dispatcher (gtkmm)
// é o canal thread-worker → main thread previsto no ADR-004: o worker chama
// dispatcher().emit() e a main thread, conectada via dispatcher().connect(...),
// atualiza a UI sem cruzar a fronteira de threads do GTK.
namespace ui {

// Telas geridas pelo AdwViewStack. navigate_to() troca a página visível.
enum class View { Login, Sign, Result };

class MainWindow {
public:
    // Cria e configura a janela vinculada à GtkApplication fornecida.
    // O ownership do GtkWidget* permanece com o toolkit; a aplicação o destrói
    // no fechamento. Esta classe apenas mantém o ponteiro para orquestração.
    //
    // store: ISecretStore repassado ao SettingsDialog (G3) para ler/gravar o
    // client_secret no keyring. Opcional — nullptr até a injeção do KeyringStore
    // pela App class (Mid) na wave seguinte; o diálogo funciona sem persistência.
    //
    // gateway: IBirdIdGateway (A2) repassado ao LoginView (G2). Opcional — sem
    // ele (ou sem store) a view de login cai para o placeholder estático.
    explicit MainWindow(GtkApplication* app,
                        bids::core::ISecretStore* store = nullptr,
                        bids::core::IBirdIdGateway* gateway = nullptr);
    ~MainWindow() = default;

    // Não copiável, não movível: detém um GtkWidget* e um Glib::Dispatcher
    // (este último amarrado ao thread-default main context em que foi criado).
    MainWindow(const MainWindow&) = delete;
    MainWindow& operator=(const MainWindow&) = delete;

    // Apresenta a janela ao usuário.
    void present();

    // Navega para uma view trocando a página visível do AdwViewStack.
    void navigate_to(View view);

    // GtkWidget* da janela (para gtk_window_present etc.).
    GtkWidget* widget() const { return m_window; }

    // Dispatcher para comunicação thread-worker → main thread.
    //   Worker:      main_window.dispatcher().emit();
    //   Main thread: main_window.dispatcher().connect([this]{ update_ui(); });
    Glib::Dispatcher& dispatcher() { return m_dispatcher; }

private:
    GtkWidget* m_window{nullptr};
    GtkWidget* m_view_stack{nullptr};
    View m_current_view{View::Login};
    Glib::Dispatcher m_dispatcher;
    bids::core::ISecretStore* m_store{nullptr};  // para o SettingsDialog (G3)
    bids::core::IBirdIdGateway* m_gateway{nullptr};  // para o LoginView (G2)
    std::unique_ptr<ui::LoginView> m_login_view;  // G2 — tela de login real
    std::unique_ptr<ui::SignView> m_sign_view;    // G4/G5/G9/G12 — tela de assinar
    GtkWidget* m_dynamic_title{nullptr};  // AdwWindowTitle: badge de sessão (G8)
    GtkWidget* m_logout_btn{nullptr};     // botão de logout (G8)

    void setup_header_bar(GtkWidget* toolbar_view);
    void setup_view_stack(GtkWidget* toolbar_view);

    // Abre o SettingsDialog (G3) modal sobre a janela. Chamado tanto pelo botão
    // "Configurações" do header quanto pelo callback "Abrir Configurações" da
    // LoginView (tela "Aplicativo não configurado") — fonte única (DRY).
    void open_settings();

    // Callback do botão "Configurações" (assinatura GCallback): trampolim para
    // open_settings(). Estático para casar com g_signal_connect.
    static void on_settings_clicked(GtkButton* btn, gpointer data);

    // G8 — indicador de sessão e logout.
    //
    // check_session_on_startup: lê o access_token do keyring, valida expires_at e
    // atualiza o badge; sessão válida navega direto para a tela de assinar.
    // update_session_badge: escreve o subtítulo do AdwWindowTitle ("Sessão · Xd"
    // ou "Sem sessão"). on_logout_clicked: remove o token e volta ao Login.
    void check_session_on_startup();
    void update_session_badge(bool has_session, int days);
    static void on_logout_clicked(GtkButton* btn, gpointer data);

    // Widgets placeholder de cada view (substituídos em G2/G4/G7). A tela de
    // assinar (G4/G5/G9/G12) já usa a SignView real; só Login (fallback sem
    // gateway) e Result (até G7) mantêm placeholder.
    static GtkWidget* make_login_placeholder();
    static GtkWidget* make_result_placeholder();
};

}  // namespace ui

#endif  // BIRD_ID_SIGNER_UI_MAINWINDOW_H
