// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef BIRD_ID_SIGNER_UI_MAINWINDOW_H
#define BIRD_ID_SIGNER_UI_MAINWINDOW_H

#include <adwaita.h>
#include <glibmm/dispatcher.h>
#include <gtk/gtk.h>

#include <deque>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>

#include "app/i_sign_orchestrator.h"
#include "app/sign_flow_events.h"
#include "app/sign_flow_runner.h"
#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_secret_store.h"
#include "core/models/flow_state.h"
#include "ui/LoginView.h"
#include "ui/ProgressView.h"
#include "ui/ResultView.h"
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
enum class View { Login, Sign, Progress, Result };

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
    //
    // orchestrator: ISignOrchestrator (Mid/I1) que executa a SAGA de assinatura.
    // Opcional — sem ele o botão "Assinar documento" fica inerte (a App class
    // injeta o SignOrchestrator real numa fatia seguinte). Injetado pela PORTA
    // (ADR-001): a Front não conhece a classe concreta, o que permite test double.
    explicit MainWindow(GtkApplication* app,
                        bids::core::ISecretStore* store = nullptr,
                        bids::core::IBirdIdGateway* gateway = nullptr,
                        bids::app::ISignOrchestrator* orchestrator = nullptr);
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
    bids::app::ISignOrchestrator* m_orchestrator{nullptr};  // I1 (Mid) — G7
    std::unique_ptr<ui::LoginView> m_login_view;  // G2 — tela de login real
    std::unique_ptr<ui::SignView> m_sign_view;    // G4/G5/G9/G12 — tela de assinar
    std::unique_ptr<ui::ProgressView> m_progress_view;  // G6 — acompanhamento
    std::unique_ptr<ui::ResultView> m_result_view;      // G7 — resultado
    std::unique_ptr<bids::app::SignFlowRunner> m_runner;  // F10 — worker+stop RAII
    GtkWidget* m_dynamic_title{nullptr};  // AdwWindowTitle: badge de sessão (G8)
    GtkWidget* m_logout_btn{nullptr};     // botão de logout (G8)

    // Canal worker → main thread (ADR-004). O Glib::Dispatcher só SINALIZA; o
    // payload (eventos de progresso e o resultado final) trafega por estes
    // buffers protegidos por mutex. O worker (SignFlowRunner) empilha aqui e
    // emite o dispatcher; o slot no main thread (on_flow_dispatch) drena e toca
    // os widgets. NUNCA tocar widget fora do main thread.
    std::mutex m_flow_mutex;
    std::deque<bids::app::ProgressEvent> m_progress_queue;
    std::optional<std::expected<bids::app::SignFlowResult, bids::core::StepError>>
        m_flow_result;
    // Último erro a apresentar (copiado para fora do expected sob o mutex).
    std::optional<bids::core::StepError> m_pending_error;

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

    // G7 — disparo e acompanhamento do fluxo de assinatura.
    //
    // start_sign_flow: monta o SignFlowRequest a partir do estado da SignView +
    // a sessão reutilizável do keyring (ADR-008), navega para a ProgressView e
    // dispara o SignFlowRunner. No-op (com aviso) sem orquestrador ou sessão.
    // on_flow_dispatch: slot do Glib::Dispatcher (main thread) — drena a fila de
    // progresso para a ProgressView e, ao terminar, mostra a ResultView.
    // reset_flow_buffers: limpa fila/resultado entre fluxos.
    void start_sign_flow();
    void on_flow_dispatch();
    void reset_flow_buffers();

    // Widgets placeholder das views ainda sem implementação real. A tela de
    // assinar (SignView), progresso (ProgressView) e resultado (ResultView) já
    // são reais; só o Login (fallback sem gateway) mantém placeholder.
    static GtkWidget* make_login_placeholder();
};

}  // namespace ui

#endif  // BIRD_ID_SIGNER_UI_MAINWINDOW_H
