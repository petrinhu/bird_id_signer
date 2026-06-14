// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Ponto de entrada do bird_id_signer (Front / ADR-001).
//
// Usa Gtk::Application (gtkmm) como casca da aplicação e libadwaita para os
// widgets adaptativos. adw_init() é chamado antes de qualquer widget Adw ser
// criado, como exige a libadwaita. A janela é montada em ui::MainWindow no
// sinal "activate".

#include <adwaita.h>
#include <gtkmm/application.h>

#include <exception>
#include <memory>

#include "app/sign_orchestrator.h"
#include "core/interfaces/i_clock.h"
#include "platform/bird_id_gateway.h"
#include "platform/cess_gateway.h"
#include "platform/http_client.h"
#include "platform/keyring_store.h"
#include "platform/logger.h"
#include "platform/system_clock.h"
#include "shared/secure_string.h"
#include "ui/MainWindow.h"

namespace {

constexpr char kAppId[] = "org.vaultid.BirdIdSigner";

}  // namespace

int main(int argc, char* argv[]) {
    // Desabilita core dumps e ptrace para proteger segredos em RAM (ADR-006).
    // Chamada única, antes de qualquer SecureString ser criada.
    bids::shared::init_secure_memory();

    // Inicializa a libadwaita (estilos, AdwApplication internals). Deve preceder
    // a criação de qualquer widget Adw.
    adw_init();

    auto app = Gtk::Application::create(kAppId);

    app->signal_activate().connect([app]() {
        GtkApplication* c_app = app->gobj();

        // KeyringStore concretiza ISecretStore (libsecret) sob o mesmo schema do
        // kAppId. Injetado na MainWindow para o badge de sessão (G8) e o
        // SettingsDialog (G3). Static: vive enquanto a janela o referencia.
        static std::unique_ptr<bids::platform::KeyringStore> store;
        store = std::make_unique<bids::platform::KeyringStore>();

        // CurlHttpClient (F2) é o transporte único compartilhado; BirdIdGateway
        // (A2) o injeta no LoginView (G2) via MainWindow. ILogger entra em G11
        // (por ora nullptr → no-op). Statics: vivem enquanto a janela referencia.
        static std::shared_ptr<bids::platform::CurlHttpClient> http_client;
        http_client = std::make_shared<bids::platform::CurlHttpClient>();

        // ILogger único caminho (ADR-006). FileLogger no caminho XDG; se a
        // abertura do arquivo falhar (lança), degrada para o ConsoleLogger.
        // Statics: vivem enquanto o orquestrador os referencia.
        static std::unique_ptr<bids::platform::ILogger> logger;
        try {
            logger = std::make_unique<bids::platform::FileLogger>();
        } catch (const std::exception&) {
            logger = std::make_unique<bids::platform::ConsoleLogger>();
        }

        static std::unique_ptr<bids::platform::BirdIdGateway> gateway;
        gateway = std::make_unique<bids::platform::BirdIdGateway>(
            http_client, store.get(), logger.get());

        // CessGateway (A3/C1–C6): servidor local on-prem (http://cess.local por
        // default — CLAUDE.md). Compartilha o mesmo transporte HTTP.
        static std::unique_ptr<bids::platform::CessGateway> cess;
        cess = std::make_unique<bids::platform::CessGateway>(http_client,
                                                             logger.get());

        // SystemClock (Foundation): relógio de parede real para o watchdog e a
        // expiração de sessão da SAGA (IClock injetável — testes usam FakeClock).
        static std::unique_ptr<bids::core::IClock> clock;
        clock = std::make_unique<bids::platform::SystemClock>();

        // SignOrchestrator (Mid/I1): a SAGA de assinatura. Injetado na janela
        // pela PORTA ISignOrchestrator (ADR-001). Static: vive enquanto a janela
        // (via SignFlowRunner) o referencia.
        static std::unique_ptr<bids::app::SignOrchestrator> orchestrator;
        orchestrator = std::make_unique<bids::app::SignOrchestrator>(
            *gateway, *cess, *store, *clock, *logger);

        // ui::MainWindow detém o GtkWidget* da janela e um Glib::Dispatcher; não
        // pode ser destruído enquanto a janela estiver aberta. Um static local
        // dá-lhe lifetime de processo (destruído após app->run() retornar),
        // cobrindo toda a vida da janela. O reset torna uma eventual re-ativação
        // segura (substitui a instância anterior em vez de vazar uma nova).
        static std::unique_ptr<ui::MainWindow> window;
        window = std::make_unique<ui::MainWindow>(c_app, store.get(),
                                                  gateway.get(),
                                                  orchestrator.get());
        window->present();
    });

    return app->run(argc, argv);
}
