// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Ponto de entrada do bird_id_signer (Front / ADR-001).
//
// Usa Gtk::Application (gtkmm) como casca da aplicação e libadwaita para os
// widgets adaptativos. adw_init() é chamado antes de qualquer widget Adw ser
// criado, como exige a libadwaita. A janela é montada em ui::create_main_window
// no sinal "activate".

#include <adwaita.h>
#include <gtkmm/application.h>

#include "ui/MainWindow.h"

namespace {

constexpr char kAppId[] = "org.vaultid.BirdIdSigner";

}  // namespace

int main(int argc, char* argv[]) {
    // Inicializa a libadwaita (estilos, AdwApplication internals). Deve preceder
    // a criação de qualquer widget Adw.
    adw_init();

    auto app = Gtk::Application::create(kAppId);

    app->signal_activate().connect([app]() {
        GtkApplication* c_app = app->gobj();
        GtkWidget* window = ui::create_main_window(c_app);
        gtk_window_present(GTK_WINDOW(window));
    });

    return app->run(argc, argv);
}
