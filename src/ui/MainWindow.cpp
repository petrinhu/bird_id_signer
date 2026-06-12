// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/MainWindow.h"

namespace ui {

GtkWidget* create_main_window(GtkApplication* app) {
    GtkWidget* window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "Assinador Digital Bird-ID");
    gtk_window_set_default_size(GTK_WINDOW(window), 720, 540);

    // F1: conteúdo mínimo (placeholder). G1 substitui pelo AdwViewStack real.
    GtkWidget* status = adw_status_page_new();
    adw_status_page_set_title(ADW_STATUS_PAGE(status),
                              "Assinador Digital Bird-ID");
    adw_status_page_set_description(
        ADW_STATUS_PAGE(status),
        "Fundação pronta. As telas de login, assinatura e resultado "
        "serão adicionadas nos próximos itens.");

    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), status);
    return window;
}

}  // namespace ui
