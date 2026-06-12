// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef BIRD_ID_SIGNER_UI_MAINWINDOW_H
#define BIRD_ID_SIGNER_UI_MAINWINDOW_H

#include <adwaita.h>

// Camada Front (ADR-001): apenas UI, nenhum tipo de domínio.
//
// Esqueleto mínimo de F1. A janela é uma AdwApplicationWindow (libadwaita),
// que ainda não possui wrapper gtkmm oficial — por isso é construída via a API
// C. O item G1 (W2) expande a hierarquia de widgets (AdwViewStack, header,
// telas de login/assinar/resultado) e liga o Glib::Dispatcher às threads.
namespace ui {

// Cria a janela principal vinculada à GtkApplication fornecida.
// Retorna a GtkWidget* da AdwApplicationWindow (ownership permanece com o
// toolkit; a aplicação a destrói no fechamento).
GtkWidget* create_main_window(GtkApplication* app);

}  // namespace ui

#endif  // BIRD_ID_SIGNER_UI_MAINWINDOW_H
