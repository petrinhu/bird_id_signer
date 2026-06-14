// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <adwaita.h>
#include <gtk/gtk.h>

#include <functional>

#include "app/sign_flow_events.h"  // SignFlowResult
#include "core/models/flow_state.h"  // StepError
#include "ui/sign_flow_ui_logic.h"   // ResultSummary, ErrorPresentation

namespace ui {

// G7 — Tela de resultado do fluxo de assinatura (camada Front — ADR-001/009).
//
// Casca fina: um GtkStack com duas paginas (AdwStatusPage de sucesso e de erro);
// show_success/show_error trocam a pagina visivel e preenchem o texto a partir
// das funcoes PURAS de sign_flow_ui_logic.h (summarize_result/describe_step_error),
// que sao quem carrega a regra testavel. Todos os metodos publicos rodam no main
// thread (ADR-004): a MainWindow os chama de dentro do slot do Glib::Dispatcher.
//
// Acoes (callbacks std::function, ligados pela MainWindow):
//   sucesso  — "Abrir pasta", "Abrir arquivo", "Assinar outro documento";
//   erro     — "Tentar de novo" (so quando faz sentido), "Voltar".
class ResultView {
public:
    ResultView();

    GtkWidget* widget() const { return m_root; }

    // Exibe o estado de SUCESSO com os dados do resultado (path/checksum/alias/tcn).
    void show_success(const bids::app::SignFlowResult& result);

    // Exibe o estado de FALHA com a mensagem (ja sanitizada — ADR-006) do erro.
    void show_error(const bids::core::StepError& error);

    using ActionCallback = std::function<void()>;

    // Sucesso.
    void set_on_open_folder(ActionCallback cb);   // "Abrir pasta"
    void set_on_open_file(ActionCallback cb);      // "Abrir arquivo"
    void set_on_sign_another(ActionCallback cb);   // "Assinar outro documento"
    // Erro.
    void set_on_retry(ActionCallback cb);          // "Tentar de novo"
    void set_on_back(ActionCallback cb);           // "Voltar"

private:
    GtkWidget* m_root{nullptr};   // GtkStack: "success" <-> "error"

    // Pagina de sucesso.
    GtkWidget* m_success_page{nullptr};   // AdwStatusPage
    GtkWidget* m_detail_path{nullptr};    // AdwActionRow: caminho salvo
    GtkWidget* m_detail_cert{nullptr};    // AdwActionRow: certificado
    GtkWidget* m_detail_checksum{nullptr};
    GtkWidget* m_detail_tcn{nullptr};

    // Pagina de erro.
    GtkWidget* m_error_page{nullptr};     // AdwStatusPage
    GtkWidget* m_retry_btn{nullptr};      // visivel so quando offer_retry

    ActionCallback m_on_open_folder;
    ActionCallback m_on_open_file;
    ActionCallback m_on_sign_another;
    ActionCallback m_on_retry;
    ActionCallback m_on_back;

    void build_success_page();
    void build_error_page();

    // GTK callbacks (assinatura GCallback) — trampolins para os std::function.
    static void on_open_folder_clicked(GtkButton* btn, gpointer self);
    static void on_open_file_clicked(GtkButton* btn, gpointer self);
    static void on_sign_another_clicked(GtkButton* btn, gpointer self);
    static void on_retry_clicked(GtkButton* btn, gpointer self);
    static void on_back_clicked(GtkButton* btn, gpointer self);
};

}  // namespace ui
