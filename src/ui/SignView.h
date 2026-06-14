// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <adwaita.h>
#include <gtk/gtk.h>
#include <poppler.h>

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "core/certificate_selection.h"
#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_cess_gateway.h"
#include "core/pdf_view_geometry.h"

namespace ui {

// Tela de assinatura em Layout B (Front — ADR-001 / ADR-012):
//   - topo: visualizador PDF embutido (poppler-glib + cairo numa GtkDrawingArea)
//     com zoom (in/out/ajustar largura), navegacao de pagina e overlay de rubrica
//     ARRASTAVEL (drag-to-position) que reescreve x/y de G9.
//   - base: formulario (selecao de arquivo, tipo, certificado G5, opcoes de
//     assinatura visivel G9).
//
// A view e casca fina: toda a regra de negocio pura vive no Back —
//   * geometria do viewer ........ bids::core::pdf_view_geometry (G12)
//   * posicao center-bottom/clamp  bids::core::montar_assinatura_visivel (G9)
//   * selecao/format. de cert .... bids::core::certificate_selection (G5)
// Aqui apenas renderiza, captura gestos e delega.
class SignView {
public:
    // gateway (A5): IBirdIdGateway usado para listar certificados
    // (certificate-discovery) ao montar o dropdown G5. Opcional — sem ele o
    // dropdown fica vazio/desabilitado (testes / wiring incompleto).
    explicit SignView(bids::core::IBirdIdGateway* gateway = nullptr);
    ~SignView();

    SignView(const SignView&) = delete;
    SignView& operator=(const SignView&) = delete;

    GtkWidget* widget() const { return m_root; }

    using FilePicked = std::function<void(std::filesystem::path)>;
    using TypeChanged = std::function<void(std::string)>;
    using SignRequested = std::function<void()>;

    void set_on_file_picked(FilePicked cb);
    void set_on_type_changed(TypeChanged cb);

    // Disparo do fluxo (G7): chamado quando o usuario clica "Assinar documento".
    // A MainWindow liga isto ao SignFlowRunner (monta o SignFlowRequest a partir
    // dos getters abaixo e dispara o orquestrador I1).
    void set_on_sign(SignRequested cb);

    // G4 — caminho do documento escolhido (vazio se nenhum). Alimenta o
    // SignFlowRequest.document.path (via I1).
    [[nodiscard]] std::filesystem::path selected_file_path() const;

    // G4/ADR-013 — DocumentType derivado da escolha de tipo + extensao. O combo
    // tem PDF/CMS-attached/CMS-detached; PDF mapeia direto, e os demais mantem a
    // escolha manual do usuario (CMS-detached e a opcao "Avancado" do combo).
    [[nodiscard]] bids::core::DocumentType selected_document_type() const;

    // Habilita/desabilita interativamente os controles enquanto um fluxo roda
    // (a MainWindow desabilita ao iniciar a assinatura e reabilita ao terminar).
    void set_controls_sensitive(bool sensitive);

    // G5 — alias do certificado atualmente selecionado no dropdown (vazio se
    // nenhum). Alimenta o certificate_alias do fluxo (C1/C4, via I1).
    [[nodiscard]] std::string current_certificate_alias() const;

    // G9/G12 — opcoes de assinatura visivel prontas para o CreateTransactionRequest
    // (C1, via I1). Le o estado dos controles e delega a funcao pura do Back.
    // Quando ha PDF carregado, usa a dimensao REAL da pagina e, se o usuario
    // arrastou a rubrica, a posicao escolhida (G12); senao, center-bottom default
    // (G9). So faz sentido para PDF; o orquestrador ignora para outros tipos.
    [[nodiscard]] bids::core::SignatureSettings current_signature_settings() const;

    // Token de sessao para A5. A casca chama certificate-discovery sob demanda;
    // o token nao e persistido aqui (ADR-006) — so repassado ao gateway.
    void load_certificates(const bids::core::SecureString& access_token);

    // G12 — abre um PDF no viewer (ou exibe o placeholder para nao-PDF). Chamado
    // ao escolher o arquivo. Publico para o orquestrador/testes manuais tambem
    // poderem dirigir o viewer.
    void open_document(const std::filesystem::path& path);

private:
    bids::core::IBirdIdGateway* m_gateway{nullptr};

    GtkWidget* m_root{nullptr};            // GtkBox vertical (viewer + form)
    GtkWidget* m_file_label{nullptr};
    GtkWidget* m_type_combo{nullptr};
    GtkWidget* m_sign_btn{nullptr};        // "Assinar documento" (G7)

    // G4 — documento escolhido. Guardado para montar o SignFlowRequest sem
    // depender de reconsultar o widget (o subtitle so guarda o filename).
    std::filesystem::path m_selected_path;

    // ── Viewer PDF (G12) ──────────────────────────────────────────────────
    GtkWidget* m_viewer_stack{nullptr};   // GtkStack: "pdf" <-> "placeholder"
    GtkWidget* m_drawing_area{nullptr};   // GtkDrawingArea (render da pagina)
    GtkWidget* m_page_label{nullptr};     // "Pagina X de N"
    GtkWidget* m_prev_btn{nullptr};
    GtkWidget* m_next_btn{nullptr};

    PopplerDocument* m_doc{nullptr};      // documento aberto (nullptr se nao-PDF)
    PopplerPage* m_page{nullptr};         // pagina atual renderizada
    int m_page_index{0};                  // indice 0-based da pagina visivel
    int m_page_count{0};
    double m_zoom{1.0};
    bids::core::DimensaoPagina m_page_dim{};  // dimensao da pagina atual (pt)

    // Posicao da rubrica escolhida por arraste (G12). Vazio => center-bottom
    // default (G9) calculado da dimensao da pagina.
    std::optional<bids::core::PosicaoRubricaPdf> m_drag_pos;

    // Estado do gesto de arraste em andamento (canto sup-esq inicial do retangulo).
    bool m_dragging{false};
    bids::core::RetanguloRubrica m_drag_rect_inicio{};

    // ── Controles do painel de assinatura visivel (G9) ────────────────────
    GtkWidget* m_visivel_switch{nullptr};
    GtkWidget* m_motivo_row{nullptr};
    GtkWidget* m_local_row{nullptr};
    GtkWidget* m_contato_row{nullptr};
    GtkWidget* m_pagina_spin{nullptr};
    GtkWidget* m_imagem_row{nullptr};
    std::filesystem::path m_imagem_png_path;

    // ── Dropdown de certificado (G5) ──────────────────────────────────────
    GtkWidget* m_cert_combo{nullptr};               // AdwComboRow
    std::vector<bids::core::CertificateOption> m_cert_options;

    FilePicked    m_on_file_picked;
    TypeChanged   m_on_type_changed;
    SignRequested m_on_sign;

    // Reavalia a sensibilidade do botao "Assinar" (precisa de arquivo + cert).
    void update_sign_button_state();

    // build helpers
    void build_viewer(GtkWidget* container);
    void build_form(GtkWidget* container);
    void build_certificate_group(GtkWidget* page);     // G5
    void build_visible_signature_group(GtkWidget* page);

    // viewer helpers (G12)
    void close_document();                  // libera m_doc/m_page
    void render_current_page();             // recalcula tamanho/redesenha
    void go_to_page(int index);
    void update_page_label();
    bids::core::PageGeometry current_geometry() const;

    // G5 helpers
    void rebuild_certificate_rows();        // popula a AdwComboRow de m_cert_options
    void update_certificate_subtitle();     // subtitulo dinamico do selecionado

    // GTK callbacks (static — assinatura GCallback) -------------------------
    static void on_choose_clicked(GtkButton* btn, gpointer self);
    static void on_file_dialog_response(GObject* src, GAsyncResult* res, gpointer self);
    static void on_combo_notify_selected(GObject* obj, GParamSpec* pspec, gpointer self);
    static void on_choose_image_clicked(GtkButton* btn, gpointer self);
    static void on_image_dialog_response(GObject* src, GAsyncResult* res, gpointer self);

    // G5
    static void on_cert_combo_notify_selected(GObject* obj, GParamSpec* pspec, gpointer self);

    // G7 — botao "Assinar documento".
    static void on_sign_clicked(GtkButton* btn, gpointer self);

    // G12 viewer
    static void on_zoom_in_clicked(GtkButton* btn, gpointer self);
    static void on_zoom_out_clicked(GtkButton* btn, gpointer self);
    static void on_zoom_fit_clicked(GtkButton* btn, gpointer self);
    static void on_prev_page_clicked(GtkButton* btn, gpointer self);
    static void on_next_page_clicked(GtkButton* btn, gpointer self);
    static void on_draw(GtkDrawingArea* area, cairo_t* cr, int width, int height,
                        gpointer self);
    static void on_drag_begin(GtkGestureDrag* gesture, double start_x, double start_y,
                              gpointer self);
    static void on_drag_update(GtkGestureDrag* gesture, double offset_x, double offset_y,
                               gpointer self);
    static void on_drag_end(GtkGestureDrag* gesture, double offset_x, double offset_y,
                            gpointer self);
};

}  // namespace ui
