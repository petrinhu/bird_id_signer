// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/SignView.h"

#include <gio/gio.h>

#include <algorithm>
#include <string>

#include "core/signature_settings_builder.h"
#include "platform/pem_certificate_parser.h"

namespace ui {

namespace {

// Mapeamento display-string -> valor de API para o tipo de assinatura.
constexpr const char* kTypeApiValues[] = {
    "PDFSignature",   // "PDF (PAdES)"
    "CMS-attached",   // "CMS Attached"
    "CMS-detached",   // "CMS Detached"
};
constexpr guint kDefaultTypeIndex = 0;  // PDF (PAdES)

// Margem lateral (px) usada no ajuste de largura (fit-width) do viewer.
constexpr int kFitMargemPx = 24;

// Prefixo do data URI de PNG para o override de rubrica.
constexpr const char* kPngDataUriPrefix = "data:image/png;base64,";

// Nomes das paginas do GtkStack do viewer.
constexpr const char* kViewerPdfName = "pdf";
constexpr const char* kViewerPlaceholderName = "placeholder";

// Cor do overlay da rubrica (acento; sem hardcode de cor de tema — usa o accent
// translucido padrao). Mantida em RGBA neutro porque o cairo nao consulta o tema;
// o tom segue o azul de acento do Adwaita com alfa para nao tampar o texto.
constexpr double kRubricaR = 0.21;
constexpr double kRubricaG = 0.52;
constexpr double kRubricaB = 0.89;

// Tamanho da rubrica em pontos (espelha os defaults de G9).
constexpr int kRubricaLarguraPt = bids::core::kLarguraRubricaPadrao;
constexpr int kRubricaAlturaPt = bids::core::kAlturaRubricaPadrao;

}  // namespace

SignView::SignView(bids::core::IBirdIdGateway* gateway) : m_gateway{gateway} {
    // Layout B (ADR-012): caixa vertical. Viewer no topo (expande), formulario
    // rolavel embaixo. GtkPaned daria divisor arrastavel, mas a HIG do GNOME
    // prefere proporcao fixa aqui — viewer domina, form compacto.
    m_root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);

    build_viewer(m_root);
    build_form(m_root);
}

SignView::~SignView() {
    close_document();
}

// ── Viewer PDF (G12) ────────────────────────────────────────────────────────

void SignView::build_viewer(GtkWidget* container) {
    // GtkStack troca entre o viewer (PDF) e o placeholder (nao-PDF).
    m_viewer_stack = gtk_stack_new();
    gtk_widget_set_vexpand(m_viewer_stack, TRUE);
    gtk_widget_set_size_request(m_viewer_stack, -1, 280);

    // --- Pagina "pdf": barra de ferramentas + area de desenho rolavel --------
    GtkWidget* pdf_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);

    // Barra: navegacao + zoom. Usa GtkActionBar (HIG para acoes contextuais).
    GtkWidget* toolbar = gtk_action_bar_new();

    m_prev_btn = gtk_button_new_from_icon_name("go-previous-symbolic");
    gtk_widget_set_tooltip_text(m_prev_btn, "Pagina anterior");
    gtk_accessible_update_property(GTK_ACCESSIBLE(m_prev_btn),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, "Pagina anterior", -1);
    g_signal_connect(m_prev_btn, "clicked", G_CALLBACK(on_prev_page_clicked), this);
    gtk_action_bar_pack_start(GTK_ACTION_BAR(toolbar), m_prev_btn);

    m_page_label = gtk_label_new("Pagina 0 de 0");
    gtk_action_bar_pack_start(GTK_ACTION_BAR(toolbar), m_page_label);

    m_next_btn = gtk_button_new_from_icon_name("go-next-symbolic");
    gtk_widget_set_tooltip_text(m_next_btn, "Proxima pagina");
    gtk_accessible_update_property(GTK_ACCESSIBLE(m_next_btn),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, "Proxima pagina", -1);
    g_signal_connect(m_next_btn, "clicked", G_CALLBACK(on_next_page_clicked), this);
    gtk_action_bar_pack_start(GTK_ACTION_BAR(toolbar), m_next_btn);

    GtkWidget* zoom_out = gtk_button_new_from_icon_name("zoom-out-symbolic");
    gtk_widget_set_tooltip_text(zoom_out, "Diminuir zoom");
    gtk_accessible_update_property(GTK_ACCESSIBLE(zoom_out),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, "Diminuir zoom", -1);
    g_signal_connect(zoom_out, "clicked", G_CALLBACK(on_zoom_out_clicked), this);
    gtk_action_bar_pack_end(GTK_ACTION_BAR(toolbar), zoom_out);

    GtkWidget* zoom_fit = gtk_button_new_from_icon_name("zoom-fit-best-symbolic");
    gtk_widget_set_tooltip_text(zoom_fit, "Ajustar a largura");
    gtk_accessible_update_property(GTK_ACCESSIBLE(zoom_fit),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, "Ajustar a largura", -1);
    g_signal_connect(zoom_fit, "clicked", G_CALLBACK(on_zoom_fit_clicked), this);
    gtk_action_bar_pack_end(GTK_ACTION_BAR(toolbar), zoom_fit);

    GtkWidget* zoom_in = gtk_button_new_from_icon_name("zoom-in-symbolic");
    gtk_widget_set_tooltip_text(zoom_in, "Aumentar zoom");
    gtk_accessible_update_property(GTK_ACCESSIBLE(zoom_in),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, "Aumentar zoom", -1);
    g_signal_connect(zoom_in, "clicked", G_CALLBACK(on_zoom_in_clicked), this);
    gtk_action_bar_pack_end(GTK_ACTION_BAR(toolbar), zoom_in);

    gtk_box_append(GTK_BOX(pdf_box), toolbar);

    // Area de desenho rolavel.
    GtkWidget* scrolled = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scrolled, TRUE);

    m_drawing_area = gtk_drawing_area_new();
    gtk_widget_set_hexpand(m_drawing_area, TRUE);
    gtk_widget_set_vexpand(m_drawing_area, TRUE);
    gtk_accessible_update_property(
        GTK_ACCESSIBLE(m_drawing_area), GTK_ACCESSIBLE_PROPERTY_LABEL,
        "Pre-visualizacao do PDF. Arraste o retangulo para posicionar a assinatura.",
        -1);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(m_drawing_area), on_draw, this,
                                   nullptr);

    // Gesto de arraste para reposicionar o retangulo da rubrica.
    GtkGesture* drag = gtk_gesture_drag_new();
    g_signal_connect(drag, "drag-begin", G_CALLBACK(on_drag_begin), this);
    g_signal_connect(drag, "drag-update", G_CALLBACK(on_drag_update), this);
    g_signal_connect(drag, "drag-end", G_CALLBACK(on_drag_end), this);
    gtk_widget_add_controller(m_drawing_area, GTK_EVENT_CONTROLLER(drag));

    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scrolled), m_drawing_area);
    gtk_box_append(GTK_BOX(pdf_box), scrolled);

    gtk_stack_add_named(GTK_STACK(m_viewer_stack), pdf_box, kViewerPdfName);

    // --- Pagina "placeholder": nao-PDF (CMS) ---------------------------------
    GtkWidget* placeholder = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(placeholder),
                                  "text-x-generic-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(placeholder),
                              "Sem pre-visualizacao");
    adw_status_page_set_description(
        ADW_STATUS_PAGE(placeholder),
        "Este tipo de arquivo nao tem pre-visualizacao. A assinatura segue "
        "normalmente.");
    gtk_stack_add_named(GTK_STACK(m_viewer_stack), placeholder,
                        kViewerPlaceholderName);

    // Estado inicial: placeholder ate um documento ser aberto.
    gtk_stack_set_visible_child_name(GTK_STACK(m_viewer_stack),
                                     kViewerPlaceholderName);

    gtk_box_append(GTK_BOX(container), m_viewer_stack);
}

void SignView::close_document() {
    if (m_page) {
        g_object_unref(m_page);
        m_page = nullptr;
    }
    if (m_doc) {
        g_object_unref(m_doc);
        m_doc = nullptr;
    }
    m_page_count = 0;
    m_page_index = 0;
    m_page_dim = {};
    m_drag_pos.reset();
}

void SignView::open_document(const std::filesystem::path& path) {
    close_document();

    // So tenta PDF se a extensao for .pdf (case-insensitive). Demais tipos vao
    // direto ao placeholder — coerente com o tipo automatico por extensao (ADR-013).
    std::string ext = path.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    if (ext == ".pdf") {
        GError* err = nullptr;
        GFile* gfile = g_file_new_for_path(path.c_str());
        char* uri = g_file_get_uri(gfile);
        g_object_unref(gfile);
        m_doc = poppler_document_new_from_file(uri, nullptr, &err);
        g_free(uri);
        if (err) {
            // PDF protegido por senha ou corrompido: cai no placeholder sem
            // derrubar o fluxo. ADR-006: nao logamos o caminho aqui (PII).
            g_error_free(err);
        }
    }

    if (m_doc) {
        m_page_count = poppler_document_get_n_pages(m_doc);
        m_zoom = 1.0;  // fit recalculado na primeira alocacao de tamanho
        go_to_page(0);
        gtk_stack_set_visible_child_name(GTK_STACK(m_viewer_stack), kViewerPdfName);
    } else {
        gtk_stack_set_visible_child_name(GTK_STACK(m_viewer_stack),
                                         kViewerPlaceholderName);
    }
}

void SignView::go_to_page(int index) {
    if (!m_doc) {
        return;
    }
    m_page_index = bids::core::clamp_pagina(index, m_page_count);
    if (m_page) {
        g_object_unref(m_page);
        m_page = nullptr;
    }
    m_page = poppler_document_get_page(m_doc, m_page_index);
    if (m_page) {
        double w = 0.0;
        double h = 0.0;
        poppler_page_get_size(m_page, &w, &h);
        m_page_dim = bids::core::DimensaoPagina{static_cast<int>(w),
                                                static_cast<int>(h)};
    }
    // Mudar de pagina descarta a posicao arrastada (cada pagina tem a sua).
    m_drag_pos.reset();
    update_page_label();
    render_current_page();
}

void SignView::update_page_label() {
    if (!m_page_label) {
        return;
    }
    const std::string txt =
        "Pagina " + std::to_string(m_page_index + 1) + " de " +
        std::to_string(m_page_count);
    gtk_label_set_text(GTK_LABEL(m_page_label), txt.c_str());

    const bool tem_doc = m_doc != nullptr && m_page_count > 0;
    gtk_widget_set_sensitive(m_prev_btn, tem_doc && m_page_index > 0);
    gtk_widget_set_sensitive(m_next_btn, tem_doc && m_page_index < m_page_count - 1);
}

bids::core::PageGeometry SignView::current_geometry() const {
    const int w = gtk_widget_get_width(m_drawing_area);
    const int h = gtk_widget_get_height(m_drawing_area);
    return bids::core::calcular_page_geometry(m_page_dim,
                                              bids::core::ViewportSize{w, h}, m_zoom);
}

void SignView::render_current_page() {
    if (!m_drawing_area) {
        return;
    }
    // Dimensiona a area de desenho ao tamanho da pagina ampliada para que o
    // GtkScrolledWindow ofereca barras de rolagem quando o zoom passa do viewport.
    const int largura_px = static_cast<int>(m_page_dim.largura * m_zoom);
    const int altura_px = static_cast<int>(m_page_dim.altura * m_zoom);
    gtk_widget_set_size_request(m_drawing_area, std::max(1, largura_px),
                                std::max(1, altura_px));
    gtk_widget_queue_draw(m_drawing_area);
}

// ── Formulario (base do Layout B) ────────────────────────────────────────────

void SignView::build_form(GtkWidget* container) {
    // O formulario fica num GtkScrolledWindow para nao espremer o viewer em
    // janelas baixas; altura modesta (a maioria dos campos esta no expander).
    GtkWidget* scrolled = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scrolled),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_size_request(scrolled, -1, 220);

    GtkWidget* page = adw_preferences_page_new();

    // ── Grupo: documento ──────────────────────────────────────────────────
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group),
                                    "Documento a Assinar");
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(group));

    GtkWidget* file_row = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(file_row), "Documento");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(file_row),
                                "Nenhum arquivo selecionado");
    m_file_label = file_row;

    GtkWidget* choose_btn = gtk_button_new_with_label("Escolher\xE2\x80\xA6");
    gtk_widget_set_valign(choose_btn, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(choose_btn, "suggested-action");
    gtk_widget_set_tooltip_text(choose_btn, "Escolher documento para assinar");
    g_signal_connect(choose_btn, "clicked", G_CALLBACK(on_choose_clicked), this);
    adw_action_row_add_suffix(ADW_ACTION_ROW(file_row), choose_btn);
    adw_action_row_set_activatable_widget(ADW_ACTION_ROW(file_row), choose_btn);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), file_row);

    const char* type_strings[] = {"PDF (PAdES)", "CMS Attached", "CMS Detached",
                                  nullptr};
    GtkStringList* string_list = gtk_string_list_new(type_strings);
    GtkWidget* combo_row = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(combo_row),
                                  "Tipo de Assinatura");
    adw_combo_row_set_model(ADW_COMBO_ROW(combo_row), G_LIST_MODEL(string_list));
    adw_combo_row_set_selected(ADW_COMBO_ROW(combo_row), kDefaultTypeIndex);
    g_object_unref(string_list);
    m_type_combo = combo_row;
    g_signal_connect(combo_row, "notify::selected",
                     G_CALLBACK(on_combo_notify_selected), this);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), combo_row);

    // ── Grupo: certificado (G5) ───────────────────────────────────────────
    build_certificate_group(page);

    // ── Grupo: assinatura visivel (G9) ────────────────────────────────────
    build_visible_signature_group(page);

    // ── Acao primaria: Assinar documento (G7) ─────────────────────────────
    GtkWidget* action_group = adw_preferences_group_new();
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(action_group));
    m_sign_btn = gtk_button_new_with_label("Assinar documento");
    gtk_widget_add_css_class(m_sign_btn, "suggested-action");
    gtk_widget_add_css_class(m_sign_btn, "pill");
    gtk_widget_set_halign(m_sign_btn, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_top(m_sign_btn, 6);
    gtk_widget_set_tooltip_text(m_sign_btn,
                                "Iniciar a assinatura do documento escolhido");
    // Desabilitado ate haver arquivo + certificado (update_sign_button_state).
    gtk_widget_set_sensitive(m_sign_btn, FALSE);
    g_signal_connect(m_sign_btn, "clicked", G_CALLBACK(on_sign_clicked), this);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(action_group), m_sign_btn);

    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scrolled), page);
    gtk_box_append(GTK_BOX(container), scrolled);
}

// ── Dropdown de certificado (G5) ──────────────────────────────────────────────

void SignView::build_certificate_group(GtkWidget* page) {
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group), "Certificado");
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(group),
        "Certificado usado para assinar o documento.");
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(group));

    m_cert_combo = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(m_cert_combo),
                                  "Titular");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(m_cert_combo),
                                "Entre na sua conta para listar os certificados.");
    // Lista vazia ate certificate-discovery (A5) responder. Desabilitado enquanto
    // nao ha opcoes, para nao sugerir uma escolha inexistente.
    gtk_widget_set_sensitive(m_cert_combo, FALSE);
    g_signal_connect(m_cert_combo, "notify::selected",
                     G_CALLBACK(on_cert_combo_notify_selected), this);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), m_cert_combo);
}

void SignView::load_certificates(const bids::core::SecureString& access_token) {
    if (!m_gateway) {
        return;
    }
    auto result = m_gateway->certificate_discovery(access_token);
    if (!result) {
        adw_action_row_set_subtitle(
            ADW_ACTION_ROW(m_cert_combo),
            "Nao foi possivel listar os certificados. Tente novamente.");
        return;
    }
    // Logica pura (Back, G5): monta as opcoes injetando o parser de PEM (Foundation).
    m_cert_options =
        bids::core::montar_opcoes(*result, bids::platform::parse_pem_subject);
    rebuild_certificate_rows();
}

void SignView::rebuild_certificate_rows() {
    GtkStringList* model = gtk_string_list_new(nullptr);
    for (const auto& opt : m_cert_options) {
        gtk_string_list_append(model, opt.cn.c_str());
    }
    adw_combo_row_set_model(ADW_COMBO_ROW(m_cert_combo), G_LIST_MODEL(model));
    g_object_unref(model);

    const bool tem = !m_cert_options.empty();
    gtk_widget_set_sensitive(m_cert_combo, tem);
    if (tem) {
        adw_combo_row_set_selected(ADW_COMBO_ROW(m_cert_combo), 0);
        update_certificate_subtitle();
    } else {
        adw_action_row_set_subtitle(ADW_ACTION_ROW(m_cert_combo),
                                    "Nenhum certificado disponivel.");
    }
}

void SignView::update_certificate_subtitle() {
    const guint idx = adw_combo_row_get_selected(ADW_COMBO_ROW(m_cert_combo));
    const auto* sel =
        bids::core::selecionar(m_cert_options, static_cast<int>(idx));
    if (!sel) {
        return;
    }
    const std::string sub = bids::core::formatar_subtitulo(*sel);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(m_cert_combo), sub.c_str());

    // Ter um certificado selecionado pode habilitar o botao Assinar (G7).
    update_sign_button_state();
}

std::string SignView::current_certificate_alias() const {
    const guint idx = adw_combo_row_get_selected(ADW_COMBO_ROW(m_cert_combo));
    const auto* sel =
        bids::core::selecionar(m_cert_options, static_cast<int>(idx));
    return sel ? sel->alias : std::string{};
}

// ── Disparo do fluxo (G7) ─────────────────────────────────────────────────────

void SignView::set_on_sign(SignRequested cb) {
    m_on_sign = std::move(cb);
}

std::filesystem::path SignView::selected_file_path() const {
    return m_selected_path;
}

bids::core::DocumentType SignView::selected_document_type() const {
    // O combo expoe PDF (0), CMS-attached (1), CMS-detached (2). Para PDF, o tipo
    // automatico por extensao (ADR-013) confirma a escolha; para os demais, a
    // selecao manual prevalece (CMS-detached e a opcao "Avancado" do combo).
    const guint idx = adw_combo_row_get_selected(ADW_COMBO_ROW(m_type_combo));
    switch (idx) {
        case 1:
            return bids::core::DocumentType::CmsAttached;
        case 2:
            return bids::core::DocumentType::CmsDetached;
        case 0:
        default:
            return bids::core::DocumentType::PdfSignature;
    }
}

void SignView::update_sign_button_state() {
    if (!m_sign_btn) {
        return;
    }
    // Habilita so quando ha arquivo escolhido E um certificado selecionado — o
    // minimo que a montagem do SignFlowRequest exige (validate_request_input).
    const bool tem_arquivo = !m_selected_path.empty();
    const bool tem_cert = !current_certificate_alias().empty();
    gtk_widget_set_sensitive(m_sign_btn, tem_arquivo && tem_cert ? TRUE : FALSE);
}

void SignView::set_controls_sensitive(bool sensitive) {
    // Desabilita os pontos de entrada enquanto o fluxo roda (a ProgressView toma
    // a tela; ao terminar, a MainWindow reabilita). O botao Assinar segue a regra
    // de update_sign_button_state quando reabilitado.
    if (m_type_combo) gtk_widget_set_sensitive(m_type_combo, sensitive ? TRUE : FALSE);
    if (m_cert_combo) {
        gtk_widget_set_sensitive(m_cert_combo,
                                 sensitive && !m_cert_options.empty() ? TRUE : FALSE);
    }
    if (sensitive) {
        update_sign_button_state();
    } else if (m_sign_btn) {
        gtk_widget_set_sensitive(m_sign_btn, FALSE);
    }
}

// static
void SignView::on_sign_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    if (self->m_on_sign) {
        self->m_on_sign();
    }
}

// ── Assinatura visivel (G9) ────────────────────────────────────────────────

void SignView::build_visible_signature_group(GtkWidget* page) {
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group),
                                    "Assinatura no Documento");
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(group),
        "Estas opcoes valem para documentos PDF. Arraste o retangulo na "
        "pre-visualizacao para mover a assinatura.");
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(group));

    GtkWidget* visivel = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(visivel),
                                  "Mostrar assinatura no documento");
    adw_action_row_set_subtitle(
        ADW_ACTION_ROW(visivel),
        "Exibe o carimbo de assinatura na pagina do PDF.");
    adw_switch_row_set_active(ADW_SWITCH_ROW(visivel), TRUE);
    m_visivel_switch = visivel;
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), visivel);

    GtkWidget* expander = adw_expander_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(expander),
                                  "Detalhes da assinatura");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(expander),
                                "Motivo, local, contato e pagina (opcional).");
    adw_expander_row_set_expanded(ADW_EXPANDER_ROW(expander), FALSE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), expander);

    GtkWidget* motivo = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(motivo), "Motivo");
    m_motivo_row = motivo;
    adw_expander_row_add_row(ADW_EXPANDER_ROW(expander), motivo);

    GtkWidget* local = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(local), "Local");
    m_local_row = local;
    adw_expander_row_add_row(ADW_EXPANDER_ROW(expander), local);

    GtkWidget* contato = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(contato), "Contato");
    m_contato_row = contato;
    adw_expander_row_add_row(ADW_EXPANDER_ROW(expander), contato);

    GtkWidget* pagina = adw_spin_row_new_with_range(1, 9999, 1);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(pagina), "Pagina");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(pagina),
                                "Pagina do PDF onde o carimbo aparece.");
    adw_spin_row_set_value(ADW_SPIN_ROW(pagina), 1);
    m_pagina_spin = pagina;
    adw_expander_row_add_row(ADW_EXPANDER_ROW(expander), pagina);

    GtkWidget* imagem = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(imagem),
                                  "Imagem da rubrica");
    adw_action_row_set_subtitle(
        ADW_ACTION_ROW(imagem),
        "Avancado: usar uma imagem PNG propria. Vazio = padrao do certificado.");
    GtkWidget* img_btn = gtk_button_new_with_label("Escolher imagem\xE2\x80\xA6");
    gtk_widget_set_valign(img_btn, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(img_btn, "Escolher uma imagem PNG para a rubrica");
    g_signal_connect(img_btn, "clicked", G_CALLBACK(on_choose_image_clicked), this);
    adw_action_row_add_suffix(ADW_ACTION_ROW(imagem), img_btn);
    adw_action_row_set_activatable_widget(ADW_ACTION_ROW(imagem), img_btn);
    m_imagem_row = imagem;
    adw_expander_row_add_row(ADW_EXPANDER_ROW(expander), imagem);
}

void SignView::set_on_file_picked(FilePicked cb) {
    m_on_file_picked = std::move(cb);
}

void SignView::set_on_type_changed(TypeChanged cb) {
    m_on_type_changed = std::move(cb);
}

bids::core::SignatureSettings SignView::current_signature_settings() const {
    bids::core::RubricaInput entrada;
    entrada.visivel =
        adw_switch_row_get_active(ADW_SWITCH_ROW(m_visivel_switch)) != FALSE;

    if (const char* motivo = gtk_editable_get_text(GTK_EDITABLE(m_motivo_row))) {
        entrada.motivo = motivo;
    }
    if (const char* local = gtk_editable_get_text(GTK_EDITABLE(m_local_row))) {
        entrada.local = local;
    }
    if (const char* contato = gtk_editable_get_text(GTK_EDITABLE(m_contato_row))) {
        entrada.contato = contato;
    }
    entrada.pagina =
        static_cast<int>(adw_spin_row_get_value(ADW_SPIN_ROW(m_pagina_spin)));

    if (!m_imagem_png_path.empty()) {
        gchar* contents = nullptr;
        gsize len = 0;
        GError* err = nullptr;
        if (g_file_get_contents(m_imagem_png_path.c_str(), &contents, &len, &err)) {
            gchar* b64 =
                g_base64_encode(reinterpret_cast<const guchar*>(contents), len);
            entrada.imagem_data_uri = std::string(kPngDataUriPrefix) + b64;
            g_free(b64);
            g_free(contents);
        } else if (err) {
            g_error_free(err);
        }
    }

    // Dimensao da pagina: real (do viewer) quando ha PDF; senao A4 retrato como
    // fallback (mesmo default historico). O builder G9 calcula center-bottom.
    const bids::core::DimensaoPagina dim =
        (m_doc && m_page_dim.largura > 0)
            ? m_page_dim
            : bids::core::DimensaoPagina{595, 842};

    bids::core::SignatureSettings s =
        bids::core::montar_assinatura_visivel(entrada, dim);

    // G12: se o usuario arrastou a rubrica, a posicao escolhida sobrescreve o
    // center-bottom (mantendo visibilidade/pagina/metadados do builder).
    if (entrada.visivel && m_drag_pos) {
        s.sign_x = m_drag_pos->sign_x;
        s.sign_y = m_drag_pos->sign_y;
        s.sign_width = m_drag_pos->sign_width;
        s.sign_height = m_drag_pos->sign_height;
    }
    return s;
}

// ── Callbacks de arquivo / tipo / imagem (estaticos) ──────────────────────────

// static
void SignView::on_choose_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    GtkFileDialog* dialog = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dialog, "Selecionar documento para assinar");
    gtk_file_dialog_set_modal(dialog, TRUE);

    GtkFileFilter* filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "Todos os arquivos");
    gtk_file_filter_add_pattern(filter, "*");
    GListStore* filters = g_list_store_new(GTK_TYPE_FILE_FILTER);
    g_list_store_append(filters, filter);
    g_object_unref(filter);
    gtk_file_dialog_set_filters(dialog, G_LIST_MODEL(filters));
    g_object_unref(filters);

    gtk_file_dialog_open(dialog, nullptr, nullptr, on_file_dialog_response, self);
}

// static
void SignView::on_file_dialog_response(GObject* src, GAsyncResult* res,
                                       gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    GError* err = nullptr;
    GFile* file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, &err);
    g_object_unref(src);
    if (!file) {
        if (err) g_error_free(err);
        return;
    }
    char* path_str = g_file_get_path(file);
    g_object_unref(file);
    if (!path_str) return;

    std::filesystem::path chosen_path(path_str);
    g_free(path_str);

    adw_action_row_set_subtitle(ADW_ACTION_ROW(self->m_file_label),
                                chosen_path.filename().c_str());

    // G4: guarda o caminho para montar o SignFlowRequest (G7) e habilita o botao.
    self->m_selected_path = chosen_path;
    self->update_sign_button_state();

    // G12: abre no viewer (PDF) ou exibe placeholder (nao-PDF).
    self->open_document(chosen_path);

    if (self->m_on_file_picked) {
        self->m_on_file_picked(std::move(chosen_path));
    }
}

// static
void SignView::on_choose_image_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    GtkFileDialog* dialog = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dialog, "Selecionar imagem da rubrica (PNG)");
    gtk_file_dialog_set_modal(dialog, TRUE);

    GtkFileFilter* filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "Imagem PNG");
    gtk_file_filter_add_mime_type(filter, "image/png");
    gtk_file_filter_add_pattern(filter, "*.png");
    GListStore* filters = g_list_store_new(GTK_TYPE_FILE_FILTER);
    g_list_store_append(filters, filter);
    g_object_unref(filter);
    gtk_file_dialog_set_filters(dialog, G_LIST_MODEL(filters));
    g_object_unref(filters);

    gtk_file_dialog_open(dialog, nullptr, nullptr, on_image_dialog_response, self);
}

// static
void SignView::on_image_dialog_response(GObject* src, GAsyncResult* res,
                                        gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    GError* err = nullptr;
    GFile* file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, &err);
    g_object_unref(src);
    if (!file) {
        if (err) g_error_free(err);
        return;
    }
    char* path_str = g_file_get_path(file);
    g_object_unref(file);
    if (!path_str) return;

    self->m_imagem_png_path = std::filesystem::path(path_str);
    g_free(path_str);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(self->m_imagem_row),
                                self->m_imagem_png_path.filename().c_str());
}

// static
void SignView::on_combo_notify_selected(GObject* obj, GParamSpec* /*pspec*/,
                                        gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    guint idx = adw_combo_row_get_selected(ADW_COMBO_ROW(obj));
    constexpr guint kCount = sizeof(kTypeApiValues) / sizeof(kTypeApiValues[0]);
    if (idx >= kCount) idx = kDefaultTypeIndex;
    if (self->m_on_type_changed) {
        self->m_on_type_changed(std::string(kTypeApiValues[idx]));
    }
}

// static
void SignView::on_cert_combo_notify_selected(GObject* /*obj*/, GParamSpec* /*pspec*/,
                                             gpointer self_ptr) {
    static_cast<SignView*>(self_ptr)->update_certificate_subtitle();
}

// ── Callbacks do viewer (G12) ─────────────────────────────────────────────────

// static
void SignView::on_zoom_in_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    self->m_zoom = bids::core::aplicar_zoom_in(self->m_zoom);
    self->render_current_page();
}

// static
void SignView::on_zoom_out_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    self->m_zoom = bids::core::aplicar_zoom_out(self->m_zoom);
    self->render_current_page();
}

// static
void SignView::on_zoom_fit_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    const int w = gtk_widget_get_width(self->m_drawing_area);
    const int h = gtk_widget_get_height(self->m_drawing_area);
    self->m_zoom = bids::core::calcular_zoom_fit_width(
        self->m_page_dim, bids::core::ViewportSize{w, h}, kFitMargemPx);
    self->render_current_page();
}

// static
void SignView::on_prev_page_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    self->go_to_page(self->m_page_index - 1);
}

// static
void SignView::on_next_page_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    self->go_to_page(self->m_page_index + 1);
}

// static
void SignView::on_draw(GtkDrawingArea* /*area*/, cairo_t* cr, int /*width*/,
                       int /*height*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    if (!self->m_page) {
        return;
    }
    const bids::core::PageGeometry g = self->current_geometry();

    // Fundo branco da pagina (o PDF assume papel branco).
    cairo_save(cr);
    cairo_translate(cr, g.offset_x, g.offset_y);
    cairo_rectangle(cr, 0, 0, g.largura_px, g.altura_px);
    cairo_set_source_rgb(cr, 1.0, 1.0, 1.0);
    cairo_fill(cr);

    // Render da pagina na escala do zoom.
    cairo_scale(cr, self->m_zoom, self->m_zoom);
    poppler_page_render(self->m_page, cr);
    cairo_restore(cr);

    // Overlay da rubrica (so quando "mostrar assinatura" esta ligado).
    const bool visivel =
        adw_switch_row_get_active(ADW_SWITCH_ROW(self->m_visivel_switch)) != FALSE;
    if (!visivel) {
        return;
    }

    // Posicao do retangulo: arrastada (m_drag_pos) ou center-bottom default.
    bids::core::PosicaoRubricaPdf pos;
    if (self->m_drag_pos) {
        pos = *self->m_drag_pos;
    } else {
        const int x = std::max(0, (self->m_page_dim.largura - kRubricaLarguraPt) / 2);
        pos = bids::core::PosicaoRubricaPdf{x, bids::core::kMargemInferiorPadrao,
                                            kRubricaLarguraPt, kRubricaAlturaPt};
    }
    const bids::core::RetanguloRubrica r =
        bids::core::sign_xy_para_retangulo(pos, g);

    cairo_save(cr);
    cairo_rectangle(cr, r.x_px, r.y_px, r.largura_px, r.altura_px);
    cairo_set_source_rgba(cr, kRubricaR, kRubricaG, kRubricaB, 0.18);
    cairo_fill_preserve(cr);
    cairo_set_source_rgba(cr, kRubricaR, kRubricaG, kRubricaB, 0.9);
    cairo_set_line_width(cr, 2.0);
    cairo_stroke(cr);
    cairo_restore(cr);
}

// static
void SignView::on_drag_begin(GtkGestureDrag* /*gesture*/, double start_x,
                             double start_y, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    if (!self->m_page) {
        return;
    }
    self->m_dragging = true;
    // Retangulo inicial centrado no ponto de toque (canto sup-esq = toque menos
    // metade do tamanho atual em pixels), para o arraste parecer "pegar" a rubrica.
    const double w_px = kRubricaLarguraPt * self->m_zoom;
    const double h_px = kRubricaAlturaPt * self->m_zoom;
    self->m_drag_rect_inicio = bids::core::RetanguloRubrica{
        start_x - w_px / 2.0, start_y - h_px / 2.0, w_px, h_px};
}

// static
void SignView::on_drag_update(GtkGestureDrag* /*gesture*/, double offset_x,
                              double offset_y, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    if (!self->m_dragging || !self->m_page) {
        return;
    }
    bids::core::RetanguloRubrica r = self->m_drag_rect_inicio;
    r.x_px += offset_x;
    r.y_px += offset_y;
    const bids::core::PageGeometry g = self->current_geometry();
    self->m_drag_pos = bids::core::drag_para_sign_xy(r, g);
    gtk_widget_queue_draw(self->m_drawing_area);
}

// static
void SignView::on_drag_end(GtkGestureDrag* /*gesture*/, double offset_x,
                           double offset_y, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);
    if (!self->m_dragging || !self->m_page) {
        return;
    }
    bids::core::RetanguloRubrica r = self->m_drag_rect_inicio;
    r.x_px += offset_x;
    r.y_px += offset_y;
    const bids::core::PageGeometry g = self->current_geometry();
    self->m_drag_pos = bids::core::drag_para_sign_xy(r, g);
    self->m_dragging = false;
    gtk_widget_queue_draw(self->m_drawing_area);
}

}  // namespace ui
