// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/SignView.h"

#include <gio/gio.h>

#include "core/signature_settings_builder.h"

namespace ui {

namespace {

// Mapeamento display-string → valor de API para o tipo de assinatura.
// A ordem deve coincidir com as strings passadas ao GtkStringList abaixo.
constexpr const char* kTypeApiValues[] = {
    "PDFSignature",   // "PDF (PAdES)"
    "CMS-attached",   // "CMS Attached"
    "CMS-detached",   // "CMS Detached"
};

constexpr guint kDefaultTypeIndex = 0;  // PDF (PAdES)

// Dimensão de página default usada enquanto não há visualizador embutido (G12).
// A4 retrato em pontos PostScript. Ver TODO(G12) em SignView.h.
constexpr int kPaginaPadraoLargura = 595;
constexpr int kPaginaPadraoAltura = 842;

// Prefixo do data URI de PNG para o override de rubrica.
constexpr const char* kPngDataUriPrefix = "data:image/png;base64,";

}  // namespace

SignView::SignView() {
    // ── Raiz: página de preferências libadwaita ──────────────────────────────
    // AdwPreferencesPage centraliza e limita a largura do conteúdo, dando a
    // aparência GNOME HIG padrão para formulários de configuração.
    GtkWidget* page = adw_preferences_page_new();

    // ── Grupo: documento ─────────────────────────────────────────────────────
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group), "Documento a Assinar");
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(group));

    // ── Row 1: seleção de arquivo ────────────────────────────────────────────
    GtkWidget* file_row = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(file_row), "Documento");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(file_row), "Nenhum arquivo selecionado");

    // Guarda ponteiro para atualizar o subtítulo após a seleção.
    m_file_label = file_row;

    GtkWidget* choose_btn = gtk_button_new_with_label("Escolher…");
    gtk_widget_set_valign(choose_btn, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(choose_btn, "suggested-action");
    gtk_widget_set_tooltip_text(choose_btn, "Escolher documento para assinar");
    g_signal_connect(choose_btn, "clicked", G_CALLBACK(on_choose_clicked), this);

    adw_action_row_add_suffix(ADW_ACTION_ROW(file_row), choose_btn);
    adw_action_row_set_activatable_widget(ADW_ACTION_ROW(file_row), choose_btn);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), file_row);

    // ── Row 2: tipo de assinatura ────────────────────────────────────────────
    const char* type_strings[] = {
        "PDF (PAdES)",
        "CMS Attached",
        "CMS Detached",
        nullptr,
    };
    GtkStringList* string_list = gtk_string_list_new(type_strings);

    GtkWidget* combo_row = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(combo_row), "Tipo de Assinatura");
    adw_combo_row_set_model(ADW_COMBO_ROW(combo_row), G_LIST_MODEL(string_list));
    adw_combo_row_set_selected(ADW_COMBO_ROW(combo_row), kDefaultTypeIndex);
    g_object_unref(string_list);  // a ComboRow detém sua própria referência

    m_type_combo = combo_row;

    g_signal_connect(combo_row, "notify::selected",
                     G_CALLBACK(on_combo_notify_selected), this);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), combo_row);

    // ── Grupo: assinatura visível (G9) ───────────────────────────────────────
    build_visible_signature_group(page);

    m_root = page;
}

void SignView::build_visible_signature_group(GtkWidget* page) {
    // Grupo dedicado às opções de assinatura visível. Sem jargão cripto
    // (ADR-013): rótulos amigáveis em pt-br.
    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group),
                                    "Assinatura no Documento");
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(group),
        "Estas opções valem para documentos PDF.");
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(group));

    // Interruptor: "Mostrar assinatura no documento" — ligado por default
    // (visible=true, ADR-013). A maioria mantém o default.
    GtkWidget* visivel = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(visivel),
                                  "Mostrar assinatura no documento");
    adw_action_row_set_subtitle(
        ADW_ACTION_ROW(visivel),
        "Exibe o carimbo de assinatura na página do PDF.");
    adw_switch_row_set_active(ADW_SWITCH_ROW(visivel), TRUE);
    m_visivel_switch = visivel;
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), visivel);

    // Expander recolhido por default (a maioria usa o padrão). Reúne os detalhes
    // opcionais para não poluir a tela inicial.
    GtkWidget* expander = adw_expander_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(expander),
                                  "Detalhes da assinatura");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(expander),
                                "Motivo, local, contato e página (opcional).");
    adw_expander_row_set_expanded(ADW_EXPANDER_ROW(expander), FALSE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), expander);

    // Motivo / Local / Contato — AdwEntryRow (rótulo flutuante embutido).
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

    // Página (1-based). AdwSpinRow com mínimo 1 — não existe página 0.
    GtkWidget* pagina = adw_spin_row_new_with_range(1, 9999, 1);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(pagina), "Página");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(pagina),
                                "Página do PDF onde o carimbo aparece.");
    adw_spin_row_set_value(ADW_SPIN_ROW(pagina), 1);
    m_pagina_spin = pagina;
    adw_expander_row_add_row(ADW_EXPANDER_ROW(expander), pagina);

    // Sub-seção "Avançado": imagem PNG própria (override). Vazio = padrão do
    // Bird-ID (o CESS desenha o carimbo a partir do certificado, ADR-013).
    GtkWidget* imagem = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(imagem), "Imagem da rubrica");
    adw_action_row_set_subtitle(
        ADW_ACTION_ROW(imagem),
        "Avançado: usar uma imagem PNG própria. Vazio = padrão do certificado.");
    GtkWidget* img_btn = gtk_button_new_with_label("Escolher imagem…");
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
    // Casca fina: lê o estado dos controles para um RubricaInput e delega toda a
    // regra de negócio (posição center-bottom, clamp, defaults, saneamento de
    // página) à função pura do Back. Nenhum cálculo de geometria aqui.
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
            // Falha de leitura não derruba o fluxo: cai no padrão do certificado.
            g_error_free(err);
        }
    }

    // TODO(G12): substituir as dimensões fixas pela página real do viewer.
    return bids::core::montar_assinatura_visivel(
        entrada,
        bids::core::DimensaoPagina{kPaginaPadraoLargura, kPaginaPadraoAltura});
}

// static
void SignView::on_choose_clicked(GtkButton* /*btn*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);

    GtkFileDialog* dialog = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dialog, "Selecionar documento para assinar");
    gtk_file_dialog_set_modal(dialog, TRUE);

    // Filtro "todos os arquivos" — sem restrição de MIME para suportar PDF,
    // imagens, DOCX, ZIP etc. conforme os tipos suportados pelo CESS.
    GtkFileFilter* filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "Todos os arquivos");
    gtk_file_filter_add_pattern(filter, "*");

    GListStore* filters = g_list_store_new(GTK_TYPE_FILE_FILTER);
    g_list_store_append(filters, filter);
    g_object_unref(filter);

    gtk_file_dialog_set_filters(dialog, G_LIST_MODEL(filters));
    g_object_unref(filters);

    // Abre a caixa de diálogo de forma assíncrona; a janela pai é nullptr para
    // usar o toplevel da view. O callback recebe this via gpointer.
    gtk_file_dialog_open(dialog,
                         nullptr,          // parent window — toplevel inferido
                         nullptr,          // GCancellable
                         on_file_dialog_response,
                         self);
    // dialog é mantido vivo pelo ciclo async; liberado no callback.
}

// static
void SignView::on_file_dialog_response(GObject* src, GAsyncResult* res, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);

    GError* err = nullptr;
    GFile* file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, &err);

    g_object_unref(src);  // libera o GtkFileDialog

    if (!file) {
        // Cancelamento pelo usuário não é erro — apenas ignora.
        if (err) g_error_free(err);
        return;
    }

    char* path_str = g_file_get_path(file);
    g_object_unref(file);

    if (!path_str) return;

    std::filesystem::path chosen_path(path_str);
    g_free(path_str);

    // Atualiza o subtítulo da row com o basename do arquivo escolhido.
    adw_action_row_set_subtitle(ADW_ACTION_ROW(self->m_file_label),
                                chosen_path.filename().c_str());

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

    // Restringe a PNG: é o formato aceito pelo CESS para visible_sign_img.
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
void SignView::on_image_dialog_response(GObject* src, GAsyncResult* res, gpointer self_ptr) {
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

    // Mostra o arquivo escolhido no subtítulo da row de imagem (feedback visual).
    adw_action_row_set_subtitle(ADW_ACTION_ROW(self->m_imagem_row),
                                self->m_imagem_png_path.filename().c_str());
}

// static
void SignView::on_combo_notify_selected(GObject* obj, GParamSpec* /*pspec*/, gpointer self_ptr) {
    auto* self = static_cast<SignView*>(self_ptr);

    guint idx = adw_combo_row_get_selected(ADW_COMBO_ROW(obj));

    // Índice fora do array → usa o valor padrão de segurança.
    constexpr guint kCount = sizeof(kTypeApiValues) / sizeof(kTypeApiValues[0]);
    if (idx >= kCount) idx = kDefaultTypeIndex;

    if (self->m_on_type_changed) {
        self->m_on_type_changed(std::string(kTypeApiValues[idx]));
    }
}

}  // namespace ui
