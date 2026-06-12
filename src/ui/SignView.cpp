// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/SignView.h"

#include <gio/gio.h>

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

}  // namespace

SignView::SignView() {
    // ── Raiz: página de preferências libadwaita ──────────────────────────────
    // AdwPreferencesPage centraliza e limita a largura do conteúdo, dando a
    // aparência GNOME HIG padrão para formulários de configuração.
    GtkWidget* page = adw_preferences_page_new();

    // ── Grupo único ──────────────────────────────────────────────────────────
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
    g_signal_connect(choose_btn, "clicked", G_CALLBACK(on_choose_clicked), this);

    adw_action_row_add_suffix(ADW_ACTION_ROW(file_row), choose_btn);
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

    m_root = page;
}

void SignView::set_on_file_picked(FilePicked cb) {
    m_on_file_picked = std::move(cb);
}

void SignView::set_on_type_changed(TypeChanged cb) {
    m_on_type_changed = std::move(cb);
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
