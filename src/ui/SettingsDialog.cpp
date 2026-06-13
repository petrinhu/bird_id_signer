// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/SettingsDialog.h"

#include <iostream>

namespace ui {

namespace {

// Strings padrão exibidas como dica nos campos de entrada.
constexpr const char* kCessUrlPlaceholder = "http://cess.local";

// Rótulos do AdwComboRow de ambiente. A ordem define o índice persistido:
//   0 = Produção, 1 = Homologação. on_save_clicked() converte índice → string.
constexpr const char* kEnvLabels[] = {"Produção", "Homologação", nullptr};
constexpr const char* kEnvValues[] = {"prod", "homo"};

constexpr const char* kBannerHttpWarning =
    "Atenção: conexão HTTP fora de loopback. "
    "Os dados trafegam sem criptografia TLS.";

// Lê o texto de um AdwEntryRow / AdwPasswordEntryRow. Ambos implementam
// GtkEditable, então gtk_editable_get_text é o caminho de API correto — não
// existe adw_entry_row_get_text na libadwaita. Devolve "" se row for nullptr.
std::string row_text(GtkWidget* row) {
    if (!row) return {};
    const char* text = gtk_editable_get_text(GTK_EDITABLE(row));
    return text ? std::string(text) : std::string{};
}

// Hosts considerados loopback (não disparam o aviso de HTTP inseguro).
// "localhost", "::1" e "[::1]" exigem match exato — um prefixo permitiria que
// "localhost.attacker.example" fosse tratado como seguro. Já "127." casa toda
// a faixa 127.0.0.0/8 (qualquer 127.x.y.z é loopback por definição).
bool host_is_loopback(const std::string& host) {
    return host == "localhost" || host == "::1" || host == "[::1]" ||
           host.rfind("127.", 0) == 0;
}

}  // namespace

SettingsDialog::SettingsDialog(GtkWindow* parent, bids::core::ISecretStore* store)
    : parent_(parent), store_(store) {}

// static
bool SettingsDialog::is_http_non_loopback(const std::string& url) {
    constexpr std::string_view kHttp = "http://";
    if (url.rfind(kHttp, 0) != 0) {
        return false;  // https:// (ou outro esquema) nunca dispara o aviso.
    }

    // Extrai o host: do fim do "http://" até o primeiro '/', ':' ou fim.
    std::string rest = url.substr(kHttp.size());
    std::size_t end = rest.find_first_of(":/");
    std::string host = (end == std::string::npos) ? rest : rest.substr(0, end);

    if (host.empty()) return false;
    return !host_is_loopback(host);
}

void SettingsDialog::build_dialog() {
    // ── Raiz do diálogo ──────────────────────────────────────────────────────
    // AdwPreferencesDialog (>= 1.4) é a forma moderna, apresentada como bottom
    // sheet adaptativo. Em libadwaita < 1.4 cai para AdwPreferencesWindow, uma
    // GtkWindow modal clássica. As demais chamadas (page/group/rows) são comuns
    // às duas APIs; só a criação e a apresentação/fechamento divergem.
#if ADW_CHECK_VERSION(1, 4, 0)
    dialog_ = GTK_WIDGET(adw_preferences_dialog_new());
#else
    dialog_ = GTK_WIDGET(adw_preferences_window_new());
    gtk_window_set_modal(GTK_WINDOW(dialog_), TRUE);
    gtk_window_set_title(GTK_WINDOW(dialog_), "Configurações");
    gtk_window_set_default_size(GTK_WINDOW(dialog_), 560, 620);
#endif

    GtkWidget* page = adw_preferences_page_new();
    gtk_widget_set_name(page, "settings-page");

    // ── Grupo: Servidor CESS ─────────────────────────────────────────────────
    GtkWidget* cess_group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(cess_group),
                                    "Servidor CESS");

    cess_url_row_ = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(cess_url_row_),
                                  "URL do servidor CESS");
    // O placeholder vai no campo de texto via GtkEditable; a AdwEntryRow exibe
    // o título como floating label e o texto digitado abaixo.
    gtk_editable_set_text(GTK_EDITABLE(cess_url_row_), kCessUrlPlaceholder);
    g_signal_connect_swapped(cess_url_row_, "changed",
                             G_CALLBACK(+[](gpointer self) {
                                 static_cast<SettingsDialog*>(self)
                                     ->on_cess_url_changed();
                             }),
                             this);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(cess_group), cess_url_row_);

    env_row_ = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(env_row_), "Ambiente");
    GtkStringList* env_model = gtk_string_list_new(kEnvLabels);
    adw_combo_row_set_model(ADW_COMBO_ROW(env_row_), G_LIST_MODEL(env_model));
    adw_combo_row_set_selected(ADW_COMBO_ROW(env_row_), 0);
    g_object_unref(env_model);  // a ComboRow retém sua própria referência.
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(cess_group), env_row_);

    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(cess_group));

    // ── Grupo: Bird-ID ───────────────────────────────────────────────────────
    GtkWidget* bird_group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(bird_group), "Bird-ID");
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(bird_group),
        "Credenciais do aplicativo registrado na plataforma Bird-ID. Obtenha em "
        "developers.birdid.com.br.");

    client_id_row_ = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(client_id_row_),
                                  "ID do Aplicativo");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(bird_group), client_id_row_);

    // AdwPasswordEntryRow (>= 1.2) mascara o texto e oferece o botão de revelar
    // acessível por padrão. Em versões anteriores, uma AdwEntryRow com
    // input-purpose=PASSWORD garante o mascaramento pelo método de entrada.
#if ADW_CHECK_VERSION(1, 2, 0)
    secret_row_ = adw_password_entry_row_new();
#else
    secret_row_ = adw_entry_row_new();
    adw_entry_row_set_input_purpose(ADW_ENTRY_ROW(secret_row_),
                                    GTK_INPUT_PURPOSE_PASSWORD);
#endif
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(secret_row_),
                                  "Chave de Acesso");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(bird_group), secret_row_);

    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(bird_group));

    // ── Grupo: Conexão e ações ───────────────────────────────────────────────
    // Reúne o banner de aviso HTTP, o teste de conexão e o botão Salvar.
    // AdwPreferencesDialog não tem action bar nativa; um grupo dedicado mantém
    // os controles sempre visíveis e na ordem de Tab.
    GtkWidget* action_group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(action_group),
                                    "Conexão");

    // Banner de aviso (oculto até a URL ser http:// fora de loopback). O
    // AdwBanner já expõe role e contraste apropriados a um aviso.
    banner_ = adw_banner_new(kBannerHttpWarning);
    adw_banner_set_revealed(ADW_BANNER(banner_), FALSE);
    gtk_widget_set_visible(banner_, FALSE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(action_group), banner_);

    // Linha de teste: botão "Testar conexão" + label de status.
    GtkWidget* test_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_margin_top(test_box, 6);

    test_btn_ = gtk_button_new_with_label("Testar conexão");
    gtk_widget_set_valign(test_btn_, GTK_ALIGN_CENTER);
    g_signal_connect_swapped(test_btn_, "clicked",
                             G_CALLBACK(+[](gpointer self) {
                                 static_cast<SettingsDialog*>(self)
                                     ->on_test_clicked();
                             }),
                             this);
    gtk_box_append(GTK_BOX(test_box), test_btn_);

    test_status_ = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(test_status_), TRUE);
    gtk_label_set_xalign(GTK_LABEL(test_status_), 0.0F);
    gtk_widget_set_halign(test_status_, GTK_ALIGN_START);
    gtk_widget_set_valign(test_status_, GTK_ALIGN_CENTER);
    gtk_widget_set_hexpand(test_status_, TRUE);
    gtk_box_append(GTK_BOX(test_box), test_status_);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(action_group), test_box);

    // Botão Salvar — ação primária do diálogo.
    GtkWidget* save_btn = gtk_button_new_with_label("Salvar");
    gtk_widget_set_halign(save_btn, GTK_ALIGN_END);
    gtk_widget_set_margin_top(save_btn, 6);
    gtk_widget_add_css_class(save_btn, "suggested-action");
    gtk_widget_add_css_class(save_btn, "pill");
    g_signal_connect_swapped(save_btn, "clicked",
                             G_CALLBACK(+[](gpointer self) {
                                 static_cast<SettingsDialog*>(self)
                                     ->on_save_clicked();
                             }),
                             this);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(action_group), save_btn);

    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page),
                             ADW_PREFERENCES_GROUP(action_group));

    // ── Anexa a página ao diálogo ────────────────────────────────────────────
#if ADW_CHECK_VERSION(1, 4, 0)
    adw_preferences_dialog_add(ADW_PREFERENCES_DIALOG(dialog_),
                               ADW_PREFERENCES_PAGE(page));
#else
    adw_preferences_window_add(ADW_PREFERENCES_WINDOW(dialog_),
                               ADW_PREFERENCES_PAGE(page));
#endif

    // ── Pré-preenche ID e Chave de Acesso a partir do keyring, se houver store ─
    // O segredo já está cifrado em repouso no keyring; aqui é exibido mascarado
    // pela AdwPasswordEntryRow. Sem store (testes) os campos nascem vazios.
    if (store_) {
        auto id_res = store_->read("client_id");
        if (id_res) {
            gtk_editable_set_text(GTK_EDITABLE(client_id_row_), id_res->c_str());
        }
        auto secret_res = store_->read("client_secret");
        if (secret_res) {
            gtk_editable_set_text(GTK_EDITABLE(secret_row_), secret_res->c_str());
        }
    }

    // Avalia o estado inicial do banner para o valor de URL pré-carregado.
    on_cess_url_changed();
}

void SettingsDialog::on_cess_url_changed() {
    const std::string url = row_text(cess_url_row_);
    const gboolean warn = is_http_non_loopback(url) ? TRUE : FALSE;
    adw_banner_set_revealed(ADW_BANNER(banner_), warn);
    gtk_widget_set_visible(banner_, warn);
}

void SettingsDialog::on_save_clicked() {
    const std::string cess_url = row_text(cess_url_row_);
    const std::string client_id = row_text(client_id_row_);
    const std::string client_secret = row_text(secret_row_);

    const guint env_idx = adw_combo_row_get_selected(ADW_COMBO_ROW(env_row_));
    constexpr guint kEnvCount = sizeof(kEnvValues) / sizeof(kEnvValues[0]);
    const std::string env =
        (env_idx < kEnvCount) ? kEnvValues[env_idx] : kEnvValues[0];

    // Persiste o client_secret no keyring (ADR-006). O ILogger entra em G11;
    // por ora o resultado é reportado em std::cerr sem expor o segredo.
    if (store_ && !client_secret.empty()) {
        auto res = store_->write("client_secret", client_secret);
        if (!res) {
            std::cerr << "[settings] falha ao gravar client_secret no keyring: "
                      << res.error().message << '\n';
        }
    }

    // Persiste client_id no keyring (não é segredo, mas centraliza configuração
    // para que o LoginView (G2) o encontre sem callback extra).
    if (store_ && !client_id.empty()) {
        static_cast<void>(store_->write("client_id", client_id));  // NOLINT(bugprone-unused-return-value)
    }

    if (on_saved_) {
        on_saved_(cess_url, env, client_id);
    }

    // Fecha o diálogo. As duas APIs têm caminhos de fechamento distintos.
#if ADW_CHECK_VERSION(1, 4, 0)
    adw_dialog_close(ADW_DIALOG(dialog_));
#else
    gtk_window_close(GTK_WINDOW(dialog_));
#endif
}

void SettingsDialog::on_test_clicked() {
    const std::string url = row_text(cess_url_row_);

    // Validação de sintaxe mínima em W4. O teste de conexão real (HEAD/health
    // via IHttpClient num worker thread) entra em W5/A3.
    const bool has_scheme =
        url.rfind("http://", 0) == 0 || url.rfind("https://", 0) == 0;

    std::string host;
    if (has_scheme) {
        const std::size_t scheme_end = url.find("://") + 3;
        const std::string rest = url.substr(scheme_end);
        const std::size_t host_end = rest.find_first_of(":/");
        host = (host_end == std::string::npos) ? rest : rest.substr(0, host_end);
    }

    if (has_scheme && !host.empty()) {
        gtk_label_set_text(
            GTK_LABEL(test_status_),
            "URL válida — teste de conexão disponível na próxima versão.");
        gtk_widget_remove_css_class(test_status_, "error");
        gtk_widget_add_css_class(test_status_, "success");
    } else {
        gtk_label_set_text(
            GTK_LABEL(test_status_),
            "URL inválida. Use http:// ou https:// seguido de hostname.");
        gtk_widget_remove_css_class(test_status_, "success");
        gtk_widget_add_css_class(test_status_, "error");
    }
}

void SettingsDialog::present() {
    if (dialog_ == nullptr) {
        build_dialog();
    }

#if ADW_CHECK_VERSION(1, 4, 0)
    adw_dialog_present(ADW_DIALOG(dialog_), GTK_WIDGET(parent_));
#else
    if (parent_) {
        gtk_window_set_transient_for(GTK_WINDOW(dialog_), parent_);
    }
    gtk_window_present(GTK_WINDOW(dialog_));
#endif
}

}  // namespace ui
