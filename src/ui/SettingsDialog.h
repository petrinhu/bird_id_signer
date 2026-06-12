// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef BIRD_ID_SIGNER_UI_SETTINGS_DIALOG_H
#define BIRD_ID_SIGNER_UI_SETTINGS_DIALOG_H
#include <adwaita.h>
#include <gtk/gtk.h>
#include <functional>
#include <string>
#include "core/interfaces/i_secret_store.h"

namespace ui {

// Configurações do aplicativo: servidor CESS, Bird-ID client_id/secret, ambiente.
// Usa AdwPreferencesDialog (libadwaita >= 1.4). Modal sobre a janela pai.
//
// Persistência de client_secret: via ISecretStore (keyring libsecret — ADR-006).
// Demais campos: lidos/gravados em GSettings ou arquivo XDG (simplificado
// em W4: in-memory; persistência completa em G11/settings-backend).
//
// ADR-006 (HTTP fora de loopback): se a CESS URL usar http:// com host
// != localhost/127.0.0.1/::1, um AdwBanner de aviso persiste enquanto a URL
// estiver assim configurada. O usuário precisa aceitar explicitamente.
class SettingsDialog {
public:
    // store: ISecretStore para ler/gravar client_secret (não-nulo em produção).
    // Pode receber null em testes (o campo de secret ficará somente no dialog,
    // sem persistência no keyring).
    explicit SettingsDialog(GtkWindow* parent, bids::core::ISecretStore* store);
    ~SettingsDialog() = default;

    SettingsDialog(const SettingsDialog&) = delete;
    SettingsDialog& operator=(const SettingsDialog&) = delete;

    // Apresenta o diálogo (modal). Chame a partir do thread principal.
    void present();

    // Callbacks opcionais
    using SavedCallback = std::function<void(
        std::string cess_url, std::string env, std::string client_id)>;
    void set_on_saved(SavedCallback cb) { on_saved_ = std::move(cb); }

private:
    GtkWindow* parent_{nullptr};
    bids::core::ISecretStore* store_{nullptr};
    GtkWidget* dialog_{nullptr};
    GtkWidget* banner_{nullptr};       // AdwBanner de aviso HTTP
    GtkWidget* cess_url_row_{nullptr}; // AdwEntryRow
    GtkWidget* env_row_{nullptr};      // AdwComboRow (prod/homo)
    GtkWidget* client_id_row_{nullptr};// AdwEntryRow
    GtkWidget* secret_row_{nullptr};   // AdwPasswordEntryRow
    GtkWidget* test_btn_{nullptr};     // botão "Testar conexão"
    GtkWidget* test_status_{nullptr};  // GtkLabel resultado do teste
    SavedCallback on_saved_;

    void build_dialog();
    void on_cess_url_changed();  // atualiza banner HTTP
    void on_save_clicked();      // grava client_secret no keyring, chama on_saved_
    void on_test_clicked();      // valida URL (W4: sintaxe; conexão real em W5/A3)

    static bool is_http_non_loopback(const std::string& url);
};
}  // namespace ui
#endif
