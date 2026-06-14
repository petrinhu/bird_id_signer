// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// G2 — Tela de login. Dois métodos de autenticação Bird-ID:
//   - OTP   (CPF + OTP digitado)        → IBirdIdGateway::pwd_authorize (A2)
//   - QR/Push (aprovação no app móvel)  → start_push + poll_push_token (A2)
// Integra IBirdIdGateway (A2), ISecretStore (F6) e QrOverlay (F7).

#include <gtk/gtk.h>
#include <adwaita.h>
#include <glibmm/dispatcher.h>

#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>

#include "core/interfaces/i_bird_id_gateway.h"
#include "core/interfaces/i_secret_store.h"
#include "shared/secure_string.h"
#include "ui/QrOverlay.h"

namespace ui {

class LoginView {
public:
    explicit LoginView(bids::core::IBirdIdGateway* gateway,
                       bids::core::ISecretStore* store);
    ~LoginView();

    LoginView(const LoginView&) = delete;
    LoginView& operator=(const LoginView&) = delete;

    GtkWidget* widget() const { return m_root; }

    using LoginSuccessCallback = std::function<void()>;
    void set_on_login_success(LoginSuccessCallback cb);

    using OpenSettingsCallback = std::function<void()>;
    void set_on_open_settings(OpenSettingsCallback cb);

private:
    // Resultado produzido por um worker e consumido no main thread via dispatcher.
    // Discrimina qual fluxo terminou: a UI reage de forma diferente a cada um.
    enum class Outcome { kNone, kAuthSuccess, kAuthError };

    // widgets ---------------------------------------------------------------
    GtkWidget* m_root{nullptr};            // AdwBin: troca entre status-page e login
    GtkWidget* m_login_content{nullptr};   // AdwClamp com o formulário
    GtkWidget* m_cpf_row{nullptr};         // AdwEntryRow
    GtkWidget* m_otp_row{nullptr};         // AdwPasswordEntryRow
    GtkWidget* m_method_stack{nullptr};    // AdwViewStack: "otp" ↔ "qr"
    GtkWidget* m_error_revealer{nullptr};  // GtkRevealer (slide-down)
    GtkWidget* m_error_label{nullptr};     // GtkLabel CSS .error
    GtkWidget* m_login_btn{nullptr};       // GtkButton suggested-action pill
    GtkWidget* m_btn_stack{nullptr};       // GtkStack: label ↔ spinner
    GtkWidget* m_spinner{nullptr};         // GtkSpinner
    GtkWidget* m_toggle_link{nullptr};     // GtkLabel com markup <a>

    std::unique_ptr<QrOverlay> m_qr_overlay;

    bids::core::IBirdIdGateway* m_gateway{nullptr};
    bids::core::ISecretStore*   m_store{nullptr};
    LoginSuccessCallback   m_on_success;
    OpenSettingsCallback   m_on_open_settings;

    bool m_qr_mode{false};

    // threading (ADR-004) --------------------------------------------------
    // Um único dispatcher serializa o retorno ao main thread de qualquer worker;
    // o payload (m_outcome/m_error_msg) é protegido por m_result_mtx porque os
    // dois workers podem, em transições de aba, sobrepor-se brevemente.
    Glib::Dispatcher m_dispatcher;
    std::thread      m_worker;       // login OTP
    std::thread      m_qr_worker;    // polling QR/Push
    std::stop_source m_qr_stop;      // cancelamento cooperativo do polling QR

    std::mutex  m_result_mtx;
    Outcome     m_outcome{Outcome::kNone};
    std::string m_error_msg;

    // Arma o QrOverlay no main thread: o worker QR preenche o slot (sob mutex)
    // e emite m_qr_dispatcher; o handler toca o GTK.
    Glib::Dispatcher m_qr_dispatcher;
    std::mutex       m_qr_arm_mtx;
    std::string      m_qr_arm_data;
    int              m_qr_arm_ttl{0};
    bool             m_qr_arm_pending{false};

    // build ----------------------------------------------------------------
    void build_widget();
    GtkWidget* build_unconfigured_page();
    GtkWidget* build_login_form();
    bool has_credentials() const;
    void show_form_or_setup();

    // estado UI ------------------------------------------------------------
    void set_loading(bool loading);
    void show_error(const std::string& msg);
    void clear_error();

    // fluxo OTP ------------------------------------------------------------
    // client_secret trafega como SecureString (move-only) entre threads: o
    // segredo nunca existe como std::string cru/swappavel fora do keyring (S12 /
    // achado G2-SEC-1). otp_plain segue como std::string e e zerado via wipe().
    void start_otp_login();
    void do_login(std::string cpf, std::string otp_plain,
                  std::string client_id,
                  bids::shared::SecureString client_secret);

    // fluxo QR/Push --------------------------------------------------------
    void enter_qr_mode();
    void leave_qr_mode();
    void start_qr_flow(std::string cpf, std::string client_id,
                       bids::shared::SecureString client_secret);
    void run_qr_polling(std::stop_token st, std::string short_token);

    // helpers --------------------------------------------------------------
    // Persiste a sessão no keyring (chave "access_token", JSON). authorization
    // (VCSchema, SEGREDO — S13/ADR-006) e provider (não-secreto) entram no JSON
    // para o ReusableSession reconstruí-los depois; vazios em caminhos que não os
    // têm (ex.: QR), sem quebrar.
    void persist_token(std::string_view token, int expires_in,
                       std::string_view authorization, std::string_view provider);
    void post_outcome(Outcome outcome, std::string error_msg);

    static void on_login_clicked(GtkButton* btn, gpointer data);
    static gboolean on_toggle_link(GtkLabel* label, const char* uri,
                                   gpointer data);
    static void on_open_settings_clicked(GtkButton* btn, gpointer data);
};

}  // namespace ui
