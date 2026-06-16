// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ui/LoginView.h"

#include <chrono>
#include <ctime>
#include <utility>

#include <nlohmann/json.hpp>

#include "platform/app_credentials.h"
#include "platform/redactor.h"
#include "shared/secure_string.h"
#include "ui/login_logic.h"

namespace ui {

namespace {

using namespace std::chrono_literals;

constexpr const char* kBtnPageLabel = "label";
constexpr const char* kBtnPageSpinner = "spinner";
constexpr const char* kMethodOtp = "otp";
constexpr const char* kMethodQr = "qr";

constexpr const char* kOtpHelpUrl = "https://birdid.com.br/suporte";

constexpr const char* kLinkToQr = "<a href=\"#\">Entrar com QR Code</a>";
constexpr const char* kLinkToOtp = "<a href=\"#\">Entrar com OTP</a>";

constexpr auto kPollInterval = 2s;

// Lê o texto de um AdwEntryRow / AdwPasswordEntryRow via GtkEditable — não há
// adw_entry_row_get_text. Devolve "" se row for nullptr.
std::string row_text(GtkWidget* row) {
    if (!row) return {};
    const char* text = gtk_editable_get_text(GTK_EDITABLE(row));
    return text ? std::string(text) : std::string{};
}

// Zera o buffer de uma std::string que carregou um segredo: explicit_bzero é
// imune à dead-store elimination — mesma garantia do SecureString; NUNCA
// std::fill/memset (ADR-006).
void wipe(std::string& s) {
    if (!s.empty()) {
        explicit_bzero(s.data(), s.size());
    }
    s.clear();
}

// resolve_credential e is_pending_status foram movidos para ui/login_logic.h
// (header-only, namespace bids::ui) para serem testáveis sem GTK — ver
// tests/login_logic_test.cpp. Esta unidade os consome via bids::ui::.

}  // namespace

LoginView::LoginView(bids::core::IBirdIdGateway* gateway,
                     bids::core::ISecretStore* store)
    : m_gateway{gateway}, m_store{store} {
    // Único caminho que toca o GTK após a rede (ADR-004). Faz join do worker que
    // sinalizou e aplica o desfecho. m_qr_worker não é "joinado" aqui no sucesso
    // porque o polling pode continuar até o stop_source; é finalizado em
    // leave_qr_mode() / destrutor.
    m_dispatcher.connect([this]() {
        Outcome outcome;
        std::string error_msg;
        {
            std::lock_guard<std::mutex> lock(m_result_mtx);
            outcome = m_outcome;
            error_msg = std::move(m_error_msg);
            m_outcome = Outcome::kNone;
            m_error_msg.clear();
        }

        if (m_worker.joinable()) {
            m_worker.join();
        }

        set_loading(false);

        if (outcome == Outcome::kAuthSuccess) {
            // Sucesso por QR encerra o polling e o overlay antes de navegar.
            if (m_qr_mode) {
                m_qr_stop.request_stop();
                if (m_qr_overlay) {
                    m_qr_overlay->hide();
                }
            }
            if (m_on_success) {
                m_on_success();
            }
        } else if (outcome == Outcome::kAuthError) {
            show_error(error_msg);
        }
    });

    // Arma o QrOverlay no main thread quando o worker QR recebe o start_push.
    m_qr_dispatcher.connect([this]() {
        std::string qr;
        int ttl = 0;
        {
            std::lock_guard<std::mutex> lock(m_qr_arm_mtx);
            if (!m_qr_arm_pending) {
                return;
            }
            qr = std::move(m_qr_arm_data);
            ttl = m_qr_arm_ttl;
            m_qr_arm_data.clear();
            m_qr_arm_pending = false;
        }
        if (m_qr_overlay) {
            m_qr_overlay->set_qr_code(qr);
            m_qr_overlay->start_countdown(ttl);
        }
        // A espera do QR é visível no overlay; o spinner do botão não se aplica.
        set_loading(false);
    });

    build_widget();
}

LoginView::~LoginView() {
    // Join gracioso de AMBOS os workers: nenhuma thread pode sobreviver ao
    // objeto cujo estado ela referencia.
    m_qr_stop.request_stop();
    if (m_qr_worker.joinable()) {
        m_qr_worker.join();
    }
    if (m_worker.joinable()) {
        m_worker.join();
    }
}

void LoginView::set_on_login_success(LoginSuccessCallback cb) {
    m_on_success = std::move(cb);
}

void LoginView::set_on_open_settings(OpenSettingsCallback cb) {
    m_on_open_settings = std::move(cb);
    // O botão da status-page de "sem configuração" só faz sentido com callback.
    show_form_or_setup();
}

// ── Construção ─────────────────────────────────────────────────────────────

void LoginView::build_widget() {
    m_root = adw_bin_new();
    m_login_content = build_login_form();
    show_form_or_setup();
}

bool LoginView::has_credentials() const {
    const std::string id = bids::ui::resolve_credential(
        m_store, "client_id", bids::platform::kDefaultClientId);
    // client_secret e SEGREDO: resolve direto p/ SecureString (mlock + zeragem),
    // nunca materializa o secret como std::string cru aqui (S12). So precisamos do
    // "tem ou nao tem" — checamos .empty() do SecureString.
    const bids::shared::SecureString secret = bids::ui::resolve_credential_secure(
        m_store, "client_secret", bids::platform::kDefaultClientSecret);
    return !id.empty() && !secret.empty();
}

void LoginView::show_form_or_setup() {
    if (!m_root) {
        return;
    }
    if (has_credentials()) {
        adw_bin_set_child(ADW_BIN(m_root), m_login_content);
    } else {
        adw_bin_set_child(ADW_BIN(m_root), build_unconfigured_page());
    }
}

GtkWidget* LoginView::build_unconfigured_page() {
    GtkWidget* status = adw_status_page_new();
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(status),
                                  "application-certificate-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(status),
                              "Aplicativo não configurado");
    adw_status_page_set_description(
        ADW_STATUS_PAGE(status),
        "As credenciais Bird-ID desta instalação precisam ser configuradas. "
        "Acesse Configurações para inserir o ID e a Chave de Acesso.");

    GtkWidget* btn = gtk_button_new_with_label("Abrir Configurações");
    gtk_widget_add_css_class(btn, "suggested-action");
    gtk_widget_add_css_class(btn, "pill");
    gtk_widget_set_halign(btn, GTK_ALIGN_CENTER);
    gtk_widget_set_sensitive(btn, m_on_open_settings ? TRUE : FALSE);
    g_signal_connect(btn, "clicked", G_CALLBACK(on_open_settings_clicked), this);

    adw_status_page_set_child(ADW_STATUS_PAGE(status), btn);
    return status;
}

GtkWidget* LoginView::build_login_form() {
    GtkWidget* clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp), 600);
    adw_clamp_set_tightening_threshold(ADW_CLAMP(clamp), 400);
    gtk_widget_set_valign(clamp, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_top(clamp, 24);
    gtk_widget_set_margin_bottom(clamp, 24);
    gtk_widget_set_margin_start(clamp, 24);
    gtk_widget_set_margin_end(clamp, 24);

    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);

    // ── Cabeçalho ──────────────────────────────────────────────────────────
    GtkWidget* header = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_halign(header, GTK_ALIGN_CENTER);

    GtkWidget* icon =
        gtk_image_new_from_icon_name("application-certificate-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(icon), 64);
    gtk_box_append(GTK_BOX(header), icon);

    GtkWidget* heading = gtk_label_new("Entrar com Bird-ID");
    gtk_widget_add_css_class(heading, "title-1");
    gtk_box_append(GTK_BOX(header), heading);

    gtk_box_append(GTK_BOX(box), header);

    // ── CPF/CNPJ ───────────────────────────────────────────────────────────
    GtkWidget* cpf_group = adw_preferences_group_new();
    m_cpf_row = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(m_cpf_row), "CPF ou CNPJ");
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(cpf_group), m_cpf_row);
    gtk_box_append(GTK_BOX(box), cpf_group);

    // ── AdwViewStack: método OTP ↔ QR (sem animação) ──────────────────────
    m_method_stack = adw_view_stack_new();

    // Página OTP.
    GtkWidget* otp_group = adw_preferences_group_new();
    m_otp_row = adw_password_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(m_otp_row), "OTP Bird-ID");
    GtkWidget* otp_help = gtk_link_button_new_with_label(kOtpHelpUrl,
                                                         "Como gerar OTP?");
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(m_otp_row), otp_help);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(otp_group), m_otp_row);
    adw_view_stack_add_named(ADW_VIEW_STACK(m_method_stack), otp_group,
                             kMethodOtp);

    // Página QR.
    GtkWidget* qr_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    m_qr_overlay = std::make_unique<QrOverlay>();
    m_qr_overlay->set_on_expired([this]() {
        show_error("QR expirado. Tente novamente.");
        // Mantém a aba QR mas encerra o polling; um novo clique no link
        // re-emite start_push.
        m_qr_stop.request_stop();
    });
    gtk_box_append(GTK_BOX(qr_box), m_qr_overlay->widget());
    adw_view_stack_add_named(ADW_VIEW_STACK(m_method_stack), qr_box, kMethodQr);

    gtk_box_append(GTK_BOX(box), m_method_stack);

    // ── Revealer de erro ──────────────────────────────────────────────────
    m_error_revealer = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(m_error_revealer),
                                     GTK_REVEALER_TRANSITION_TYPE_SLIDE_DOWN);
    gtk_revealer_set_reveal_child(GTK_REVEALER(m_error_revealer), FALSE);

    m_error_label = gtk_label_new("");
    gtk_widget_add_css_class(m_error_label, "error");
    gtk_widget_set_halign(m_error_label, GTK_ALIGN_START);
    gtk_label_set_wrap(GTK_LABEL(m_error_label), TRUE);
    gtk_widget_set_margin_top(m_error_label, 8);
    gtk_widget_set_margin_bottom(m_error_label, 8);
    gtk_widget_set_margin_start(m_error_label, 8);
    gtk_widget_set_margin_end(m_error_label, 8);
    gtk_revealer_set_child(GTK_REVEALER(m_error_revealer), m_error_label);
    gtk_box_append(GTK_BOX(box), m_error_revealer);

    // ── Botão Entrar (label ↔ spinner) ────────────────────────────────────
    m_btn_stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(m_btn_stack),
                                  GTK_STACK_TRANSITION_TYPE_CROSSFADE);

    GtkWidget* btn_label = gtk_label_new("Entrar");
    gtk_stack_add_named(GTK_STACK(m_btn_stack), btn_label, kBtnPageLabel);

    m_spinner = gtk_spinner_new();
    gtk_widget_set_halign(m_spinner, GTK_ALIGN_CENTER);
    gtk_stack_add_named(GTK_STACK(m_btn_stack), m_spinner, kBtnPageSpinner);

    m_login_btn = gtk_button_new();
    gtk_button_set_child(GTK_BUTTON(m_login_btn), m_btn_stack);
    gtk_widget_add_css_class(m_login_btn, "suggested-action");
    gtk_widget_add_css_class(m_login_btn, "pill");
    gtk_widget_set_halign(m_login_btn, GTK_ALIGN_CENTER);
    g_signal_connect(m_login_btn, "clicked", G_CALLBACK(on_login_clicked), this);
    gtk_box_append(GTK_BOX(box), m_login_btn);

    // ── Link de alternância OTP ↔ QR ──────────────────────────────────────
    m_toggle_link = gtk_label_new(nullptr);
    gtk_label_set_markup(GTK_LABEL(m_toggle_link), kLinkToQr);
    gtk_widget_add_css_class(m_toggle_link, "dim-label");
    gtk_widget_set_halign(m_toggle_link, GTK_ALIGN_CENTER);
    g_signal_connect(m_toggle_link, "activate-link",
                     G_CALLBACK(on_toggle_link), this);
    gtk_box_append(GTK_BOX(box), m_toggle_link);

    adw_clamp_set_child(ADW_CLAMP(clamp), box);
    return clamp;
}

// ── Estado da UI ───────────────────────────────────────────────────────────

void LoginView::set_loading(bool loading) {
    gtk_widget_set_sensitive(m_login_btn, loading ? FALSE : TRUE);
    if (loading) {
        gtk_spinner_start(GTK_SPINNER(m_spinner));
        gtk_stack_set_visible_child_name(GTK_STACK(m_btn_stack), kBtnPageSpinner);
        // O texto "Entrar" sai do botão quando o spinner aparece; um leitor de
        // tela perderia o rótulo se não o reaplicássemos explicitamente.
        gtk_accessible_update_property(GTK_ACCESSIBLE(m_login_btn),
                                       GTK_ACCESSIBLE_PROPERTY_LABEL, "Entrar",
                                       -1);
    } else {
        gtk_spinner_stop(GTK_SPINNER(m_spinner));
        gtk_stack_set_visible_child_name(GTK_STACK(m_btn_stack), kBtnPageLabel);
    }
}

void LoginView::show_error(const std::string& msg) {
    gtk_label_set_text(GTK_LABEL(m_error_label), msg.c_str());
    gtk_revealer_set_reveal_child(GTK_REVEALER(m_error_revealer), TRUE);
    gtk_accessible_update_relation(GTK_ACCESSIBLE(m_error_label),
                                   GTK_ACCESSIBLE_RELATION_ERROR_MESSAGE_FOR,
                                   m_cpf_row, NULL, -1);
}

void LoginView::clear_error() {
    gtk_revealer_set_reveal_child(GTK_REVEALER(m_error_revealer), FALSE);
}

void LoginView::post_outcome(Outcome outcome, std::string error_msg) {
    {
        std::lock_guard<std::mutex> lock(m_result_mtx);
        m_outcome = outcome;
        m_error_msg = std::move(error_msg);
    }
    m_dispatcher.emit();
}

void LoginView::persist_token(std::string_view token, int expires_in,
                              std::string_view authorization,
                              std::string_view provider) {
    if (!m_store) {
        return;
    }
    // expires_at absoluto (ADR-006). Persistência best-effort: a sessão já existe
    // no servidor; falha local só impede o "lembrar sessão".
    //
    // S13 — guarda também o authorization (header VCSchema PRONTO p/ o CESS) e o
    // provider. O authorization embute base64(username|access_token) → é SEGREDO,
    // e por isso vai SÓ no keyring (libsecret), nunca em arquivo de texto; o
    // MainWindow os relê desta chave p/ montar o ReusableSession (S13). Caminhos
    // sem authorization/provider (ex.: QR) gravam string vazia — não quebra. O
    // desenho do JSON vive em login_logic.h (serialize_session_json), num único
    // lugar testável (DRY) — espelhado por parse_session_json na leitura.
    const long expires_at =
        static_cast<long>(std::time(nullptr)) + expires_in;
    static_cast<void>(m_store->write(  // NOLINT(bugprone-unused-return-value)
        "access_token", bids::ui::serialize_session_json(
                            token, expires_at, authorization, provider)));
}

// ── Cliques ────────────────────────────────────────────────────────────────

// static
void LoginView::on_login_clicked(GtkButton* /*btn*/, gpointer data) {
    auto* self = static_cast<LoginView*>(data);
    self->clear_error();
    if (self->m_qr_mode) {
        // No modo QR não há "Entrar" manual: a aprovação vem do app. Re-emite o
        // desafio caso o anterior tenha expirado.
        self->enter_qr_mode();
        return;
    }
    self->start_otp_login();
}

// static
void LoginView::on_open_settings_clicked(GtkButton* /*btn*/, gpointer data) {
    auto* self = static_cast<LoginView*>(data);
    if (self->m_on_open_settings) {
        self->m_on_open_settings();
    }
}

// static
gboolean LoginView::on_toggle_link(GtkLabel* /*label*/, const char* /*uri*/,
                                   gpointer data) {
    auto* self = static_cast<LoginView*>(data);
    self->clear_error();
    if (self->m_qr_mode) {
        self->leave_qr_mode();
    } else {
        self->enter_qr_mode();
    }
    // TRUE = link tratado; impede o GTK de tentar "navegar" para o href fictício.
    return TRUE;
}

// ── Fluxo OTP ──────────────────────────────────────────────────────────────

void LoginView::start_otp_login() {
    if (m_worker.joinable()) {
        m_worker.join();
    }

    std::string cpf = row_text(m_cpf_row);
    std::string otp_plain = row_text(m_otp_row);

    // ADR-006: limpa o campo de OTP ANTES de qualquer rede, encurtando a janela
    // em que o segredo vive no widget tree.
    gtk_editable_set_text(GTK_EDITABLE(m_otp_row), "");

    std::string client_id = bids::ui::resolve_credential(
        m_store, "client_id", bids::platform::kDefaultClientId);
    // client_secret nasce como SecureString (mlock + zeragem) — nunca como
    // std::string cru movido entre threads (S12 / achado G2-SEC-1).
    bids::shared::SecureString client_secret = bids::ui::resolve_credential_secure(
        m_store, "client_secret", bids::platform::kDefaultClientSecret);

    if (client_id.empty() || client_secret.empty()) {
        wipe(otp_plain);
        client_secret.clear();  // zera o SecureString (explicit_bzero)
        show_error(
            "Configure as credenciais Bird-ID em Configurações antes de fazer "
            "login.");
        return;
    }

    set_loading(true);
    m_worker = std::thread(&LoginView::do_login, this, std::move(cpf),
                           std::move(otp_plain), std::move(client_id),
                           std::move(client_secret));
}

void LoginView::do_login(std::string cpf, std::string otp_plain,
                         std::string client_id,
                         bids::shared::SecureString client_secret) {
    // Worker (ADR-004): NUNCA toca GTK; comunica via post_outcome → dispatcher.

    // Descoberta de provider é best-effort: erro aqui não bloqueia o login.
    // S18a: o contrato VERIFICADO exige client_id + client_secret no body do
    // user-discovery (credenciais da aplicação). Ambos ainda estão disponíveis
    // aqui (só são movidos para o PwdAuthorizeRequest mais abaixo); o secret vai
    // por const& SecureString, sem cópia em claro (ADR-006).
    std::string provider;
    if (auto disc = m_gateway->user_discovery(cpf, client_id, client_secret);
        disc && !disc->slots.empty()) {
        provider = disc->slots.front().slot_alias;
    }

    bids::core::PwdAuthorizeRequest req;
    req.client_id = std::move(client_id);
    // client_secret JÁ é SecureString (S12): move direto, sem cópia intermediária
    // em std::string. O move deixa o parâmetro local vazio (zeragem garantida no
    // destrutor do SecureString de origem).
    req.client_secret = std::move(client_secret);
    req.cpf = cpf;
    req.otp = bids::shared::SecureString(otp_plain);
    req.scope = "signature_session";
    req.provider = std::move(provider);

    // O buffer de origem do OTP já foi copiado para SecureString: zera agora
    // (ADR-006). O client_secret já é SecureString (sem std::string cru a zerar).
    wipe(otp_plain);

    auto result = m_gateway->pwd_authorize(req);
    if (!result) {
        post_outcome(Outcome::kAuthError,
                     bids::platform::Redactor::sanitize(result.error().message));
        return;
    }

    // S13 — persiste a sessão COM o authorization (VCSchema) e o provider vindos da
    // resposta do pwd_authorize, para o ReusableSession reconstruí-los e o CESS
    // aceitar as chamadas C1–C6. Ambos são ecoados pelo Bird-ID em PwdAuthorizeResponse.
    persist_token(result->access_token.view(), result->expires_in,
                  result->authorization, result->provider);
    post_outcome(Outcome::kAuthSuccess, {});
}

// ── Fluxo QR/Push ──────────────────────────────────────────────────────────

void LoginView::enter_qr_mode() {
    m_qr_mode = true;
    gtk_label_set_markup(GTK_LABEL(m_toggle_link), kLinkToOtp);
    adw_view_stack_set_visible_child_name(ADW_VIEW_STACK(m_method_stack),
                                          kMethodQr);
    // O botão "Entrar" não inicia o QR (a aprovação é no celular); ele só
    // re-emite o desafio se expirado. Desabilita-o durante a espera ativa.
    gtk_widget_set_visible(m_login_btn, FALSE);

    std::string client_id = bids::ui::resolve_credential(
        m_store, "client_id", bids::platform::kDefaultClientId);
    // client_secret nasce como SecureString (S12) — ver start_otp_login.
    bids::shared::SecureString client_secret = bids::ui::resolve_credential_secure(
        m_store, "client_secret", bids::platform::kDefaultClientSecret);

    if (client_id.empty() || client_secret.empty()) {
        client_secret.clear();  // zera o SecureString (explicit_bzero)
        show_error(
            "Configure as credenciais Bird-ID em Configurações antes de fazer "
            "login.");
        return;
    }

    // Reinicia o cancelamento: um stop_source não rearma após request_stop.
    m_qr_stop = std::stop_source{};
    if (m_qr_worker.joinable()) {
        m_qr_worker.join();
    }

    std::string cpf = row_text(m_cpf_row);
    set_loading(true);
    m_qr_worker = std::thread(&LoginView::start_qr_flow, this, std::move(cpf),
                              std::move(client_id), std::move(client_secret));
}

void LoginView::leave_qr_mode() {
    m_qr_mode = false;
    m_qr_stop.request_stop();
    if (m_qr_worker.joinable()) {
        m_qr_worker.join();
    }
    if (m_qr_overlay) {
        m_qr_overlay->hide();
    }
    set_loading(false);
    gtk_label_set_markup(GTK_LABEL(m_toggle_link), kLinkToQr);
    gtk_widget_set_visible(m_login_btn, TRUE);
    adw_view_stack_set_visible_child_name(ADW_VIEW_STACK(m_method_stack),
                                          kMethodOtp);
}

void LoginView::start_qr_flow(std::string cpf, std::string client_id,
                              bids::shared::SecureString client_secret) {
    // Worker QR (ADR-004): NUNCA toca GTK. Arma o overlay via m_qr_dispatcher e
    // segue no polling no mesmo worker.
    bids::core::StartPushRequest req;
    req.client_id = std::move(client_id);
    // client_secret JÁ é SecureString (S12): move direto, sem std::string cru.
    req.client_secret = std::move(client_secret);
    req.cpf_cnpj = cpf;
    req.scope = "signature_session";

    auto started = m_gateway->start_push(req);
    if (!started) {
        post_outcome(Outcome::kAuthError,
                     bids::platform::Redactor::sanitize(started.error().message));
        return;
    }

    const std::string short_token = started->short_token;
    {
        std::lock_guard<std::mutex> lock(m_qr_arm_mtx);
        m_qr_arm_data = started->qr_code;
        m_qr_arm_ttl = started->auth_ttl;
        m_qr_arm_pending = true;
    }
    m_qr_dispatcher.emit();

    run_qr_polling(m_qr_stop.get_token(), short_token);
}

void LoginView::run_qr_polling(std::stop_token st, std::string short_token) {
    while (!st.stop_requested()) {
        auto polled = m_gateway->poll_push_token(short_token);
        if (polled) {
            // S13 — o fluxo QR/Push (PollPushResponse) NÃO traz authorization nem
            // provider; gravamos vazios (o CESS, nesse caso, cai no Bearer <token>
            // do gateway). Não quebra o "lembrar sessão".
            persist_token(polled->access_token.view(), polled->expires_in,
                          /*authorization=*/"", /*provider=*/"");
            post_outcome(Outcome::kAuthSuccess, {});
            return;
        }

        const auto& err = polled.error();
        if (!bids::ui::is_pending_status(err.status_code)) {
            post_outcome(Outcome::kAuthError,
                         bids::platform::Redactor::sanitize(err.message));
            return;
        }

        // Ainda pendente: aguarda o intervalo, mas acorda cedo se cancelado.
        for (auto waited = 0ms; waited < kPollInterval && !st.stop_requested();
             waited += 100ms) {
            std::this_thread::sleep_for(100ms);
        }
    }
}

}  // namespace ui
