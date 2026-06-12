// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F7 — QrOverlay (Front / ADR-001, ADR-009). Ver ui/QrOverlay.h.
//
// Widget GTK4 (C API) que exibe o QR code de autenticação Push/QR do Bird-ID e
// um contador regressivo até o auth_ttl. O QR chega como base64 de um PNG
// (eventualmente prefixado por um data URI). Decodificamos em memória e criamos
// uma GdkTexture — sem tocar disco.
//
// Lifetime: o timer GLib (g_timeout_add_seconds) captura `this`. Se o overlay
// for destruído com o timer pendente, on_timer_tick acessaria memória liberada.
// Por isso o destrutor remove o timer (stop_timer), e cada caminho que encerra a
// contagem (expiração, hide, novo start_countdown) também o remove primeiro.
//
// Segurança (ADR-006): o conteúdo do QR é dado de sessão efêmero; este widget
// NUNCA o registra em log nem o persiste.

#include "ui/QrOverlay.h"

#include <string>
#include <string_view>

namespace ui {

namespace {

constexpr int kQrSizePx = 200;
constexpr std::string_view kDataUriPngB64 = "data:image/png;base64,";

}  // namespace

QrOverlay::QrOverlay() { build_widget(); }

QrOverlay::~QrOverlay() {
    // Remove qualquer timer pendente para que on_timer_tick não toque em `this`
    // após a destruição. m_box é destruído pelo seu pai no ciclo de vida GTK.
    stop_timer();
}

void QrOverlay::build_widget() {
    m_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_halign(m_box, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(m_box, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_top(m_box, 24);
    gtk_widget_set_margin_bottom(m_box, 24);
    gtk_widget_set_margin_start(m_box, 24);
    gtk_widget_set_margin_end(m_box, 24);

    // GtkPicture com tamanho fixo para o QR; sem manter aspect-ratio livre.
    m_picture = gtk_picture_new();
    gtk_widget_set_size_request(m_picture, kQrSizePx, kQrSizePx);
    gtk_picture_set_can_shrink(GTK_PICTURE(m_picture), FALSE);
    gtk_picture_set_content_fit(GTK_PICTURE(m_picture), GTK_CONTENT_FIT_CONTAIN);
    gtk_box_append(GTK_BOX(m_box), m_picture);

    // Rótulo de instrução + countdown.
    m_label = gtk_label_new("Aponte a câmera do app Bird-ID para o código.");
    gtk_label_set_wrap(GTK_LABEL(m_label), TRUE);
    gtk_label_set_justify(GTK_LABEL(m_label), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(m_label, "dim-label");
    gtk_box_append(GTK_BOX(m_box), m_label);
}

void QrOverlay::set_qr_code(std::string_view qr_data) {
    // (a) Remover o prefixo data URI, se presente; o resto é o base64 puro.
    std::string_view b64 = qr_data;
    if (b64.size() >= kDataUriPngB64.size() &&
        b64.substr(0, kDataUriPngB64.size()) == kDataUriPngB64) {
        b64.remove_prefix(kDataUriPngB64.size());
    }

    if (b64.empty()) {
        gtk_label_set_text(GTK_LABEL(m_label),
                           "Não foi possível exibir o QR code (dados vazios).");
        return;
    }

    // (b) Decodificar base64 → bytes PNG. g_base64_decode tolera o conjunto
    // padrão; passamos uma cópia NUL-terminada (a API C espera const gchar*).
    const std::string b64_owned{b64};
    gsize png_len = 0;
    guchar* png_bytes = g_base64_decode(b64_owned.c_str(), &png_len);
    if (png_bytes == nullptr || png_len == 0) {
        if (png_bytes != nullptr) {
            g_free(png_bytes);
        }
        gtk_label_set_text(GTK_LABEL(m_label),
                           "Não foi possível decodificar o QR code.");
        return;
    }

    // GBytes assume posse de png_bytes (liberado via g_free no unref final).
    GBytes* gbytes = g_bytes_new_take(png_bytes, png_len);

    // (c) Criar a textura a partir dos bytes PNG (GTK 4.6+). Em falha (PNG
    // inválido), reporta no rótulo e não troca o paintable.
    GError* error = nullptr;
    GdkTexture* texture = gdk_texture_new_from_bytes(gbytes, &error);
    g_bytes_unref(gbytes);

    if (texture == nullptr) {
        const char* reason =
            (error != nullptr && error->message != nullptr) ? error->message : "";
        std::string msg = "Não foi possível exibir o QR code.";
        if (*reason != '\0') {
            msg += " (";
            msg += reason;
            msg += ")";
        }
        gtk_label_set_text(GTK_LABEL(m_label), msg.c_str());
        if (error != nullptr) {
            g_error_free(error);
        }
        return;
    }

    gtk_picture_set_paintable(GTK_PICTURE(m_picture), GDK_PAINTABLE(texture));
    g_object_unref(texture);  // o GtkPicture mantém sua própria referência.

    gtk_widget_set_visible(m_box, TRUE);
}

void QrOverlay::start_countdown(int seconds) {
    // Reinício limpo: cancela um timer anterior antes de armar o novo.
    stop_timer();

    m_remaining = seconds > 0 ? seconds : 0;

    std::string text = "Expira em: " + std::to_string(m_remaining) + "s";
    gtk_label_set_text(GTK_LABEL(m_label), text.c_str());

    if (m_remaining <= 0) {
        // Nada a contar; dispara expiração imediatamente (defensivo).
        if (on_expired_) {
            on_expired_();
        }
        return;
    }

    m_timer_id = g_timeout_add_seconds(1, on_timer_tick, this);
}

// static
gboolean QrOverlay::on_timer_tick(gpointer data) {
    auto* self = static_cast<QrOverlay*>(data);

    if (self->m_remaining > 0) {
        --self->m_remaining;
    }

    if (self->m_remaining <= 0) {
        // Chegou a zero: zera o handle ANTES do callback (o on_expired_ pode
        // destruir o overlay; stop_timer no destrutor não deve re-remover este
        // source, que o GLib remove ao retornar G_SOURCE_REMOVE).
        self->m_timer_id = 0;
        gtk_label_set_text(GTK_LABEL(self->m_label), "Código expirado.");
        if (self->on_expired_) {
            self->on_expired_();
        }
        return G_SOURCE_REMOVE;
    }

    std::string text = "Expira em: " + std::to_string(self->m_remaining) + "s";
    gtk_label_set_text(GTK_LABEL(self->m_label), text.c_str());
    return G_SOURCE_CONTINUE;
}

void QrOverlay::hide() {
    stop_timer();
    if (m_box != nullptr) {
        gtk_widget_set_visible(m_box, FALSE);
    }
}

void QrOverlay::stop_timer() {
    if (m_timer_id != 0) {
        g_source_remove(m_timer_id);
        m_timer_id = 0;
    }
}

}  // namespace ui
