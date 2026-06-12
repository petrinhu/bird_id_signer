// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// F7 — QrOverlay: widget para exibir QR code de autenticação Push/QR (Bird-ID).
// Não conectado ao fluxo principal em W5 — integrado na tela de login (G2, W6).

#include <gtk/gtk.h>
#include <functional>
#include <string_view>

namespace ui {

// Overlay leve que exibe um QR code PNG (data URI ou base64 puro) e um
// contador regressivo (auth_ttl). Desaparece quando autenticado ou ao timeout.
class QrOverlay {
public:
    QrOverlay();
    ~QrOverlay();

    QrOverlay(const QrOverlay&) = delete;
    QrOverlay& operator=(const QrOverlay&) = delete;

    GtkWidget* widget() const { return m_box; }

    // Define e exibe o QR code. qr_data pode ser:
    //   (a) data URI: "data:image/png;base64,<b64>"
    //   (b) base64 PNG puro (sem prefixo)
    void set_qr_code(std::string_view qr_data);

    // Inicia o contador regressivo em segundos. Quando chega a 0, chama on_expired.
    void start_countdown(int seconds);

    using ExpiredCallback = std::function<void()>;
    void set_on_expired(ExpiredCallback cb) { on_expired_ = std::move(cb); }

    // Oculta o overlay (autenticação concluída ou cancelada).
    void hide();

private:
    GtkWidget* m_box{nullptr};       // GtkBox vertical
    GtkWidget* m_picture{nullptr};   // GtkPicture para o QR
    GtkWidget* m_label{nullptr};     // GtkLabel para countdown + status
    guint m_timer_id{0};
    int m_remaining{0};
    ExpiredCallback on_expired_;

    void build_widget();
    void stop_timer();
    static gboolean on_timer_tick(gpointer data);
};

}  // namespace ui
