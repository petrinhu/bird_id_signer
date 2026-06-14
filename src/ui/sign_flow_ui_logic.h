// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// G7 — Logica pura do disparo do fluxo de assinatura pela UI (Front).
//
// A SignView/MainWindow (gtkmm/libadwaita) nao sao compiladas como lib (vao
// direto no executavel), logo nao sao linkaveis por testes. As decisoes PURAS do
// wiring SignView->I1 e da tela de resultado (G7) vivem AQUI, header-only,
// namespace bids::ui, SEM gtkmm — exercitaveis em unidade com gtest, sem GTK nem
// rede. A casca fina (widgets) so coleta inputs, chama estas funcoes e renderiza.
//
// Cobre quatro decisoes:
//   1. document_type_from_extension — mapeia a extensao do arquivo para o
//      DocumentType automatico (ADR-013: PDF->PdfSignature; demais->CMS-attached;
//      CMS-detached so via "Avancado", fora desta heuristica).
//   2. build_sign_flow_request — monta o SignFlowRequest (Mid) a partir do estado
//      coletado da UI (arquivo, alias do cert G5, settings G9, destino G7) + a
//      sessao reutilizavel (token + authorization do keyring/G8).
//   3. summarize_result — formata o SignFlowResult de sucesso para a ResultView
//      (path/checksum/alias/tcn), sem jargao.
//   4. describe_step_error — traduz o StepError (ja sanitizado pelo Mid — ADR-006)
//      em titulo + detalhe + se a acao "Tentar de novo" faz sentido (kind).
//
// ADR-001: este header so inclui <std...>, core/... , shared/... e app/... —
// nenhum include de gtkmm. ADR-006: NUNCA loga/expoe segredo; os SecureString
// (token) so trafegam por move para dentro do request.

#include <filesystem>
#include <string>
#include <string_view>
#include <utility>

#include "app/sign_flow_events.h"   // SignFlowResult, ProgressEvent
#include "app/sign_flow_request.h"  // SignFlowRequest, ReusableSession
#include "core/interfaces/i_cess_gateway.h"  // DocumentType, SignatureSettings
#include "core/models/document.h"
#include "core/models/flow_state.h"  // StepError, StepErrorKind
#include "shared/secure_string.h"

namespace bids::ui {

// --- 1. Tipo automatico por extensao (ADR-013) ------------------------------

// Mapeia a extensao do arquivo para o DocumentType padrao do app. ADR-013:
// PDF -> PdfSignature (PAdES); QUALQUER outra extensao -> CmsAttached. O
// CmsDetached e uma escolha manual de "Avancado" e NAO sai desta heuristica.
// Case-insensitive; sem extensao (ou extensao desconhecida) cai em CmsAttached.
[[nodiscard]] inline bids::core::DocumentType document_type_from_extension(
    const std::filesystem::path& path) {
    std::string ext = path.extension().string();
    for (char& c : ext) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (ext == ".pdf") {
        return bids::core::DocumentType::PdfSignature;
    }
    return bids::core::DocumentType::CmsAttached;  // ADR-013: default p/ nao-PDF
}

// --- 2. Montagem do SignFlowRequest -----------------------------------------

// Entrada coletada da UI (casca fina) para montar o request do fluxo. Os
// segredos da sessao (access_token) entram por SecureString move-only; tudo o
// mais e copiavel (nao e segredo). A casca preenche e MOVE para build_*.
struct SignFlowUiInput {
    std::filesystem::path file_path;             // documento escolhido (G4)
    std::string certificate_alias;               // alias do cert selecionado (G5)
    bids::core::SignatureSettings settings;      // opcoes de assinatura visivel (G9/G12)
    std::filesystem::path destination_dir;       // pasta de destino do save (G7)

    // Sessao reutilizavel (ADR-008/G8): o token e o header VCSchema do CESS.
    // O authorization pode vir vazio enquanto a persistencia nao o guarda (ver
    // ACHADO no retorno) — o request e montado mesmo assim.
    bids::shared::SecureString access_token;
    std::string authorization;                   // header "VCSchema ..." p/ o CESS
    std::string provider;
};

// Resultado da validacao do input antes de montar o request. ok=false aponta o
// primeiro problema acionavel (mensagem sem jargao, pt-br) — a UI desabilita o
// botao Assinar ou mostra a mensagem.
struct RequestValidation {
    bool ok{false};
    std::string message;  // vazio quando ok; senao, motivo acionavel
};

// Valida o minimo necessario para iniciar o fluxo (sem tocar disco/rede). Pura:
//   - arquivo escolhido (path nao-vazio);
//   - certificado selecionado (alias nao-vazio);
//   - pasta de destino definida (path nao-vazio).
// A existencia real do arquivo/pasta e checada pelo Back/Mid (download valida a
// base; o upload abre o arquivo) — aqui so o preenchimento.
[[nodiscard]] inline RequestValidation validate_request_input(
    const SignFlowUiInput& in) {
    if (in.file_path.empty()) {
        return {false, "Escolha um documento para assinar."};
    }
    if (in.certificate_alias.empty()) {
        return {false, "Selecione um certificado."};
    }
    if (in.destination_dir.empty()) {
        return {false, "Escolha a pasta onde salvar o documento assinado."};
    }
    return {true, {}};
}

// Monta o SignFlowRequest (move-only) a partir do input. Consome (move) o input
// porque o access_token e move-only (SecureString) e o request tambem o e — sem
// copia de segredo (ADR-006). A sessao vai como ReusableSession (ADR-008): o
// fluxo desktop reusa a sessao do keyring; o I1 NAO a revoga ao fim.
//
// O DocumentType e derivado da extensao (document_type_from_extension); o
// chamador que quiser sobrescrever (ex.: "Avancado" -> CMS-detached) ajusta o
// document.type no request retornado. signature_settings so e anexado para PDF
// (o I1/CESS ignora para os demais tipos, mas mantemos o request limpo).
[[nodiscard]] inline bids::app::SignFlowRequest build_sign_flow_request(
    SignFlowUiInput&& in) {
    bids::app::SignFlowRequest req;

    req.document.path = std::move(in.file_path);
    req.document.type = document_type_from_extension(req.document.path);
    req.certificate_alias = std::move(in.certificate_alias);
    req.destination_dir = std::move(in.destination_dir);

    // Assinatura visivel so faz sentido para PDF (G9/ADR-013). Para os demais
    // tipos, nao anexamos settings (o request fica sem geometria espuria).
    if (req.document.type == bids::core::DocumentType::PdfSignature ||
        req.document.type == bids::core::DocumentType::PAdES) {
        req.signature_settings = std::move(in.settings);
    }

    bids::app::ReusableSession session;
    session.access_token = std::move(in.access_token);
    session.authorization = std::move(in.authorization);
    session.provider = std::move(in.provider);
    req.session = std::move(session);

    return req;
}

// --- 3. Resumo do resultado de sucesso (ResultView / G7) --------------------

// Texto pronto (sem jargao) para a tela de sucesso. Campos vazios viram "-"
// para a UI nao exibir rotulo sem valor. saved_path e exibido por completo
// (o usuario precisa saber onde salvou); os demais sao correlacao/diagnostico.
struct ResultSummary {
    std::string saved_path;         // caminho completo do arquivo salvo
    std::string file_name;          // so o nome (titulo curto da pagina de sucesso)
    std::string certificate_alias;  // titular/alias usado
    std::string checksum;           // checksum do CESS (vazio -> "-")
    std::string tcn;                // numero da transacao (vazio -> "-")
};

[[nodiscard]] inline std::string or_dash(std::string_view s) {
    return s.empty() ? std::string{"-"} : std::string{s};
}

[[nodiscard]] inline ResultSummary summarize_result(
    const bids::app::SignFlowResult& r) {
    ResultSummary s;
    s.saved_path = r.saved_path.string();
    s.file_name = r.saved_path.filename().string();
    if (s.file_name.empty()) {
        s.file_name = "Documento assinado";
    }
    s.certificate_alias = or_dash(r.certificate_alias);
    s.checksum = or_dash(r.checksum);
    s.tcn = or_dash(r.tcn);
    return s;
}

// --- 4. Descricao do erro (ResultView / G7) ---------------------------------

// Apresentacao do StepError na UI. A mensagem JA vem sanitizada do Mid
// (ADR-006); aqui so escolhemos um titulo coerente e decidimos se a acao
// "Tentar de novo" faz sentido (erros transitorios/rede sao retentaveis pelo
// usuario; um erro permanente, em geral, nao adianta repetir — mas ainda
// oferecemos voltar a tela de assinatura para corrigir).
struct ErrorPresentation {
    std::string title;       // titulo curto da AdwStatusPage de erro
    std::string detail;      // mensagem acionavel (a do StepError, sanitizada)
    bool offer_retry{true};  // mostrar botao "Tentar de novo"?
};

[[nodiscard]] inline ErrorPresentation describe_step_error(
    const bids::core::StepError& err) {
    ErrorPresentation p;
    p.detail = err.message.empty() ? std::string{"Ocorreu um erro inesperado."}
                                   : err.message;
    switch (err.kind) {
        case bids::core::StepErrorKind::NetworkUnavailable:
            p.title = "Sem conexao com o servico";
            p.offer_retry = true;
            break;
        case bids::core::StepErrorKind::Transient:
            p.title = "Nao foi possivel concluir";
            p.offer_retry = true;
            break;
        case bids::core::StepErrorKind::Permanent:
            p.title = "A assinatura falhou";
            // Permanente (4xx/negocio/dado invalido): repetir igual tende a
            // falhar de novo. A UI ainda oferece voltar para corrigir; nao
            // sugerimos "Tentar de novo" cega.
            p.offer_retry = false;
            break;
    }
    return p;
}

}  // namespace bids::ui
