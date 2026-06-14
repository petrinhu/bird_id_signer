// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F2/F2b/S2 — CurlHttpClient (Foundation / ADR-004, ADR-005, ADR-006).
// Ver http_client.h.

#include "http_client.h"

#include <algorithm>
#include <chrono>
#include <mutex>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <variant>

#include <curl/curl.h>

namespace bids::platform {

namespace {

constexpr long kConnectTimeoutSec = 10L;
constexpr long kTotalTimeoutSec = 60L;

// curl_global_init NÃO é thread-safe e deve rodar uma única vez no processo.
// Gerimos isso com refcount sob mutex: a primeira instância inicializa, a
// última faz cleanup. std::call_once não serve porque precisamos do cleanup
// simétrico ao fim de vida da última instância.
std::mutex g_global_mutex;
long g_global_refs = 0;

// Liga o ambiente libcurl. Lança em falha. Chamado sob g_global_mutex.
void global_acquire() {
    std::lock_guard<std::mutex> lock(g_global_mutex);
    if (g_global_refs == 0) {
        const CURLcode rc = curl_global_init(CURL_GLOBAL_DEFAULT);
        if (rc != CURLE_OK) {
            throw std::runtime_error(std::string("curl_global_init falhou: ") +
                                     curl_easy_strerror(rc));
        }
    }
    ++g_global_refs;
}

void global_release() noexcept {
    std::lock_guard<std::mutex> lock(g_global_mutex);
    if (g_global_refs > 0) {
        --g_global_refs;
        if (g_global_refs == 0) {
            curl_global_cleanup();
        }
    }
}

// Acumulador do corpo da resposta. CURLOPT_WRITEFUNCTION chama isto em pedaços.
size_t write_to_string(char* ptr, size_t size, size_t nmemb, void* userdata) {
    const size_t total = size * nmemb;
    auto* out = static_cast<std::string*>(userdata);
    out->append(ptr, total);
    return total;  // != total sinalizaria erro de escrita ao libcurl
}

// Cancelamento cooperativo (ADR-004). O libcurl chama esta callback
// periodicamente durante a transferência; devolver != 0 aborta com
// CURLE_ABORTED_BY_CALLBACK. Lemos o stop_token via clientp.
int xfer_should_abort(void* clientp, curl_off_t, curl_off_t, curl_off_t,
                      curl_off_t) {
    auto* stop = static_cast<const std::stop_token*>(clientp);
    return (stop != nullptr && stop->stop_requested()) ? 1 : 0;
}

// Traduz CURLcode em HttpErrorKind. Distingue rede/TLS/timeout/cancel para que
// F2b (resiliência) e a UI dêem mensagens acionáveis.
HttpErrorKind classify(CURLcode rc) {
    switch (rc) {
        case CURLE_OPERATION_TIMEDOUT:
            return HttpErrorKind::Timeout;

        case CURLE_ABORTED_BY_CALLBACK:
            return HttpErrorKind::Cancelled;

        // Família TLS: certificado, host, cadeia, versão, cifra.
        case CURLE_SSL_CONNECT_ERROR:
        case CURLE_PEER_FAILED_VERIFICATION:
        case CURLE_SSL_CERTPROBLEM:
        case CURLE_SSL_CIPHER:
        case CURLE_SSL_CACERT_BADFILE:
        case CURLE_SSL_ISSUER_ERROR:
        case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
        case CURLE_SSL_INVALIDCERTSTATUS:
            return HttpErrorKind::TlsError;

        // Família rede: DNS, conexão, host, reset.
        case CURLE_COULDNT_RESOLVE_PROXY:
        case CURLE_COULDNT_RESOLVE_HOST:
        case CURLE_COULDNT_CONNECT:
        case CURLE_SEND_ERROR:
        case CURLE_RECV_ERROR:
        case CURLE_GOT_NOTHING:
            return HttpErrorKind::Network;

        default:
            return HttpErrorKind::Other;
    }
}

// RAII para a lista de headers (curl_slist). Garante curl_slist_free_all mesmo
// em caminho de erro.
struct SlistGuard {
    curl_slist* list{nullptr};
    ~SlistGuard() {
        if (list != nullptr) {
            curl_slist_free_all(list);
        }
    }
    void append(const std::string& line) {
        curl_slist* next = curl_slist_append(list, line.c_str());
        if (next != nullptr) {
            list = next;
        }
        // Se append falhar (OOM), seguimos sem aquele header em vez de derrubar;
        // a requisição falhará adiante de forma observável se for essencial.
    }
};

// RAII para curl_mime.
struct MimeGuard {
    curl_mime* mime{nullptr};
    ~MimeGuard() {
        if (mime != nullptr) {
            curl_mime_free(mime);
        }
    }
};

}  // namespace

// --- Pimpl: detém o CURL* e o estado de configuração ----------------------

struct CurlHttpClient::Impl {
    CURL* easy{nullptr};
    std::string ca_info;        // vazio => usa o bundle padrão do sistema
    std::string pinned_pubkey;  // S2: "sha256//<b64>" ou vazio (pinning desabilitado)
    RetryPolicy retry_policy;   // F2b: espelhado de CurlHttpClient::retry_policy_

    Impl() {
        easy = curl_easy_init();
        if (easy == nullptr) {
            throw std::runtime_error("curl_easy_init falhou");
        }
    }
    ~Impl() {
        if (easy != nullptr) {
            curl_easy_cleanup(easy);
        }
    }
    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
};

namespace {

// Aplica as opções comuns e de segurança a TODA requisição (ADR-006). Centralizar
// aqui evita que algum método esqueça um hardening. Recebe os buffers/headers já
// montados pelo chamador.
void apply_common_opts(CURL* easy, std::string& resp_body, curl_slist* headers,
                       const std::stop_token& stop, const std::string& ca_info,
                       const std::string& pinned_pubkey) {
    // CURLOPT_URL já foi definido pelo método chamador (cada verbo monta a URL
    // NUL-terminada e a mantém viva pelo perform). Aqui só aplicamos as opções
    // comuns e de segurança.
    curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, write_to_string);
    curl_easy_setopt(easy, CURLOPT_WRITEDATA, &resp_body);

    if (headers != nullptr) {
        curl_easy_setopt(easy, CURLOPT_HTTPHEADER, headers);
    }

    // --- TLS hardened, SEM toggle de desligar (ADR-006) ---
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(easy, CURLOPT_SSLVERSION,
                     static_cast<long>(CURL_SSLVERSION_TLSv1_2));
    if (!ca_info.empty()) {
        // Só troca a âncora de confiança (CA interna do CESS homolog). NÃO
        // relaxa a verificação — VERIFYPEER/HOST seguem em 1/2.
        curl_easy_setopt(easy, CURLOPT_CAINFO, ca_info.c_str());
    }
    // S2 — Public-key pinning (ADR-006). Quando ativo, libcurl valida o SPKI
    // do servidor contra o fingerprint; falha => CURLE_SSL_PINNEDPUBKEYNOTMATCH
    // => HttpError{TlsError}. String vazia desabilita (sem pin adicional).
    if (!pinned_pubkey.empty()) {
        curl_easy_setopt(easy, CURLOPT_PINNEDPUBLICKEY, pinned_pubkey.c_str());
    }

    // --- Timeouts (sem espera infinita — ADR-004) ---
    curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT, kConnectTimeoutSec);
    curl_easy_setopt(easy, CURLOPT_TIMEOUT, kTotalTimeoutSec);

    // --- Cancelamento cooperativo (ADR-004) ---
    // NOPROGRESS=0 habilita a XFERINFOFUNCTION. Passamos o endereço do stop_token
    // como clientp; ele vive na stack do método chamador durante todo o perform.
    curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(easy, CURLOPT_XFERINFOFUNCTION, xfer_should_abort);
    curl_easy_setopt(easy, CURLOPT_XFERINFODATA,
                     const_cast<std::stop_token*>(&stop));

    // --- Higiene / robustez ---
    curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);  // não seguir redirecionamentos cegos
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);        // seguro com threads (sem SIGALRM)
    curl_easy_setopt(easy, CURLOPT_USERAGENT, "bird_id_signer/0.1");

    // VERBOSE proibido em release (ADR-006). Só liga sob flag de build explícita.
#if defined(BIDS_CURL_VERBOSE)
    curl_easy_setopt(easy, CURLOPT_VERBOSE, 1L);
#else
    curl_easy_setopt(easy, CURLOPT_VERBOSE, 0L);
#endif
}

// Executa o perform e mapeia o resultado para expected<HttpResponse, HttpError>.
// Centraliza a checagem do stop_token (para reportar Cancelled mesmo que o curl
// retorne outro código por corrida) e a leitura do status HTTP.
std::expected<HttpResponse, HttpError> perform(CURL* easy, std::string&& body,
                                               const std::stop_token& stop) {
    const CURLcode rc = curl_easy_perform(easy);

    if (rc != CURLE_OK) {
        // Se foi cancelamento (ou o token já está sinalizado numa corrida),
        // reporta Cancelled de forma estável.
        HttpErrorKind kind = classify(rc);
        if (stop.stop_requested()) {
            kind = HttpErrorKind::Cancelled;
        }
        return std::unexpected(HttpError{
            kind,
            std::string("erro de transporte: ") + curl_easy_strerror(rc),
            static_cast<int>(rc),
        });
    }

    long http_status = 0;
    curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &http_status);

    // 2xx/4xx/5xx são todos HttpResponse (transporte ok). O gateway interpreta o
    // corpo e o status — incluindo o 201 anômalo do CESS em GET (C3). HttpError
    // fica reservado a falhas abaixo do HTTP.
    return HttpResponse{static_cast<int>(http_status), std::move(body)};
}

}  // namespace

// --- API pública ----------------------------------------------------------

std::string make_bearer_header(std::string_view token) {
    std::string h = "Authorization: Bearer ";
    h.append(token);
    return h;
}

CurlHttpClient::CurlHttpClient() {
    global_acquire();  // refcount do curl_global_init (pode lançar)
    try {
        impl_ = new Impl();  // pode lançar se curl_easy_init falhar
    } catch (...) {
        global_release();  // não vazar a referência global se o easy falhar
        throw;
    }
}

CurlHttpClient::~CurlHttpClient() {
    delete impl_;       // ok se nullptr (após move)
    global_release();
}

CurlHttpClient::CurlHttpClient(CurlHttpClient&& other) noexcept
    : impl_(std::exchange(other.impl_, nullptr)) {
    // A referência global pertence "1 por objeto vivo". O objeto movido-de não
    // tem mais Impl, mas seu destrutor ainda chamará global_release uma vez —
    // então NÃO adquirimos uma referência extra aqui. O balanço acquire/release
    // continua correto: 2 objetos => 2 releases, 1 já sem impl.
}

CurlHttpClient& CurlHttpClient::operator=(CurlHttpClient&& other) noexcept {
    if (this != &other) {
        delete impl_;
        impl_ = std::exchange(other.impl_, nullptr);
    }
    return *this;
}

void CurlHttpClient::set_ca_info(std::string_view ca_path) {
    // Configuração; padrão de uso é antes de emitir requisições (não thread-safe
    // com performs concorrentes — documentado na porta).
    if (impl_ != nullptr) {
        impl_->ca_info.assign(ca_path);
    }
}

void CurlHttpClient::set_retry_policy(RetryPolicy p) noexcept {
    // Espelha a política no membro público e no Impl (apply_common_opts lê impl_).
    retry_policy_ = p;
    if (impl_ != nullptr) {
        impl_->retry_policy = p;
    }
}

void CurlHttpClient::set_pinned_pubkey(std::string_view sha256_b64) {
    // S2 (ADR-006): prepend "sha256//" para o formato esperado por
    // CURLOPT_PINNEDPUBLICKEY. String vazia => desabilita o pin (sem hardcoded).
    // Verificação TLS convencional permanece SEMPRE ativa independente deste campo.
    if (impl_ == nullptr) {
        return;
    }
    if (sha256_b64.empty()) {
        impl_->pinned_pubkey.clear();
    } else {
        impl_->pinned_pubkey = "sha256//";
        impl_->pinned_pubkey.append(sha256_b64);
    }
}

std::expected<HttpResponse, HttpError> CurlHttpClient::get(
    std::string_view url, std::span<const std::string> extra_headers,
    std::stop_token stop) {
    if (impl_ == nullptr) {
        return std::unexpected(
            HttpError{HttpErrorKind::Other, "cliente HTTP em estado movido", 0});
    }
    CURL* easy = impl_->easy;
    curl_easy_reset(easy);  // estado limpo entre requisições

    const std::string url_str{url};
    std::string body;

    SlistGuard hdrs;
    for (const std::string& h : extra_headers) {
        hdrs.append(h);
    }

    curl_easy_setopt(easy, CURLOPT_URL, url_str.c_str());
    curl_easy_setopt(easy, CURLOPT_HTTPGET, 1L);
    apply_common_opts(easy, body, hdrs.list, stop, impl_->ca_info,
                      impl_->pinned_pubkey);

    // F2b — Retry com backoff exponencial + jitter, somente em GET idempotente,
    // somente para erros de transporte transientes (Network / Timeout).
    // 4xx/5xx são HttpResponse válidos — nunca disparam retry.
    // POST nunca tem retry (não idempotente — ADR-005).
    const RetryPolicy& rp = impl_->retry_policy;

    // Gerador de jitter por instância de chamada (não precisa ser thread-safe;
    // get() não é chamado concorrentemente no mesmo objeto CurlHttpClient).
    std::default_random_engine rng{std::random_device{}()};
    const int half_jitter = rp.initial_delay_ms / 4;
    std::uniform_int_distribution<int> jitter_dist{-half_jitter, half_jitter};

    auto result = perform(easy, std::move(body), stop);

    for (int attempt = 0; attempt < rp.max_retries; ++attempt) {
        // Só faz retry se o resultado é um HttpError transiente.
        if (result.has_value()) {
            break;  // HttpResponse (incluindo 4xx/5xx) => sem retry
        }
        const HttpErrorKind kind = result.error().kind;
        if (kind != HttpErrorKind::Network && kind != HttpErrorKind::Timeout) {
            break;  // TlsError, Cancelled, Other => sem retry
        }

        // Calcula delay: min(initial * 2^attempt + jitter, max_delay)
        const long delay_base =
            static_cast<long>(rp.initial_delay_ms) * (1L << attempt);
        const long delay_ms =
            std::min(delay_base + static_cast<long>(jitter_dist(rng)),
                     static_cast<long>(rp.max_delay_ms));

        // Verifica cancelamento ANTES de dormir.
        if (stop.stop_requested()) {
            return std::unexpected(
                HttpError{HttpErrorKind::Cancelled,
                          "cancelado antes do retry (attempt " +
                              std::to_string(attempt + 1) + ")",
                          0});
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));

        // Verifica cancelamento DEPOIS de dormir (stop pode ter sido sinalizado
        // durante o sleep).
        if (stop.stop_requested()) {
            return std::unexpected(
                HttpError{HttpErrorKind::Cancelled,
                          "cancelado durante backoff (attempt " +
                              std::to_string(attempt + 1) + ")",
                          0});
        }

        // Reaplica as opções e reexecuta (curl_easy_reset foi feito no início
        // do método; aqui fazemos reset + reconfiguração limpa).
        curl_easy_reset(easy);
        std::string retry_body;
        curl_easy_setopt(easy, CURLOPT_URL, url_str.c_str());
        curl_easy_setopt(easy, CURLOPT_HTTPGET, 1L);
        apply_common_opts(easy, retry_body, hdrs.list, stop, impl_->ca_info,
                          impl_->pinned_pubkey);
        result = perform(easy, std::move(retry_body), stop);
    }

    return result;
}

std::expected<HttpResponse, HttpError> CurlHttpClient::post_json(
    std::string_view url, std::string_view body_in,
    std::span<const std::string> extra_headers, std::stop_token stop) {
    if (impl_ == nullptr) {
        return std::unexpected(
            HttpError{HttpErrorKind::Other, "cliente HTTP em estado movido", 0});
    }
    CURL* easy = impl_->easy;
    curl_easy_reset(easy);

    const std::string url_str{url};
    const std::string payload{body_in};  // materializa (precisa NUL e tempo de vida)
    std::string resp;

    SlistGuard hdrs;
    hdrs.append("Content-Type: application/json");
    hdrs.append("Accept: application/json");
    for (const std::string& h : extra_headers) {
        hdrs.append(h);
    }

    curl_easy_setopt(easy, CURLOPT_URL, url_str.c_str());
    curl_easy_setopt(easy, CURLOPT_POST, 1L);
    // COPYPOSTFIELDS faz o libcurl copiar o corpo (não precisamos manter `payload`
    // vivo além daqui, mas mantemos por clareza). Usa o tamanho explícito para
    // permitir corpos com bytes nulos, se houver.
    curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE,
                     static_cast<long>(payload.size()));
    curl_easy_setopt(easy, CURLOPT_COPYPOSTFIELDS, payload.c_str());
    apply_common_opts(easy, resp, hdrs.list, stop, impl_->ca_info,
                      impl_->pinned_pubkey);

    return perform(easy, std::move(resp), stop);
}

std::expected<HttpResponse, HttpError> CurlHttpClient::post_multipart(
    std::string_view url, const std::filesystem::path& file_path,
    std::string_view field_name, std::span<const std::string> extra_headers,
    std::stop_token stop) {
    if (impl_ == nullptr) {
        return std::unexpected(
            HttpError{HttpErrorKind::Other, "cliente HTTP em estado movido", 0});
    }
    CURL* easy = impl_->easy;
    curl_easy_reset(easy);

    const std::string url_str{url};
    const std::string field{field_name};
    const std::string path_str = file_path.string();
    std::string resp;

    // curl_mime faz STREAMING do arquivo a partir do path — não carrega tudo em
    // RAM (importante para uploads grandes ao CESS — C2/S5).
    MimeGuard mime;
    mime.mime = curl_mime_init(easy);
    if (mime.mime == nullptr) {
        return std::unexpected(
            HttpError{HttpErrorKind::Other, "curl_mime_init falhou", 0});
    }
    curl_mimepart* part = curl_mime_addpart(mime.mime);
    curl_mime_name(part, field.c_str());
    const CURLcode fr = curl_mime_filedata(part, path_str.c_str());
    if (fr != CURLE_OK) {
        return std::unexpected(HttpError{
            HttpErrorKind::Other,
            std::string("falha ao anexar arquivo ao multipart: ") +
                curl_easy_strerror(fr),
            static_cast<int>(fr),
        });
    }

    SlistGuard hdrs;
    hdrs.append("Accept: application/json");
    for (const std::string& h : extra_headers) {
        hdrs.append(h);
    }

    curl_easy_setopt(easy, CURLOPT_URL, url_str.c_str());
    curl_easy_setopt(easy, CURLOPT_MIMEPOST, mime.mime);
    apply_common_opts(easy, resp, hdrs.list, stop, impl_->ca_info,
                      impl_->pinned_pubkey);

    return perform(easy, std::move(resp), stop);
}

std::expected<HttpResponse, HttpError> CurlHttpClient::post_multipart_form(
    std::string_view url, std::span<const core::MultipartPart> parts,
    std::span<const std::string> extra_headers, std::stop_token stop) {
    if (impl_ == nullptr) {
        return std::unexpected(
            HttpError{HttpErrorKind::Other, "cliente HTTP em estado movido", 0});
    }
    CURL* easy = impl_->easy;
    curl_easy_reset(easy);

    const std::string url_str{url};
    std::string resp;

    // curl_mime COPIA internamente o nome (curl_mime_name), o dado de texto
    // (curl_mime_data) e o nome do arquivo (curl_mime_filedata) — documentado no
    // libcurl: "storage may safely be reused after the call". Logo basta um buffer
    // local por iteração; não há dependência de lifetime após cada chamada. Os
    // ARQUIVOS seguem em STREAMING no perform (curl_mime_filedata só guarda o path,
    // não carrega o conteúdo em RAM — igual ao post_multipart, importante p/ docs
    // grandes).
    MimeGuard mime;
    mime.mime = curl_mime_init(easy);
    if (mime.mime == nullptr) {
        return std::unexpected(
            HttpError{HttpErrorKind::Other, "curl_mime_init falhou", 0});
    }

    for (const core::MultipartPart& p : parts) {
        curl_mimepart* part = curl_mime_addpart(mime.mime);
        const std::string name = p.name;
        curl_mime_name(part, name.c_str());

        if (const auto* txt =
                std::get_if<core::MultipartPart::Text>(&p.content)) {
            // CURL_ZERO_TERMINATED: o tamanho é o do C-string (sem embutir '\0').
            const CURLcode dr =
                curl_mime_data(part, txt->value.c_str(), CURL_ZERO_TERMINATED);
            if (dr != CURLE_OK) {
                return std::unexpected(HttpError{
                    HttpErrorKind::Other,
                    std::string("falha ao anexar campo ao multipart: ") +
                        curl_easy_strerror(dr),
                    static_cast<int>(dr),
                });
            }
        } else {
            const auto& file = std::get<core::MultipartPart::File>(p.content);
            const std::string path_str = file.path.string();
            const CURLcode fr = curl_mime_filedata(part, path_str.c_str());
            if (fr != CURLE_OK) {
                return std::unexpected(HttpError{
                    HttpErrorKind::Other,
                    std::string("falha ao anexar arquivo ao multipart: ") +
                        curl_easy_strerror(fr),
                    static_cast<int>(fr),
                });
            }
        }
    }

    SlistGuard hdrs;
    hdrs.append("Accept: application/json");
    for (const std::string& h : extra_headers) {
        hdrs.append(h);
    }

    curl_easy_setopt(easy, CURLOPT_URL, url_str.c_str());
    curl_easy_setopt(easy, CURLOPT_MIMEPOST, mime.mime);
    apply_common_opts(easy, resp, hdrs.list, stop, impl_->ca_info,
                      impl_->pinned_pubkey);

    return perform(easy, std::move(resp), stop);
}

}  // namespace bids::platform
