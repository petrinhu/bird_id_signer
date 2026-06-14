// SPDX-License-Identifier: AGPL-3.0-or-later
#include "platform/pem_certificate_parser.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <ctime>
#include <memory>
#include <string>

namespace bids::platform {

namespace {

// Deleters RAII para os tipos OpenSSL (libera mesmo em caminho de erro).
struct BioFree {
    void operator()(BIO* b) const noexcept {
        if (b) BIO_free(b);
    }
};
struct X509Free {
    void operator()(X509* x) const noexcept {
        if (x) X509_free(x);
    }
};

using BioPtr = std::unique_ptr<BIO, BioFree>;
using X509Ptr = std::unique_ptr<X509, X509Free>;

// Extrai o Common Name (NID_commonName) do subject. Vazio se ausente.
std::string extrair_cn(X509* cert) {
    X509_NAME* subject = X509_get_subject_name(cert);
    if (!subject) {
        return {};
    }
    // -1: primeira ocorrencia de CN. Buffer dimensionado pelo proprio OpenSSL.
    const int len =
        X509_NAME_get_text_by_NID(subject, NID_commonName, nullptr, 0);
    if (len <= 0) {
        return {};
    }
    std::string cn(static_cast<std::size_t>(len) + 1, '\0');
    const int written =
        X509_NAME_get_text_by_NID(subject, NID_commonName, cn.data(), len + 1);
    if (written <= 0) {
        return {};
    }
    cn.resize(static_cast<std::size_t>(written));
    return cn;
}

// Converte o notAfter (ASN1_TIME) para "DD/MM/AAAA" (formato legivel pt-br,
// sem hora — a tela so precisa do dia da expiracao). Vazio em caso de falha.
std::string extrair_validade(X509* cert) {
    const ASN1_TIME* not_after = X509_get0_notAfter(cert);
    if (!not_after) {
        return {};
    }
    struct tm tm_after{};
    if (ASN1_TIME_to_tm(not_after, &tm_after) != 1) {
        return {};
    }
    char buf[16] = {0};  // "DD/MM/AAAA" cabe folgado
    if (std::strftime(buf, sizeof(buf), "%d/%m/%Y", &tm_after) == 0) {
        return {};
    }
    return std::string(buf);
}

}  // namespace

bids::core::CertSubject parse_pem_subject(std::string_view pem) {
    bids::core::CertSubject out;
    if (pem.empty()) {
        return out;
    }

    // BIO de memoria sobre o PEM (cast de tamanho seguro: PEM cabe em int).
    BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) {
        return out;
    }

    X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    if (!cert) {
        return out;  // PEM corrompido / nao e um certificado
    }

    out.cn = extrair_cn(cert.get());
    out.validade_ate = extrair_validade(cert.get());
    out.ok = true;
    return out;
}

}  // namespace bids::platform
