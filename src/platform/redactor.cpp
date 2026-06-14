// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F5 — Redactor (Foundation / ADR-006). Ver redactor.h.
//
// Estratégia: uma bateria de std::regex aplicada em sequência. Cada regex tem um
// motivo nomeado. A ORDEM importa: padrões mais específicos (JSON com chave
// nomeada, headers com dois-pontos) vêm ANTES dos de texto livre e dos genéricos
// (token hex solto), para que a substituição preserve a estrutura do JSON e cada
// padrão posterior só varra o que sobrou. Os regex são construídos uma vez
// (static) e reutilizados — compilar regex é caro; fazer isso por chamada mataria
// o hot path de logging.
//
// Cobre tanto o formato ESTRUTURADO real (JSON "chave":"valor", headers
// Authorization/VCSchema*) quanto o segredo em TEXTO LIVRE (S10 — gaps R1/R2 do
// Q1): otp/password/senha em prosa e VCSchema com separador espaço. As regras de
// texto livre são calibradas contra over-redaction (exigem separador explícito ou
// forma de credencial), para não comer mensagens operacionais benignas.

#include "redactor.h"

#include <regex>
#include <string>
#include <utility>
#include <vector>

namespace bids::platform {

namespace {

constexpr char kRedacted[] = "[REDACTED]";
constexpr char kCpfMask[] = "***.***.***-**";  // CPF
constexpr char kCnpjMask[] = "**.***.***/****-**";  // CNPJ

// Um par (padrão, substituição). A substituição usa grupos de captura ($1) para
// preservar a chave/prefixo e só apagar o valor.
struct Rule {
    std::regex pattern;
    std::string replacement;
};

// Constrói a bateria de regras uma única vez. std::regex::optimize troca custo
// de construção por velocidade de match (vale, pois isto é estático).
const std::vector<Rule>& rules() {
    static const std::vector<Rule> kRules = [] {
        auto icase = std::regex::ECMAScript | std::regex::icase | std::regex::optimize;
        std::vector<Rule> r;

        // Bloco PEM inteiro (certificado/chave). DOTALL não existe em ECMAScript,
        // então casamos [\s\S] para cruzar quebras de linha. Vem primeiro: um PEM
        // pode conter base64 longo que outros padrões tentariam fatiar.
        r.push_back({std::regex(
            R"(-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----)", icase),
            kRedacted});

        // Header HTTP Authorization (qualquer esquema: Bearer, Basic, VCSchema).
        // Preserva o nome do header, apaga o valor até o fim da linha.
        r.push_back({std::regex(
            R"((Authorization\s*:\s*)\S.*)", icase),
            "$1" + std::string(kRedacted)});

        // Headers proprietários VaultID que carregam credenciais/sessão em base64.
        // VCSchema / VCSchemaData / VCSchemaCfg — apaga o valor após os dois pontos.
        r.push_back({std::regex(
            R"((VCSchema(?:Data|Cfg)?\s*:\s*)\S.*)", icase),
            "$1" + std::string(kRedacted)});

        // Campos JSON sensíveis com VALOR STRING: "chave": "valor".
        // Um padrão por chave deixa a intenção explícita e evita casar chaves
        // vizinhas por acidente. \s* tolera espaçamento; [^"]* é o valor.
        //
        // Montagem por fragmentos SEM raw-string para a parte com parênteses: o
        // delimitador )" de um raw-literal colide com o ) de fechamento de grupo
        // e produziria um padrão desbalanceado. Aqui cada char é explícito:
        //   grupo1 = "chave"\s*:\s*"   |   valor = [^"]*   |   grupo2 = "
        // resultado: ("chave"\s*:\s*")[^"]*(")
        for (const char* key : {"access_token", "client_secret", "password",
                                "otp", "raw_signature", "code_verifier", "code",
                                "refresh_token", "short_token", "challenge",
                                "id_token"}) {
            const std::string pat = std::string("(\"") + key +
                                    "\"\\s*:\\s*\")[^\"]*(\")";
            r.push_back({std::regex(pat, icase),
                         std::string("$1") + kRedacted + "$2"});
        }

        // --- S10: segredos em TEXTO LIVRE (fora de JSON/header com dois-pontos) ---
        // Os padrões acima cobrem o formato estruturado (real). Estas duas regras
        // fecham os gaps ACHADO-R1/R2 do Q1: a mesma credencial logada em prosa.
        // Vêm DEPOIS das estruturadas para que JSON/headers sejam tratados primeiro
        // (quando estas rodam, o valor entre aspas já virou [REDACTED] e não há
        // dígito/base64 sobrando para re-casar). Calibradas contra over-redaction:
        // exigem separador explícito OU forma de credencial (dígitos do OTP /
        // base64 longo), nunca a palavra-chave solta seguida de texto comum.

        // R1-a: chave de credencial + separador EXPLÍCITO (':' ou '=') + valor.
        // "password=Forte42", "senha: trocar123", "otp: 482915". Preserva a chave
        // ($1) e o separador ($2); apaga só o valor. O valor é [^"\s]\S* — começa
        // por caractere não-aspa, então NÃO casa o JSON "chave":"..." (lá, após a
        // chave vem uma aspa, não o separador). Limitado à mesma "palavra" (até
        // espaço) para não engolir o resto da linha.
        r.push_back({std::regex(
            std::string(R"(\b(otp|password|senha)\b(\s*[:=]\s*))") +
                R"([^"\s]\S*)",
            icase),
            std::string("$1$2") + kRedacted});

        // R1-b: OTP NUMÉRICO em prosa sem separador. "otp e 839201", "otp 482915".
        // Entre "otp" e o número admitimos até 8 caracteres NÃO-dígitos (cobre
        // " e ", " code ", " is "); o valor é uma sequência de 4+ dígitos. Restrito
        // a dígitos de propósito: "otp recebido por SMS" não casa (sem dígito logo
        // após), evitando comer texto benigno. Preserva "otp " ($1), apaga o número.
        r.push_back({std::regex(
            std::string(R"((\botp\b\D{0,8}))") + R"(\d{4,12}\b)", icase),
            std::string("$1") + kRedacted});

        // R2: VCSchema com separador ESPAÇO (fora de "Authorization:" e de
        // "VCSchema*:"). "VCSchema <b64>", "vcschema <b64>". \b após "VCSchema"
        // garante que não pega "VCSchemaData"/"VCSchemaCfg" (cobertos acima pela
        // regra com ':'). O valor é base64-like com 8+ chars (um payload VCSchema é
        // longo) — o piso de 8 evita redatar uma palavra curta após "VCSchema".
        r.push_back({std::regex(
            std::string(R"((\bVCSchema\b\s+))") + R"([A-Za-z0-9+/=_-]{8,})",
            icase),
            std::string("$1") + kRedacted});

        // JWT (header.payload.signature em base64url). Três segmentos base64url
        // separados por ponto, cada um razoavelmente longo. Pega tokens soltos
        // que não estavam em campo JSON nomeado (ex.: logado direto numa URL).
        r.push_back({std::regex(
            R"(\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b)",
            std::regex::ECMAScript | std::regex::optimize),
            kRedacted});

        // CNPJ (14 dígitos), com ou sem máscara. Antes do CPF para não ser
        // fatiado por ele. \b evita pegar o meio de números maiores.
        r.push_back({std::regex(
            R"(\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b)",
            std::regex::ECMAScript | std::regex::optimize),
            kCnpjMask});

        // CPF (11 dígitos), com ou sem máscara.
        r.push_back({std::regex(
            R"(\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b)",
            std::regex::ECMAScript | std::regex::optimize),
            kCpfMask});

        // Token de acesso hex solto de 40 chars (formato do access_token Bird-ID,
        // ver CLAUDE.md). Genérico, por último: só varre o que escapou dos
        // padrões nomeados acima. {40} exato + \b para não pegar hashes maiores.
        r.push_back({std::regex(
            R"(\b[0-9a-f]{40}\b)",
            std::regex::ECMAScript | std::regex::icase | std::regex::optimize),
            kRedacted});

        return r;
    }();
    return kRules;
}

}  // namespace

std::string Redactor::sanitize(std::string_view input) {
    try {
        std::string out{input};
        for (const Rule& rule : rules()) {
            out = std::regex_replace(out, rule.pattern, rule.replacement);
        }
        return out;
    } catch (...) {
        // Fail-secure: se algo der errado na redação, jamais devolver o texto
        // original (poderia conter segredo). Devolve um marcador inócuo.
        return "[REDACTION-ERROR]";
    }
}

}  // namespace bids::platform
