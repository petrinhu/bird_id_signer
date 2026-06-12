// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F5 — ILogger + sinks (Foundation / ADR-006). Ver logger.h.

#include "logger.h"

#include <array>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>

#include "redactor.h"

namespace bids::platform {

namespace {

constexpr char kAppDirName[] = "bird_id_signer";
constexpr char kLogFileName[] = "bird_id_signer.log";

std::string_view level_tag(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info: return "INFO";
        case LogLevel::Warn: return "WARN";
        case LogLevel::Error: return "ERROR";
    }
    return "INFO";  // inalcançável; mantém o compilador feliz e fail-safe
}

// Timestamp local no formato ISO-8601 sem timezone: 2026-06-12T14:00:00.
// std::chrono em vez de localtime() não-reentrante.
std::string timestamp_now() {
    using namespace std::chrono;
    const auto now = floor<seconds>(system_clock::now());
    // zoned_time formata no fuso local; %FT%T = 2026-06-12T14:00:00.
    return std::format("{:%FT%T}", zoned_time{current_zone(), now});
}

// Lê uma variável de ambiente como string (vazio se ausente ou vazia). Não
// retém ponteiro de getenv (que pode ser invalidado).
std::string env_or_empty(const char* name) {
    const char* v = std::getenv(name);
    return (v != nullptr && v[0] != '\0') ? std::string{v} : std::string{};
}

}  // namespace

std::filesystem::path default_log_path() {
    namespace fs = std::filesystem;

    // XDG Base Directory: estado em $XDG_STATE_HOME, fallback ~/.local/state.
    // NUNCA relativo ao repo (ADR-006) — este diretório é repo git público +
    // pasta de sync; um log aqui vazaria dados e poluiria o versionamento.
    std::string base = env_or_empty("XDG_STATE_HOME");
    if (base.empty()) {
        const std::string home = env_or_empty("HOME");
        if (!home.empty()) {
            base = (fs::path{home} / ".local" / "state").string();
        }
    }
    if (base.empty()) {
        // Último recurso: diretório temporário do sistema. Ainda assim absoluto
        // e fora do repo. Não usamos "." em hipótese alguma.
        base = fs::temp_directory_path().string();
    }

    return fs::path{base} / kAppDirName / kLogFileName;
}

void FileLogger::open_or_throw() {
    namespace fs = std::filesystem;

    std::error_code ec;
    const fs::path dir = path_.parent_path();
    if (!dir.empty()) {
        fs::create_directories(dir, ec);
        if (ec) {
            throw std::runtime_error(
                "FileLogger: falha ao criar diretório de log '" + dir.string() +
                "': " + ec.message());
        }
    }

    out_.open(path_, std::ios::out | std::ios::app);
    if (!out_.is_open()) {
        throw std::runtime_error(
            "FileLogger: falha ao abrir arquivo de log '" + path_.string() + "'");
    }
}

FileLogger::FileLogger() : path_(default_log_path()) {
    open_or_throw();
}

FileLogger::FileLogger(std::filesystem::path log_path)
    : path_(std::move(log_path)) {
    open_or_throw();
}

void FileLogger::log(LogLevel level, std::string_view msg) {
    // Sanitiza ANTES de tocar o disco. Esta é a barreira de segurança do ADR-006:
    // o segredo nunca chega ao arquivo, independentemente do que o chamador passe.
    const std::string safe = Redactor::sanitize(msg);
    const std::string line =
        '[' + timestamp_now() + "] [" + std::string(level_tag(level)) + "] " + safe + '\n';

    std::lock_guard<std::mutex> lock(mutex_);
    out_ << line;
    out_.flush();  // flush por linha: log de auditoria não pode perder a última
                   // mensagem se o processo cair logo após (ADR-006).
}

void ConsoleLogger::log(LogLevel level, std::string_view msg) {
    const std::string safe = Redactor::sanitize(msg);
    const std::string line =
        '[' + timestamp_now() + "] [" + std::string(level_tag(level)) + "] " + safe + '\n';

    std::lock_guard<std::mutex> lock(mutex_);
    std::cerr << line;
    std::cerr.flush();
}

}  // namespace bids::platform
