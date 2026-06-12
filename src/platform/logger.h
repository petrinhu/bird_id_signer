// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F5 — ILogger + sinks (Foundation / ADR-006).
//
// ILogger é o ÚNICO caminho de saída de logs da aplicação (ADR-006): nada de
// std::cout/printf espalhado. Todo sink concreto passa a mensagem por
// Redactor::sanitize() antes de persistir, então é impossível um chamador
// "esquecer" de sanitizar — a barreira está no sink, não no call site.

#ifndef BIDS_PLATFORM_LOGGER_H
#define BIDS_PLATFORM_LOGGER_H

#include <filesystem>
#include <fstream>
#include <mutex>
#include <string_view>

namespace bids::platform {

enum class LogLevel { Debug, Info, Warn, Error };

// Interface — porta de saída de logs. Implementações são thread-safe.
class ILogger {
public:
    virtual ~ILogger() = default;
    virtual void log(LogLevel level, std::string_view msg) = 0;

    // Açúcar por nível, encaminha para log(). Não-virtual de propósito: o ponto
    // de extensão é log().
    void debug(std::string_view msg) { log(LogLevel::Debug, msg); }
    void info(std::string_view msg) { log(LogLevel::Info, msg); }
    void warn(std::string_view msg) { log(LogLevel::Warn, msg); }
    void error(std::string_view msg) { log(LogLevel::Error, msg); }
};

// Sink de arquivo: $XDG_STATE_HOME/bird_id_signer/bird_id_signer.log
// (fallback ~/.local/state/...). Cria o diretório se preciso. Linha:
//   [2026-06-12T14:00:00] [INFO] mensagem já sanitizada
// Thread-safe via mutex. Append-only (não trunca logs de execuções anteriores).
class FileLogger : public ILogger {
public:
    // Usa o caminho XDG padrão. Lança std::runtime_error se não conseguir abrir
    // o arquivo (falha de inicialização que o chamador deve tratar/degradar).
    FileLogger();

    // Caminho explícito (útil para testes). Cria os diretórios-pai.
    explicit FileLogger(std::filesystem::path log_path);

    void log(LogLevel level, std::string_view msg) override;

    // Caminho efetivamente usado (após resolução XDG). Para diagnóstico.
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    void open_or_throw();

    std::filesystem::path path_;
    std::ofstream out_;
    std::mutex mutex_;
};

// Sink de desenvolvimento: escreve em stderr. Mesma sanitização e formato.
class ConsoleLogger : public ILogger {
public:
    void log(LogLevel level, std::string_view msg) override;

private:
    std::mutex mutex_;
};

// Resolve o caminho do arquivo de log segundo XDG (exposto para testes/diag).
[[nodiscard]] std::filesystem::path default_log_path();

}  // namespace bids::platform

#endif  // BIDS_PLATFORM_LOGGER_H
