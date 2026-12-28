#pragma once

#include <cstdlib>
#include <cstring>
#include <ostream>
#include <string>
#include <unistd.h>

namespace keen_pbr3::terminal {

// Presentation only. Piped help, status output and JSON remain stable.
struct Style {
    bool tty, russian;
    const char *accent, *success, *warning, *error, *reset, *bold;

    explicit Style(int fd) : tty(::isatty(fd)) {
        const char* locale = std::getenv("LC_ALL");
        if (!locale || !*locale) locale = std::getenv("LC_MESSAGES");
        if (!locale || !*locale) locale = std::getenv("LANG");
        russian = tty && (!locale || !*locale || !std::strncmp(locale, "ru", 2) ||
                          !std::strcmp(locale, "C") || !std::strncmp(locale, "C.", 2) ||
                          !std::strcmp(locale, "POSIX"));
        const auto* term = std::getenv("TERM");
        const bool color = tty && term && *term && std::strcmp(term, "dumb") && !std::getenv("NO_COLOR");
        accent = color ? "\033[1;36m" : "";
        success = color ? "\033[1;32m" : "";
        warning = color ? "\033[1;33m" : "";
        error = color ? "\033[1;31m" : "";
        reset = color ? "\033[0m" : "";
        bold = color ? "\033[1m" : "";
    }

    const char* label(const char* ru, const char* en) const { return russian ? ru : en; }
    void section(std::ostream& out, const char* ru, const char* en) const {
        out << '\n' << accent << label(ru, en) << reset << '\n';
    }
};

struct Channels {
    std::string installed;
    std::string selected;
};

inline void banner(std::ostream& out, const Style& s, const char* version, const Channels& channels) {
    const auto channel = [&](const std::string& id) {
        return id == "alpha" ? "Alpha" : id == "stable" ? "Stable" : s.label("неизвестен", "unknown");
    };
    out << '\n' << s.accent << "  ●──┐   KEEN-PBR-SB" << s.reset << "   v" << version << '\n'
        << s.accent << "  ●──┴▶  " << s.reset << s.label("Канал: ", "Channel: ")
        << channel(channels.installed);
    if (!channels.selected.empty() && channels.selected != channels.installed)
        out << s.label("   Обновления: ", "   Updates: ") << channel(channels.selected);
    out << '\n';
}

// The labels use single-cell ASCII and Cyrillic. Count characters before styling.
inline size_t columns(const std::string& text) {
    size_t n = 0;
    for (unsigned char c : text) if ((c & 0xc0) != 0x80) ++n;
    return n;
}

inline void indicator(std::ostream& out, const Style& s, const char* color, const char* title,
                      const char* value) {
    const auto width = columns(title);
    out << "  " << color << "●" << s.reset << "  " << title
        << std::string(width < 18 ? 20 - width : 2, ' ') << color << value << s.reset << '\n';
}

inline void runtime_indicators(std::ostream& out, const Style& s, const std::string& runtime,
                               bool active) {
    const auto txt = [&](auto ru, auto en) { return s.label(ru, en); };
    const bool running = runtime == "running";
    const bool busy = runtime == "starting" || runtime == "applying" || runtime == "shutting_down";
    indicator(out, s, running ? s.success : busy ? s.warning : s.error, txt("Сервис", "Service"),
        running ? txt("работает", "running") : runtime == "starting" ? txt("запускается", "starting") :
        runtime == "applying" ? txt("применяет настройки", "applying") :
        runtime == "shutting_down" ? txt("останавливается", "stopping") :
        runtime == "stopped" ? txt("остановлен", "stopped") : txt("ошибка", "error"));
    indicator(out, s, active ? s.success : s.warning, txt("Маршрутизация", "Routing"),
              active ? txt("включена", "active") : txt("выключена", "inactive"));
}

inline void help(std::ostream& out, const Style& s, const char* program,
                 const char* version, const char* config, const Channels& channels = {}) {
    banner(out, s, version, channels);
    out << "\n  " << program << s.label(" [параметры] <команда>\n", " [options] <command>\n");
    const auto item = [&](const char* command, const char* ru, const char* en) {
        const auto width = std::strlen(command);
        out << "  " << s.bold << command << s.reset;
        if (width > 26) out << "\n    ";
        else for (auto i = width; i < 28; ++i) out << ' ';
        out << s.label(ru, en) << '\n';
    };
    s.section(out, "Быстрый доступ", "Quick access");
    item("keen-pbr", "Открыть меню в терминале", "Open the terminal menu");
    item("status", "Сервис и маршрутизация", "Service and routing status");
    item("doctor", "Отчёт без секретов (JSON)", "Redacted report (JSON)");
#ifdef WITH_API
    item("web-password --help", "Способы входа и восстановление", "Panel access and recovery");
#endif
    s.section(out, "Проверка маршрута", "Route checks");
    item("test-routing <ip-or-domain>", "Правило и фактический путь", "Rule and observed path");
    item("  --source <device-ip>", "Для конкретного устройства", "Match a device");
    item("  --probe <https-url> <ipv4|ipv6> <policy|direct|outbound:TAG>",
         "Вместо --source: HTTPS HEAD с роутера", "Instead of --source: HTTPS HEAD from router");
    item("scan-tunnel-candidates <outbound>", "Что исправит туннель", "Check tunnel candidates");
    out << "  " << s.accent << s.label("Пример", "Example") << s.reset
        << ": keen-pbr test-routing example.com --source 192.168.1.20\n";
    s.section(out, "Обслуживание", "Maintenance");
    item("download [--reload]", "Списки: скачать [и применить]", "Download [and apply] lists");
    item("service", "Запуск на переднем плане", "Run in the foreground");
    item("generate-resolver-config <res>", "Вывести конфигурацию DNS", "Print DNS configuration");
    out << "    dnsmasq / dnsmasq-ipset / dnsmasq-nftset\n";
    item("resolver-config-hash", "Хеш привязки доменов", "Domain mapping hash");
    item("fetch-update <https-url> <file>", "Скачать обновление", "Download an update");
    item("recover-persistent-state", "Восстановить прерванную запись", "Recover interrupted changes");
    s.section(out, "Параметры запуска", "Options");
    item("--config <path>", "Конфигурация", "Configuration");
    out << "    " << config << '\n';
    item("--log-level <level>", "error, warn, info, verbose, debug", "error, warn, info, verbose, debug");
    item("--log-file <path>", "Журнал", "Log file");
    item("--pid-file <path>", "PID сервиса", "Service PID file");
    item("--no-api", "Отключить REST API", "Disable REST API");
    item("--use-raw-prerouting", "raw PREROUTING для IPv4", "IPv4 raw PREROUTING");
    item("--use-raw6-prerouting", "raw PREROUTING для IPv6", "IPv6 raw PREROUTING");
    item("--disable-udp-call-affinity-ipset", "Без привязки звонков WhatsApp", "Disable WhatsApp call affinity");
    item("--version / --help", "Версия / справка", "Version / help");
}

} // namespace keen_pbr3::terminal
