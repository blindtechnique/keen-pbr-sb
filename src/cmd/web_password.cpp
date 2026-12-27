#include "web_password.hpp"
#include "terminal.hpp"

#include "../api/local_password_hash.hpp"
#include "../ipc/control_client.hpp"

#include "../util/display_name.hpp"
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <sys/signalfd.h>
#include <termios.h>
#include <unistd.h>

namespace keen_pbr3 {
namespace {

const char* prompt_text(const char* ru, const char* en) {
    return terminal::Style(STDERR_FILENO).label(ru, en);
}

struct Descriptor {
    int fd;
    ~Descriptor() { if (fd >= 0) ::close(fd); }
};

struct Secret {
    std::string value;
    ~Secret() {
        volatile char* data = value.data();
        for (std::size_t i = 0; i < value.size(); ++i) data[i] = 0;
    }
};

// Single-threaded CLI only. A terminal interrupt must restore echo before
// delivering the pending signal. Do not fall back to echoed stdin or argv.
struct PromptGuard {
    int tty;
    termios original{};
    sigset_t blocked{}, previous{};

    explicit PromptGuard(int fd) : tty(fd) {
        if (::tcgetpgrp(tty) != ::getpgrp() || ::tcgetattr(tty, &original) != 0) {
            throw std::runtime_error(prompt_text("Откройте терминал и выполните keen-pbr web-password set", "run web-password set in a foreground terminal"));
        }
        ::sigemptyset(&blocked);
        for (int sig : {SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGTSTP, SIGTTOU}) {
            ::sigaddset(&blocked, sig);
        }
        if (::sigprocmask(SIG_BLOCK, &blocked, &previous) != 0) {
            throw std::runtime_error(prompt_text("Не удалось защитить ввод. Пароль не изменён", "cannot protect terminal input"));
        }
        auto hidden = original;
        hidden.c_lflag |= ICANON;
        hidden.c_lflag &= ~(ECHO | ECHONL);
        if (::tcsetattr(tty, TCSAFLUSH, &hidden) != 0) {
            ::sigprocmask(SIG_SETMASK, &previous, nullptr);
            throw std::runtime_error(prompt_text("Не удалось скрыть ввод. Пароль не изменён", "cannot hide terminal input"));
        }
    }

    ~PromptGuard() {
        while (::tcsetattr(tty, TCSAFLUSH, &original) != 0 && errno == EINTR) {}
        ::sigprocmask(SIG_SETMASK, &previous, nullptr);
    }
};

void read_secret(int tty, int interrupts, const char* prompt, Secret& secret) {
    std::cerr << prompt << std::flush;
    pollfd fds[] = {{tty, POLLIN, 0}, {interrupts, POLLIN, 0}};
    int ready;
    do {
        ready = ::poll(fds, 2, -1);
    } while (ready < 0 && errno == EINTR);
    if (ready <= 0 || fds[1].revents || !(fds[0].revents & POLLIN)) {
        throw std::runtime_error(prompt_text("Ввод пароля отменён", "password entry cancelled"));
    }
    // Canonical input delivers one complete line. Reject EOF, NUL and
    // overlong/truncated lines instead of accepting an unintended prefix.
    secret.value.resize(258);
    const auto size = ::read(tty, secret.value.data(), secret.value.size());
    std::cerr << '\n';
    if (size <= 0 || size > 257 || secret.value[size - 1] != '\n' ||
        secret.value.find('\0') < static_cast<std::size_t>(size)) {
        throw std::runtime_error(prompt_text("Некорректный пароль. Введите не более 256 байт", "incomplete or invalid password (maximum 256 bytes)"));
    }
    secret.value.resize(static_cast<std::size_t>(size - 1));
}

std::string prompt_hash() {
    Secret first, repeated;
    {
        Descriptor tty{::open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY)};
        PromptGuard guard(tty.fd);
        Descriptor interrupts{::signalfd(-1, &guard.blocked, SFD_CLOEXEC)};
        if (interrupts.fd < 0) throw std::runtime_error(prompt_text("Не удалось защитить ввод пароля", "cannot protect password prompt"));
        read_secret(tty.fd, interrupts.fd,
                    prompt_text("Новый пароль панели (от 12 символов): ", "New keen-pbr web password (at least 12 characters): "), first);
        read_secret(tty.fd, interrupts.fd, prompt_text("Повторите пароль: ", "Repeat password: "), repeated);
    }
    if (first.value != repeated.value) throw std::runtime_error(prompt_text("Пароли не совпадают. Повторите ввод", "passwords do not match"));
    const auto summary = display_name::summarize_utf8(first.value);
    if (!summary || summary->code_points < 12 || !summary->has_non_whitespace ||
        summary->has_ascii_control) {
        throw std::runtime_error(prompt_text("Введите от 12 символов, не только пробелы", "use at least 12 characters, not just spaces"));
    }
    const auto salt = random_auth_hex();
    if (!salt) throw std::runtime_error(prompt_text("Не удалось получить случайные данные. Пароль не изменён", "secure randomness unavailable"));
    auto hash = encode_local_password_hash(
        first.value, *salt, kLocalPasswordHashIterations);
    if (hash.empty()) throw std::runtime_error(prompt_text("Не удалось подготовить пароль. Изменения не внесены", "cannot derive password key"));
    return hash;
}

} // namespace

int run_web_password_command(const std::string& socket_path,
                             const std::string& action) {
    if (::geteuid() != 0) throw std::runtime_error(prompt_text("Запустите web-password от имени root", "web-password requires root"));
    nlohmann::json request{{"protocol_version", ipc::kControlProtocolVersion},
                           {"request_id", "cli-web-password"},
                           {"operation", "web-password"}, {"action", action}};
    if (action == "set") request["hash"] = prompt_hash();
    const auto response = ipc::request_control(socket_path, request, 5000, 15000);
    if (!response.value("ok", false)) {
        std::cerr << prompt_text("Не удалось проверить или изменить вход: ", "web-password: ") << response.at("error").value("message", "failed") << '\n';
        return 1;
    }
    const auto& result = response.at("result");
    const bool enabled = result.at("enabled").get<bool>();
    const terminal::Style s(STDOUT_FILENO);
    if (s.tty) {
        const auto method = [&](const char* title, bool on) {
            terminal::indicator(std::cout, s, on ? s.success : s.warning, title,
                                on ? s.label("включён", "enabled") : s.label("выключен", "disabled"));
        };
        method(s.label("Пароль keen-pbr", "Internal password"), enabled);
        method(s.label("Вход root Entware", "Entware root login"), result.value("entware", false));
        if (action == "set")
            std::cout << s.label("Сеансы завершены. Обновите страницу и выберите пароль keen-pbr.\n",
                                 "Sessions closed. Reload the page and select the keen-pbr password.\n");
    } else {
        std::cout << "Internal keen-pbr web login: " << (enabled ? "enabled" : "disabled") << '\n';
        std::cout << "Entware root web login: "
                  << (result.value("entware", false) ? "enabled" : "disabled") << '\n';
        if (action == "set") {
            std::cout << "Reload the login page and choose the keen-pbr password. "
                         "Previous sessions have been closed.\n";
        }
    }
    if (!result.at("durable").get<bool>()) {
        std::cerr << prompt_text("Изменение действует, но может не сохраниться после перезапуска.\n", "Change is active, but persistence after reboot is uncertain.\n");
        return 1;
    }
    return 0;
}

} // namespace keen_pbr3
