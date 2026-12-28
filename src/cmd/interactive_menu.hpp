#pragma once

#include "doctor.hpp"
#include "terminal.hpp"
#include <istream>

namespace keen_pbr3::terminal {

inline bool interactive(int argc) {
    return argc == 1 && ::isatty(STDIN_FILENO) && ::isatty(STDOUT_FILENO) &&
           ::isatty(STDERR_FILENO) && ::tcgetpgrp(STDIN_FILENO) == ::getpgrp();
}

inline void health(std::ostream& out, const Style& s, const doctor::Report& report) {
    const auto& d = report.data;
    const auto txt = [&](auto ru, auto en) { return s.label(ru, en); };
    if (d.at("diagnosis") == "unavailable") {
        indicator(out, s, s.warning, txt("Сервис", "Service"), txt("нет ответа", "no response"));
        out << txt("     Проверьте запуск сервиса и права доступа.\n",
                   "     Check the service and your access to it.\n");
        return;
    }
    const auto runtime = d.value("runtime", "");
    runtime_indicators(out, s, runtime, d.at("active"));
    const bool fw = d.at("chain") && d.at("prerouting");
    indicator(out, s, fw ? s.success : s.error, txt("Цепочка файрвола", "Firewall chain"),
              fw ? d.at("backend").get_ref<const std::string&>().c_str() : txt("не найдена", "missing"));
    const bool ok = report.exit_code == 0;
    indicator(out, s, ok ? s.success : s.warning, txt("Проверка правил", "Rule checks"),
              ok ? txt("без ошибок", "passed") :
              report.exit_code == 2 ? txt("не завершена","incomplete") : txt("нужна проверка","check details"));
}

enum class Action { status, route, access, password, help };

template<class Check, class Invoke>
int menu(std::istream& in, std::ostream& out, const Style& s, const char* version,
         const Channels& channels, Check check, Invoke invoke) {
    const auto txt = [&](auto ru, auto en) { return s.label(ru, en); };
    const auto read = [&](const char* question, std::string& value) {
        out << '\n' << s.accent << "  › " << s.reset << question << ' ' << std::flush;
        return static_cast<bool>(std::getline(in, value));
    };
    const auto item = [&](int id, const char* ru, const char* en) {
        out << "  " << s.accent << id << s.reset << "  " << txt(ru, en) << '\n';
    };
    for (;;) {
        banner(out, s, version, channels);
        out << '\n';
        health(out, s, check());
        s.section(out, "  Диагностика", "  Diagnostics");
        item(1, "Показать подключения и правила", "View connections and rules");
        item(2, "Проверить маршрут до сайта или IP", "Check a domain or IP route");
        item(3, "Обновить сводку", "Refresh summary");
#ifdef WITH_API
        s.section(out, "  Вход в панель", "  Panel sign-in");
        item(4, "Проверить способы входа", "Check sign-in methods");
        item(5, "Задать или сменить внутренний пароль", "Set or replace internal password");
#endif
        out << '\n';
        item(6, "Справка по командам", "Command reference");
        item(0, "Выйти", "Exit");
        std::string choice, target;
        if (!read(txt("Выберите пункт:", "Choose an option:"), choice) || choice == "0") return 0;
        Action action;
        if (choice == "1") action = Action::status;
        else if (choice == "2") {
            if (!read(txt("Домен или IP без https://:", "Domain or IP without https://:"), target)) return 0;
            if (target.empty()) continue;
            if (target.size() > 253 || target.front() == '-' ||
                target.find_first_of("/\\?#@") != std::string::npos ||
                target.find_first_of(" \t\r") != std::string::npos ||
                target.find('\0') != std::string::npos) {
                out << txt("  Введите только адрес, например example.com.\n",
                           "  Enter only the address, e.g. example.com.\n");
                continue;
            }
            action = Action::route;
        } else if (choice == "3") continue;
#ifdef WITH_API
        else if (choice == "4") action = Action::access;
        else if (choice == "5") {
            out << txt("\n  Пароль даст права администратора панели и завершит открытые сеансы.\n"
                       "  Пароли роутера и Entware не изменятся.\n",
                       "\n  This grants panel admin access and ends open sessions.\n"
                       "  Router and Entware passwords will not change.\n");
            std::string answer;
            if (!read(txt("Задать пароль? [д/Н]", "Set password? [y/N]"), answer)) return 0;
            if (answer != "д" && answer != "Д" && answer != "y" && answer != "Y") continue;
            action = Action::password;
        }
#endif
        else if (choice == "6") action = Action::help;
        else {
            out << txt("  Нужен номер из меню.\n", "  Enter a menu number.\n");
            continue;
        }
        out << '\n' << std::flush;
        invoke(action, target);
        if (!read(txt("Enter — вернуться в меню, 0 — выйти:", "Enter for menu, 0 to exit:"), choice) ||
            choice == "0") return 0;
    }
}

} // namespace keen_pbr3::terminal
