#include <cstdlib>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <csignal>
#include <cerrno>
#include <unistd.h>

#include <cpptrace/utils.hpp>
#include <keen-pbr/version.hpp>

#include "cmd/recover_persistent_state.hpp"
#include "cmd/status.hpp"
#include "cmd/terminal.hpp"
#include "cmd/interactive_menu.hpp"
#ifdef WITH_API
#include "api/update_version.hpp"
#endif
#include "cmd/doctor.hpp"
#include "cmd/scan_tunnel_candidates.hpp"
#include "cmd/test_routing.hpp"
#include "crash/crash_diagnostics.hpp"
#include "log/file_sink.hpp"
#ifdef WITH_API
#include "api/handler_logs.hpp"
#include "cmd/web_password.hpp"
#endif
#include "config/config.hpp"
#include "daemon/daemon.hpp"
#include "log/logger.hpp"
#include "http/curl_runtime.hpp"
#include "update/download_transport.hpp"
#include "ipc/control_client.hpp"
#include "ipc/resolver_fallback.hpp"
#include "util/daemon_signals.hpp"

#ifndef KEEN_PBR_DEFAULT_CONFIG_PATH
#define KEEN_PBR_DEFAULT_CONFIG_PATH "/etc/keen-pbr/config.json"
#endif
#ifndef KEEN_PBR_CONTROL_SOCKET
#define KEEN_PBR_CONTROL_SOCKET "/run/keen-pbr/control.sock"
#endif
#ifndef KEEN_PBR_RESOLVER_FALLBACK_CONFIG
#define KEEN_PBR_RESOLVER_FALLBACK_CONFIG \
    "/etc/keen-pbr/dnsmasq-fallback.conf"
#endif

namespace {

constexpr auto kListRefreshStatusPollInterval =
    std::chrono::milliseconds{250};

bool list_refresh_task_is_terminal(std::string_view state) {
    return state == "succeeded" || state == "failed" ||
           state == "cancelled";
}

nlohmann::json wait_for_list_refresh_task(
    nlohmann::json response) {
    const auto result = response.value(
        "result", nlohmann::json::object());
    const auto task_id = result.value("task_id", "");
    if (!response.value("ok", false) || task_id.empty()) {
        // Backward compatibility with daemons which still return the final
        // download result from the initial request.
        return response;
    }

    std::uint64_t poll_sequence = 0;
    std::string state = result.value("state", "queued");
    while (!list_refresh_task_is_terminal(state)) {
        std::this_thread::sleep_for(kListRefreshStatusPollInterval);
        response = keen_pbr3::ipc::request_control(
            KEEN_PBR_CONTROL_SOCKET,
            {{"protocol_version",
              keen_pbr3::ipc::kControlProtocolVersion},
             {"request_id",
              "cli-download-status-" +
                  std::to_string(++poll_sequence)},
             {"operation", "download-status"},
             {"task_id", task_id}});
        if (!response.value("ok", false)) {
            return response;
        }
        state = response.value(
            "result", nlohmann::json::object())
                    .value("state", "failed");
    }
    return response;
}

bool list_refresh_response_succeeded(
    const nlohmann::json& response) {
    if (!response.value("ok", false)) return false;
    const auto result = response.value(
        "result", nlohmann::json::object());
    const auto state = result.value("state", "");
    if (state.empty()) {
        return true;
    }
    return state == "succeeded" &&
           result.value("failed_lists",
                        std::vector<std::string>{})
               .empty();
}

struct CliOptions {
    std::string config_path{KEEN_PBR_DEFAULT_CONFIG_PATH};
    std::string log_level{"info"};
    std::string log_file{KEEN_PBR_DEFAULT_LOG_FILE};
    std::string pid_file_override;
    bool no_api{false};
    bool use_raw_prerouting{false};
    bool use_raw6_prerouting{false};
    bool udp_call_affinity_ipset_available{true};
    bool has_pid_file_override{false};
    bool has_config_path_override{false};
    bool run_service{false};
    bool generate_resolver_config{false};
    std::string resolver_type;
    bool download_lists{false};
    bool download_reload{false};
    bool resolver_config_hash{false};
    bool run_status{false};
    bool run_doctor{false};
#ifdef WITH_API
    std::string web_password_action;
#endif
    bool run_scan_tunnel_candidates{false};
    std::string scan_tunnel_outbound;
    bool run_test_routing{false};
    std::string test_routing_target;
    nlohmann::json route_detail = nlohmann::json::object();
    bool recover_persistent_state{false};
    bool fetch_update{false};
    std::string update_url;
    std::string update_output;
    bool recovery_incompatible_option{false};
    bool show_help{false};
    bool show_version{false};

    // Every command flag has to be named here or the binary prints its usage
    // and exits instead of running the command it just parsed. That failure
    // looks exactly like a typo at the prompt, so it survives a green suite,
    // a passing build and an install, and shows itself only when somebody
    // tries the new command on a router - which is where it was found.
    //
    // Kept next to the flags rather than beside the check for that reason: it
    // is the declaration that has to be updated, and this is where a new one
    // gets added.
    bool any_command_selected() const {
#ifdef WITH_API
        if (!web_password_action.empty()) return true;
#endif
        return download_lists || generate_resolver_config ||
               resolver_config_hash || run_service || run_status || run_doctor ||
               run_test_routing || run_scan_tunnel_candidates ||
               recover_persistent_state || fetch_update;
    }
};

keen_pbr3::terminal::Channels cli_channels() {
    keen_pbr3::terminal::Channels result;
#ifdef WITH_API
    try {
        result.installed = keen_pbr3::read_update_channel("/opt/usr/lib/keen-pbr/update-channel").value_or("");
        result.selected = keen_pbr3::read_update_channel("/opt/etc/keen-pbr/update-channel").value_or("");
    } catch (const std::exception&) {
        // A missing package marker must not prevent use of the CLI.
    }
#endif
    return result;
}

void print_usage(const char* argv0) {
    const keen_pbr3::terminal::Style style(STDERR_FILENO);
    if (style.tty) {
        keen_pbr3::terminal::help(std::cerr, style, argv0, KEEN_PBR3_VERSION_FULL_STRING,
                                  KEEN_PBR_DEFAULT_CONFIG_PATH, cli_channels());
        return;
    }
    std::cerr << "Usage: " << argv0 << " [options] <command>\n"
              << "\n"
              << "Options:\n"
              << "  --config <path>    Path to JSON config file (default: " << KEEN_PBR_DEFAULT_CONFIG_PATH << ")\n"
              << "  --log-level <lvl>  Log level: error, warn, info, verbose, debug (default: info)\n"
              << "  --log-file <path>  Write the log to a file as well (empty value disables)\n"
              << "  --pid-file <path>  Override daemon.pid_file when running the service command\n"
              << "  --no-api           Disable REST API at runtime\n"
              << "  --use-raw-prerouting  Use raw PREROUTING for IPv4 forwarded traffic (iptables only)\n"
              << "  --use-raw6-prerouting Use raw PREROUTING for IPv6 forwarded traffic (iptables only)\n"
              << "  --disable-udp-call-affinity-ipset  Disable the optional iptables WhatsApp call overlay\n"
              << "  --version          Show version and exit\n"
              << "  --help             Show this help and exit\n"
              << "\n"
              << "Commands:\n"
              << "  fetch-update <https-url> <file>    Download an update through the selected VPN/group\n"
              << "  service                            Start the routing service (foreground)\n"
              << "  status                             Show routing/firewall status and exit\n"
              << "  doctor                             Print a redacted routing health report (JSON)\n"
#ifdef WITH_API
              << "  web-password <action>              Manage optional panel sign-in methods\n"
              << "                                     Run web-password --help for setup and recovery\n"
#endif
              << "  download                           Download all configured lists to cache and exit\n"
              << "    --reload                         Apply changed lists through the running daemon\n"
              << "  generate-resolver-config <res>     Print generated resolver config to stdout and exit\n"
              << "                                     Resolvers: dnsmasq (auto), dnsmasq-ipset, dnsmasq-nftset\n"
              << "  resolver-config-hash               Print MD5 hash of domain-to-ipset mapping and exit\n"
              << "  recover-persistent-state           Recover an interrupted persistent transaction and exit\n"
              << "  test-routing <ip-or-domain>        Test expected vs actual routing for an IP or domain\n"
              << "    --source <device-ip>              Match this device and its observed connections\n"
              << "    --probe <https-url> <ipv4|ipv6> <policy|direct|outbound:TAG>   One HEAD from router instead\n"
              << "  scan-tunnel-candidates <outbound>  Probe what nfqws2 failed on; report what this tunnel would fix\n";
}

CliOptions parse_args(int argc, char* argv[]) {
    const keen_pbr3::terminal::Style s(STDERR_FILENO);
    CliOptions opts;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--config") == 0) {
            if (i + 1 >= argc) {
                std::cerr << s.label("Укажите значение для --config.\n", "Error: --config requires an argument\n");
                std::exit(1);
            }
            opts.config_path = argv[++i];
            opts.has_config_path_override = true;
        } else if (std::strcmp(argv[i], "--log-level") == 0) {
            if (i + 1 >= argc) {
                std::cerr << s.label("Укажите значение для --log-level.\n", "Error: --log-level requires an argument\n");
                std::exit(1);
            }
            opts.log_level = argv[++i];
            opts.recovery_incompatible_option = true;
        } else if (std::strcmp(argv[i], "--log-file") == 0) {
            if (i + 1 >= argc) {
                std::cerr << s.label("Укажите значение для --log-file.\n", "Error: --log-file requires an argument\n");
                std::exit(1);
            }
            opts.log_file = argv[++i];
            opts.recovery_incompatible_option = true;
        } else if (std::strcmp(argv[i], "--pid-file") == 0) {
            if (i + 1 >= argc) {
                std::cerr << s.label("Укажите значение для --pid-file.\n", "Error: --pid-file requires an argument\n");
                std::exit(1);
            }
            opts.pid_file_override = argv[++i];
            opts.has_pid_file_override = true;
            opts.recovery_incompatible_option = true;
        } else if (std::strcmp(argv[i], "--no-api") == 0) {
            opts.no_api = true;
            opts.recovery_incompatible_option = true;
        } else if (std::strcmp(argv[i], "--use-raw-prerouting") == 0) {
            opts.use_raw_prerouting = true;
            opts.recovery_incompatible_option = true;
        } else if (std::strcmp(argv[i], "--use-raw6-prerouting") == 0) {
            opts.use_raw6_prerouting = true;
            opts.recovery_incompatible_option = true;
        } else if (std::strcmp(
                       argv[i],
                       "--disable-udp-call-affinity-ipset") == 0) {
            opts.udp_call_affinity_ipset_available = false;
            opts.recovery_incompatible_option = true;
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            opts.show_help = true;
        } else if (std::strcmp(argv[i], "--version") == 0 || std::strcmp(argv[i], "-v") == 0) {
            opts.show_version = true;
        } else if (std::strcmp(argv[i], "fetch-update") == 0) {
            if (i + 2 >= argc || opts.fetch_update)
                throw std::invalid_argument(s.label("Для fetch-update укажите ссылку HTTPS и имя файла", "fetch-update requires one HTTPS URL and output file"));
            opts.fetch_update = true;
            opts.update_url = argv[++i];
            opts.update_output = argv[++i];
        } else if (std::strcmp(argv[i], "service") == 0) {
            opts.run_service = true;
        } else if (std::strcmp(argv[i], "status") == 0) {
            opts.run_status = true;
        } else if (std::strcmp(argv[i], "doctor") == 0) {
            if (argc != 2) throw std::invalid_argument(s.label("Формат: keen-pbr doctor", "usage: keen-pbr doctor"));
            opts.run_doctor = true;
#ifdef WITH_API
        } else if (std::strcmp(argv[i], "web-password") == 0) {
            if (i == 1 && argc == 3 &&
                (std::strcmp(argv[2], "--help") == 0 || std::strcmp(argv[2], "-h") == 0)) {
                opts.web_password_action = "help";
                return opts;
            }
            if (i != 1 || argc != 3 ||
                (std::strcmp(argv[2], "set") != 0 &&
                 std::strcmp(argv[2], "remove") != 0 &&
                 std::strcmp(argv[2], "entware-on") != 0 &&
                 std::strcmp(argv[2], "entware-off") != 0 &&
                 std::strcmp(argv[2], "status") != 0)) {
                throw std::invalid_argument(s.label("Формат: keen-pbr web-password set|status|remove|entware-on|entware-off", "usage: keen-pbr web-password set|status|remove|entware-on|entware-off"));
            }
            opts.web_password_action = argv[++i];
#endif
        } else if (std::strcmp(argv[i], "generate-resolver-config") == 0) {
            if (i + 1 >= argc) {
                std::cerr << s.label("Укажите тип резолвера, например dnsmasq.\n", "Error: generate-resolver-config requires a resolver argument\n");
                print_usage(argv[0]);
                std::exit(1);
            }
            opts.resolver_type = argv[++i];
            opts.generate_resolver_config = true;
        } else if (std::strcmp(argv[i], "download") == 0) {
            opts.download_lists = true;
        } else if (std::strcmp(argv[i], "--reload") == 0) {
            opts.download_reload = true;
            opts.recovery_incompatible_option = true;
        } else if (std::strcmp(argv[i], "resolver-config-hash") == 0) {
            opts.resolver_config_hash = true;
        } else if (std::strcmp(argv[i], "recover-persistent-state") == 0) {
            opts.recover_persistent_state = true;
        } else if (std::strcmp(argv[i], "scan-tunnel-candidates") == 0) {
            if (i + 1 >= argc) {
                std::cerr << s.label("Укажите тег туннеля.\n", "Error: scan-tunnel-candidates requires an outbound tag\n");
                print_usage(argv[0]);
                std::exit(1);
            }
            opts.scan_tunnel_outbound = argv[++i];
            opts.run_scan_tunnel_candidates = true;
        } else if (std::strcmp(argv[i], "test-routing") == 0) {
            if (i + 1 >= argc) {
                std::cerr << s.label("Укажите домен или IP для проверки маршрута.\n", "Error: test-routing requires an IP address or domain argument\n");
                print_usage(argv[0]);
                std::exit(1);
            }
            opts.test_routing_target = argv[++i];
            opts.run_test_routing = true;
        } else if (opts.run_test_routing && opts.route_detail.empty() &&
                   std::strcmp(argv[i], "--source") == 0 && i + 1 < argc) {
            opts.route_detail["source_ip"] = argv[++i];
        } else if (opts.run_test_routing && opts.route_detail.empty() &&
                   std::strcmp(argv[i], "--probe") == 0 && i + 3 < argc) {
            const std::string url = argv[++i];
            const std::string family = argv[++i];
            const std::string path = argv[++i];
            const bool named = path.rfind("outbound:", 0) == 0;
            opts.route_detail["http_probe"] = {
                {"url", url}, {"family", family}, {"path", named ? "outbound" : path},
                {"outbound", named ? path.substr(9) : ""}};
        } else {
            std::cerr << s.label("Неизвестный параметр: ", "Unknown option: ") << argv[i] << "\n";
            print_usage(argv[0]);
            std::exit(1);
        }
    }
    return opts;
}

std::string read_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        throw std::runtime_error(keen_pbr3::terminal::Style(STDERR_FILENO).label("Не удалось открыть конфигурацию: ", "Cannot open config file: ") + path);
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

void set_signal_action(int signum, void (*handler)(int)) {
    struct sigaction action {};
    action.sa_handler = handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    if (sigaction(signum, &action, nullptr) != 0) {
        throw std::runtime_error("sigaction failed: " + std::string(std::strerror(errno)));
    }
}

std::string resolver_fallback_reason(const std::string& error) {
    static constexpr std::string_view known[] = {
        "runtime_starting",
        "runtime_stopped",
        "runtime_broken",
        "runtime_shutting_down",
        "stream_start_timeout",
        "daemon_error",
        "protocol_error",
        "socket_unavailable",
        "active_list_cache_mismatch",
        "list_cache_missing",
    };
    for (const auto reason : known) {
        if (error == reason) return std::string(reason);
    }
    if (error.find("unavailable") != std::string::npos) {
        return "socket_unavailable";
    }
    if (error.find("timeout") != std::string::npos) {
        return "connect_timeout";
    }
    return "protocol_error";
}

} // anonymous namespace

static keen_pbr3::doctor::Report check_service(int timeout) {
    try {
        const nlohmann::json request{
            {"protocol_version", keen_pbr3::ipc::kControlProtocolVersion},
            {"request_id", "cli-doctor"}, {"operation", "status"},
            {"reload", false}, {"target", ""}};
        return keen_pbr3::doctor::summarize(
            keen_pbr3::ipc::request_control(KEEN_PBR_CONTROL_SOCKET, request, 5000, timeout),
            KEEN_PBR3_VERSION_IDENTITY_STRING);
    } catch (const std::exception&) {
        return keen_pbr3::doctor::unavailable(KEEN_PBR3_VERSION_IDENTITY_STRING);
    }
}

static int run_command(const CliOptions& opts, const char* program);

int main(int argc, char* argv[]) {
    try {
        set_signal_action(SIGPIPE, SIG_IGN);
        sigset_t startup_firewall_refresh_mask =
            keen_pbr3::firewall_refresh_signal_mask();
        keen_pbr3::set_signal_mask_for_current_thread(
            SIG_BLOCK, startup_firewall_refresh_mask);
        keen_pbr3::crash_diagnostics::warm_up();
        keen_pbr3::crash_diagnostics::install_fatal_signal_handlers();
        cpptrace::register_terminate_handler();

        CliOptions opts = parse_args(argc, argv);
        if (!opts.run_service) {
            set_signal_action(SIGUSR1, SIG_IGN);
            set_signal_action(SIGUSR2, SIG_IGN);
            keen_pbr3::set_signal_mask_for_current_thread(
                SIG_UNBLOCK, startup_firewall_refresh_mask);
        }

        using namespace keen_pbr3::terminal;
        if (interactive(argc)) {
            return menu(std::cin, std::cout, Style(STDOUT_FILENO), KEEN_PBR3_VERSION_FULL_STRING,
                        cli_channels(), [] { return check_service(3000); },
                        [&](Action action, const std::string& target) {
                CliOptions selected;
                switch (action) {
                    case Action::status: selected.run_status = true; break;
                    case Action::route:
                        selected.run_test_routing = true;
                        selected.test_routing_target = target;
                        break;
                    case Action::help: selected.show_help = true; break;
#ifdef WITH_API
                    case Action::access: selected.web_password_action = "status"; break;
                    case Action::password: selected.web_password_action = "set"; break;
#else
                    default: return;
#endif
                }
                run_command(selected, argv[0]);
            });
        }
        return run_command(opts, argv[0]);
    } catch (const std::exception& e) {
        const keen_pbr3::terminal::Style s(STDERR_FILENO);
        std::cerr << s.error << s.label("Ошибка: ", "Error: ") << s.reset << e.what() << '\n';
        return 1;
    }
}

static int run_command(const CliOptions& opts, const char* program) {
    try {
        const keen_pbr3::terminal::Style screen(STDOUT_FILENO), err(STDERR_FILENO);
        if (screen.tty && (opts.run_status || opts.run_test_routing || opts.run_scan_tunnel_candidates
#ifdef WITH_API
                           || !opts.web_password_action.empty()
#endif
                           )) {
            keen_pbr3::terminal::banner(std::cout, screen, KEEN_PBR3_VERSION_FULL_STRING, cli_channels());
            std::cout << '\n' << std::flush;
        }
        if (opts.run_doctor) {
            const auto report = check_service(-1);
            std::cout << report.data.dump(2) << '\n';
            return report.exit_code;
        }

        if (opts.show_version) {
            std::cout << "keen-pbr " << KEEN_PBR3_VERSION_IDENTITY_STRING
                      << '\n';
            return 0;
        }

        if (opts.show_help) {
            print_usage(program);
            return 0;
        }

#ifdef WITH_API
        if (opts.web_password_action == "help") {
            if (screen.russian) {
                std::cout
                    << "  keen-pbr web-password <команда>\n\n"
                    << "  status       Проверить доступные способы входа\n"
                    << "  set          Задать или сменить внутренний пароль панели\n"
                    << "  remove       Отключить только внутренний пароль\n"
                    << "  entware-on   Разрешить вход под root Entware\n"
                    << "  entware-off  Запретить вход под root Entware (по умолчанию)\n\n"
                    << "Запускайте от root при работающем сервисе и включённом входе Keenetic.\n"
                    << "Для Entware используйте доверенную сеть и смените стандартный пароль.\n"
                    << "Введите новый пароль дважды: от 12 символов, не более 256 байт.\n"
                    << "Ввод скрыт. Пароли роутера и Entware не изменятся.\n"
                    << "Смена пароля завершит сеансы панели. Обновите страницу входа и выберите\n"
                    << "пароль keen-pbr. Он даёт права администратора и сохраняется при перезапуске.\n";
                return 0;
            }
            std::cout
                << "Usage: keen-pbr web-password set|status|remove|entware-on|entware-off\n"
                << "  entware-on, entware-off: allow or revoke Entware root login.\n"
                << "  Off by default. Use a private, trusted network and a non-default password.\n"
                << "Run as root with the service running and Keenetic sign-in enabled.\n"
                << "  set     Create or replace the panel password. Enter it twice at the\n"
                << "          hidden prompt (at least 12 characters, at most 256 bytes).\n"
                << "  status  Check whether the extra sign-in method is enabled.\n"
                << "  remove  Disable only the internal password.\n"
                << "Reload the login page, choose keen-pbr password and enter it without\n"
                << "a username. It grants panel admin access and survives restarts.\n"
                << "Changing it signs users out. Router and Entware passwords stay unchanged.\n";
            return 0;
        }
        if (!opts.web_password_action.empty()) {
            return keen_pbr3::run_web_password_command(
                KEEN_PBR_CONTROL_SOCKET, opts.web_password_action);
        }
#endif
        if (opts.fetch_update) {
            keen_pbr3::CurlRuntime curl_runtime;
            if (opts.run_service || opts.run_status || opts.download_lists ||
                opts.generate_resolver_config || opts.resolver_config_hash ||
                opts.run_test_routing || opts.run_scan_tunnel_candidates ||
                opts.recover_persistent_state || opts.recovery_incompatible_option ||
                opts.has_config_path_override)
                throw std::invalid_argument(err.label("Запустите fetch-update без других команд и параметров сервиса", "fetch-update does not accept another command or service options"));
            const auto binding = keen_pbr3::request_update_download_binding(
                keen_pbr3::selected_update_download_outbound());
            keen_pbr3::download_update_to_file(opts.update_url, opts.update_output,
                binding, *keen_pbr3::default_http_transport());
            return 0;
        }

        if (opts.recover_persistent_state) {
            const bool combined_command =
                opts.run_service || opts.run_status ||
                opts.download_lists ||
                opts.generate_resolver_config ||
                opts.resolver_config_hash ||
                opts.run_test_routing;
            if (combined_command ||
                opts.recovery_incompatible_option ||
                opts.has_config_path_override) {
                std::cerr
                    << err.label("Запустите recover-persistent-state отдельно, без --config.\n",
                                 "recover-persistent-state: this offline command does not accept another command or --config\n");
                return static_cast<int>(
                    keen_pbr3::RecoverPersistentStateExitCode::blocked);
            }
            // This dispatch deliberately precedes logger/file-sink setup and
            // any read or parse of the working configuration.
            return keen_pbr3::run_recover_persistent_state_command();
        }

        if (!opts.any_command_selected()) {
            print_usage(program);
            return 0;
        }

        // Initialize logger
        auto& logger = keen_pbr3::Logger::instance();
        logger.set_level(keen_pbr3::parse_log_level(opts.log_level));

        if (opts.generate_resolver_config) {
            if (opts.config_path != KEEN_PBR_DEFAULT_CONFIG_PATH) {
                throw std::runtime_error(
                    err.label("--config доступен только для service", "--config is only supported with the service command"));
            }
            if (opts.resolver_type != "dnsmasq" &&
                opts.resolver_type != "dnsmasq-ipset" &&
                opts.resolver_type != "dnsmasq-nftset") {
                throw std::runtime_error(
                    err.label("Неизвестный тип резолвера: ", "Unknown resolver type: ") + opts.resolver_type);
            }
            if (opts.resolver_type != "dnsmasq") {
                std::cerr
                    << err.label("Внимание: ", "Warning: ") << opts.resolver_type
                    << err.label(" устарел. Укажите dnsmasq для автоматического выбора.\n",
                                 " is deprecated; use dnsmasq to select the active daemon backend\n");
            }
            try {
                nlohmann::json request{
                    {"protocol_version",
                     keen_pbr3::ipc::kControlProtocolVersion},
                    {"request_id", "cli-generate-resolver-config"},
                    {"operation", "generate-resolver-config"},
                    {"resolver", opts.resolver_type},
                };
                if (const char* attempt_id =
                        std::getenv("KEEN_PBR_RESOLVER_ATTEMPT_ID");
                    attempt_id != nullptr &&
                    keen_pbr3::is_valid_resolver_attempt_id(attempt_id)) {
                    request["resolver_attempt_id"] = attempt_id;
                }
                keen_pbr3::ipc::stream_control(
                    KEEN_PBR_CONTROL_SOCKET,
                    request,
                    std::cout,
                    15000);
                return 0;
            } catch (const keen_pbr3::ipc::ControlStreamError& error) {
                if (!error.active_bytes_streamed() &&
                    keen_pbr3::ipc::emit_resolver_fallback(
                        std::cout,
                        KEEN_PBR_RESOLVER_FALLBACK_CONFIG,
                        resolver_fallback_reason(error.what()),
                        static_cast<std::int64_t>(std::time(nullptr)))) {
                    return 0;
                }
                throw;
            }
        }

        if (opts.run_status || opts.resolver_config_hash ||
            opts.download_lists || opts.run_test_routing) {
            if (opts.config_path != KEEN_PBR_DEFAULT_CONFIG_PATH) {
                throw std::runtime_error(
                    err.label("--config доступен только для service", "--config is only supported with the service command"));
            }
            const std::string operation =
                opts.run_status
                    ? "status"
                    : (opts.resolver_config_hash
                           ? "resolver-config-hash"
                           : (opts.download_lists
                                  ? "download"
                                  : "test-routing"));
            nlohmann::json request =
                {{"protocol_version",
                  keen_pbr3::ipc::kControlProtocolVersion},
                 {"request_id", "cli-" + operation},
                 {"operation", operation},
                 {"reload", opts.download_reload},
                 {"target", opts.test_routing_target}};
            if (operation == "test-routing") request.update(opts.route_detail);
            if (opts.download_lists) {
                // Protocol v1 keeps the legacy terminal response unless the
                // caller explicitly advertises support for task polling.
                request["task_response"] = true;
            }
            auto response = keen_pbr3::ipc::request_control(
                KEEN_PBR_CONTROL_SOCKET,
                request,
                5000,
                opts.run_test_routing
                    ? static_cast<int>(
                          std::chrono::duration_cast<
                              std::chrono::milliseconds>(
                              keen_pbr3::kRoutingTestClientResponseTimeout)
                              .count())
                    : -1);
            if (opts.download_lists) {
                response = wait_for_list_refresh_task(
                    std::move(response));
            }
            if (opts.run_status) {
                if (response.value("ok", false)) {
                    return keen_pbr3::run_status_command(response);
                }
                const auto& error =
                    response.value("error", nlohmann::json::object());
                std::cerr
                    << err.label("Не удалось получить состояние: ", "keen-pbr status: ")
                    << error.value("code", "daemon_error") << ": "
                    << error.value("message", "status request failed")
                    << '\n';
                return 1;
            } else if (opts.resolver_config_hash &&
                       response.value("ok", false)) {
                std::cout
                    << response.at("result").value(
                           "resolver_config_hash", "")
                    << '\n';
            } else if (opts.run_test_routing) {
                if (!response.value("ok", false)) {
                    const auto& error = response.value(
                        "error", nlohmann::json::object());
                    std::cerr
                        << err.label("Не удалось проверить маршрут: ", "keen-pbr test-routing: ")
                        << error.value("code", "daemon_error") << ": "
                        << error.value(
                               "message", "routing test failed")
                        << '\n';
                    return 1;
                }
                return keen_pbr3::run_test_routing_command(response);
            } else {
                std::cout << response.dump() << '\n';
            }
            return opts.download_lists
                       ? (list_refresh_response_succeeded(response) ? 0 : 1)
                       : (response.value("ok", false) ? 0 : 1);
        }

        keen_pbr3::CurlRuntime curl_runtime;

        // Only the long-running service keeps a log file: one-shot commands
        // are run by hand and would just churn the file with noise.
        if (opts.run_service && !opts.log_file.empty()) {
            std::string log_file_error;
            if (keen_pbr3::install_file_log_sink(opts.log_file, &log_file_error)) {
                logger.info("keen-pbr {} starting, log file: {}",
                            KEEN_PBR3_VERSION_IDENTITY_STRING,
                            opts.log_file);
#ifdef WITH_API
                // Preferences stored on the router win over the defaults, but
                // only after the banner above is written: if logging is off we
                // still want a trace that the service came up.
                keen_pbr3::apply_stored_log_settings();
#endif
            } else {
                logger.warn("Log file disabled: {}", log_file_error);
            }
        }

        // Load and parse configuration
        std::string json_str = read_file(opts.config_path);
        keen_pbr3::Config config = keen_pbr3::parse_config(json_str);
        keen_pbr3::validate_config(config);
        // Reads the configuration and probes; it asks the daemon for nothing
        // and changes nothing, so it works whether or not the service is up.
        if (opts.run_scan_tunnel_candidates) {
            keen_pbr3::ScanTunnelCandidatesOptions scan_opts;
            scan_opts.outbound_tag = opts.scan_tunnel_outbound;
            return keen_pbr3::run_scan_tunnel_candidates(config, scan_opts);
        }

        if (opts.run_service && opts.has_pid_file_override) {
            if (!config.daemon.has_value()) {
                config.daemon = keen_pbr3::DaemonConfig{};
            }
            config.daemon->pid_file = opts.pid_file_override;
        }

        // Construct Daemon with all subsystems and run
        if (opts.run_service) {
            logger.info("keen-pbr {} starting...",
                        KEEN_PBR3_VERSION_IDENTITY_STRING);
            keen_pbr3::DaemonOptions daemon_opts;
            daemon_opts.no_api = opts.no_api;
            daemon_opts.use_raw_prerouting = opts.use_raw_prerouting;
            daemon_opts.use_raw6_prerouting = opts.use_raw6_prerouting;
            daemon_opts.udp_call_affinity_ipset_available =
                opts.udp_call_affinity_ipset_available;

            // Block daemon-managed signals before constructing Daemon so any
            // worker threads spawned during member initialization inherit the mask.
            keen_pbr3::ScopedDaemonSignalMask daemon_signal_mask;
            keen_pbr3::Daemon daemon(std::move(config), opts.config_path, daemon_opts);
            daemon.run();

            logger.info("Shutdown complete.");
        }
        return 0;

    } catch (const keen_pbr3::ConfigValidationError& e) {
        auto& logger = keen_pbr3::Logger::instance();
        logger.error("{}", keen_pbr3::terminal::Style(STDERR_FILENO).label(
            "Проверьте параметры конфигурации:", "Configuration validation failed:"));
        for (const auto& issue : e.issues()) {
            logger.error("  {}: {}", issue.path, issue.message);
        }
        return 1;
    } catch (const keen_pbr3::ConfigError& e) {
        keen_pbr3::Logger::instance().error("{}: {}", keen_pbr3::terminal::Style(STDERR_FILENO).label(
            "Ошибка конфигурации", "Configuration error"), e.what());
        return 1;
    } catch (const std::exception& e) {
        const keen_pbr3::terminal::Style s(STDERR_FILENO);
        if (s.tty && !opts.run_service)
            std::cerr << s.error << s.label("Ошибка: ", "Error: ") << s.reset << e.what() << '\n';
        else
            keen_pbr3::Logger::instance().error("Fatal error: {}", e.what());
        return 1;
    }
}
