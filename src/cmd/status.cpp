#include "status.hpp"
#include "terminal.hpp"

#include "../cache/cache_manager.hpp"
#include "../config/routing_state.hpp"
#include "../firewall/firewall_verifier.hpp"
#include "../health/routing_health_checker.hpp"
#include "../lists/list_streamer.hpp"
#include "../lists/list_set_usage.hpp"
#include "../routing/firewall_state.hpp"
#include "../routing/netlink.hpp"
#include "../routing/policy_rule.hpp"
#include "../routing/route_table.hpp"
#include "../util/format_compat.hpp"
#include "../util/firewall_backend_utils.hpp"
#include "../util/ipv6_support.hpp"

#include <netinet/in.h>
#include <charconv>
#include <cstdint>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace keen_pbr3 {

namespace {

struct RuntimeStatusContext {
    std::string state;
    bool routing_runtime_active{false};
};

std::string check_status_label(CheckStatus s) {
    switch (s) {
        case CheckStatus::ok: return "OK";
        case CheckStatus::missing: return "MISSING";
        case CheckStatus::mismatch: return "MISMATCH";
    }
    return "ERROR";
}

std::string fwmark_hex(uint32_t v) {
    return keen_pbr3::format("0x{:08x}", v);
}

std::string pad_dots(const std::string& prefix,
                     const std::string& suffix,
                     size_t width = 72) {
    const terminal::Style s(STDOUT_FILENO);
    const auto sep = suffix.find(' ');
    const auto code = suffix.substr(0, sep);
    const char* color = code == "OK" ? s.success : code == "MISMATCH" ? s.warning : s.error;
    std::string label = suffix;
    if (s.russian) {
        label = code == "OK" ? "В норме" : code == "MISSING" ? "Нет" :
                code == "MISMATCH" ? "Не совпадает" : "Ошибка";
        if (sep != std::string::npos) label += suffix.substr(sep);
    }
    const size_t used = s.tty ? terminal::columns(prefix) + terminal::columns(label)
                              : prefix.size() + suffix.size();
    const auto dots = used + 1 >= width ? "" : std::string(width - used - 1, '.') + " ";
    return prefix + " " + dots + color + label + s.reset;
}

std::string outbound_type_label(OutboundType t) {
    const terminal::Style s(STDOUT_FILENO);
    switch (t) {
        case OutboundType::INTERFACE: return s.label("интерфейс", "interface");
        case OutboundType::TABLE: return s.label("таблица", "table");
        case OutboundType::BLACKHOLE: return s.label("сброс", "blackhole");
        case OutboundType::IGNORE: return s.label("пропуск", "ignore");
        case OutboundType::URLTEST: return s.label("группа", "urltest");
    }
    return s.label("неизвестно", "unknown");
}

struct UrltestRuleInfo {
    std::string urltest_tag;
    std::map<uint32_t, std::string> child_tags_by_mark;
};

struct DisplayFirewallRule {
    std::string set_name;
    std::string action;
    std::optional<uint32_t> expected_fwmark;
    std::optional<uint32_t> actual_fwmark;
    CheckStatus status{CheckStatus::missing};
    std::optional<std::string> status_label_override;
    std::string detail;
    std::optional<std::string> selected_outbound;
};

std::string format_route_brief(const RouteTableCheck& rt) {
    std::string desc = keen_pbr3::format("table={} ", rt.table_id);
    const std::string route_type = rt.expected_route_type.value_or("unicast");
    const std::string destination = rt.expected_destination.value_or("default");
    if (route_type == "blackhole") {
        desc += "blackhole " + destination;
    } else if (route_type == "unreachable") {
        desc += "unreachable " + destination;
    } else {
        desc += destination;
        if (rt.expected_interface) {
            desc += keen_pbr3::format(" dev {}", *rt.expected_interface);
        }
        if (rt.expected_gateway) {
            desc += keen_pbr3::format(" via {}", *rt.expected_gateway);
        }
    }
    if (rt.expected_metric && *rt.expected_metric != 0) {
        desc += keen_pbr3::format(" metric {}", *rt.expected_metric);
    }
    return desc;
}

std::string format_rule_presence(const PolicyRuleCheck& pr) {
    const bool v4 = pr.rule_present_v4;
    const bool v6 = pr.rule_present_v6;
    if (v4 && v6) return "[v4+v6]";
    if (v4) return "[v4]";
    if (v6) return "[v6]";
    return {};
}

void print_detail_if_needed(const std::string& detail, const std::string& indent = "      ") {
    if (!detail.empty()) {
        std::cout << indent << detail << "\n";
    }
}

const Outbound* find_outbound(const std::vector<Outbound>& outbounds, const std::string& tag) {
    for (const auto& ob : outbounds) {
        if (ob.tag == tag) {
            return &ob;
        }
    }
    return nullptr;
}

std::map<std::string, std::string> infer_urltest_selections(const Config& config,
                                                            NetlinkManager& netlink) {
    std::map<std::string, std::string> selections;
    const auto& outbounds = config.outbounds.value_or(std::vector<Outbound>{});
    const uint32_t table_start = static_cast<uint32_t>(
        config.iproute.value_or(IprouteConfig{}).table_start.value_or(150));

    uint32_t table_offset = 0;
    for (const auto& ob : outbounds) {
        const bool routable =
            (ob.type == OutboundType::INTERFACE ||
             ob.type == OutboundType::TABLE ||
             ob.type == OutboundType::URLTEST);
        if (!routable) {
            continue;
        }

        uint32_t table_id = 0;
        if (ob.type == OutboundType::TABLE) {
            table_id = static_cast<uint32_t>(ob.table.value_or(0));
        } else {
            table_id = table_start + table_offset;
        }
        ++table_offset;

        if (ob.type != OutboundType::URLTEST) {
            continue;
        }

        const auto selected = infer_urltest_selection_from_routes(
            outbounds, ob, netlink.dump_routes_in_table(table_id));
        if (selected.has_value()) {
            selections[ob.tag] = *selected;
        }
    }

    return selections;
}

std::map<std::string, UrltestRuleInfo> build_urltest_rule_info_by_set(
    const Config& config,
    const OutboundMarkMap& marks) {
    std::map<std::string, UrltestRuleInfo> infos;
    const auto& outbounds = config.outbounds.value_or(std::vector<Outbound>{});
    const auto rule_states = build_fw_rule_states(config, marks);

    for (const auto& rs : rule_states) {
        const Outbound* outbound = find_outbound(outbounds, rs.outbound_tag);
        if (!outbound || outbound->type != OutboundType::URLTEST) {
            continue;
        }

        UrltestRuleInfo info;
        info.urltest_tag = outbound->tag;

        if (outbound->outbound_groups) {
            for (const auto& group : *outbound->outbound_groups) {
                for (const auto& child_tag : group.outbounds) {
                    auto mark_it = marks.find(child_tag);
                    if (mark_it != marks.end()) {
                        info.child_tags_by_mark.emplace(mark_it->second, child_tag);
                    }
                }
            }
        }

        if (info.child_tags_by_mark.empty()) {
            continue;
        }

        for (const auto& set_name : rs.set_names) {
            infos.emplace(set_name, info);
        }
    }

    return infos;
}

std::vector<DisplayFirewallRule> build_display_firewall_rules(
    const Config& config,
    const OutboundMarkMap& marks,
    const std::vector<FirewallRuleCheck>& checks) {
    std::vector<DisplayFirewallRule> display_rules;
    display_rules.reserve(checks.size());

    const auto urltest_rule_info_by_set = build_urltest_rule_info_by_set(config, marks);

    for (const auto& check : checks) {
        DisplayFirewallRule display{
            .set_name = check.set_name,
            .action = check.action,
            .expected_fwmark = check.expected_fwmark,
            .actual_fwmark = check.actual_fwmark,
            .status = check.status,
            .status_label_override = std::nullopt,
            .detail = check.detail,
        };

        auto info_it = urltest_rule_info_by_set.find(check.set_name);
        if (info_it != urltest_rule_info_by_set.end() &&
            check.action == "mark" &&
            check.actual_fwmark.has_value()) {
            const auto child_it = info_it->second.child_tags_by_mark.find(*check.actual_fwmark);
            if (child_it != info_it->second.child_tags_by_mark.end()) {
                display.selected_outbound = child_it->second;
                display.expected_fwmark = check.actual_fwmark;
                display.status = CheckStatus::ok;
                display.detail = "selected outbound: " + *display.selected_outbound;
            } else if (check.status != CheckStatus::missing) {
                display.status = CheckStatus::mismatch;
                display.status_label_override = "ERROR";
                display.detail = keen_pbr3::format("fwmark {} is not a child of urltest outbound {}",
                                                   fwmark_hex(*check.actual_fwmark),
                                                   info_it->second.urltest_tag);
            }
        }

        display_rules.push_back(std::move(display));
    }

    return display_rules;
}

int count_failed_checks(const RoutingHealthReport& report,
                        const std::vector<DisplayFirewallRule>& firewall_rules) {
    int failed = 0;

    if (!report.firewall_chain.chain_present || !report.firewall_chain.prerouting_hook_present) {
        ++failed;
    }

    for (const auto& fr : firewall_rules) {
        if (fr.status != CheckStatus::ok) {
            ++failed;
        }
    }
    for (const auto& rt : report.route_tables) {
        if (rt.status != CheckStatus::ok) {
            ++failed;
        }
    }
    for (const auto& pr : report.policy_rules) {
        if (pr.status != CheckStatus::ok) {
            ++failed;
        }
    }
    if (!report.error.empty()) {
        ++failed;
    }

    return failed;
}

void print_header(const RoutingHealthReport& report, const std::string& config_path) {
    const terminal::Style s(STDOUT_FILENO);
    std::cout << s.label("  Конфигурация: ", "keen-pbr status - config: ") << config_path << "\n";
    if (report.firewall_backend.has_value()) {
        std::cout << s.label("  Файрвол: ", "Firewall backend: ") << firewall_backend_name(*report.firewall_backend) << "\n";
    } else {
        std::cout << s.label("  Файрвол: неизвестен\n", "Firewall backend: (unknown)\n");
    }

    if (!report.error.empty()) {
        std::cout << s.label("  Ошибка диагностики: ", "Health check error: ") << report.error << "\n";
    }
}

void print_runtime_status(const std::optional<RuntimeStatusContext>& runtime) {
    if (!runtime.has_value()) {
        return;
    }

    const terminal::Style s(STDOUT_FILENO);
    if (s.tty) {
        std::cout << '\n';
        terminal::runtime_indicators(std::cout, s, runtime->state, runtime->routing_runtime_active);
        return;
    }
    std::cout << "Runtime: " << runtime->state
              << " (routing "
              << (runtime->routing_runtime_active ? "active" : "inactive")
              << ")\n";
}

void print_outbound_section(const Config& config,
                            const OutboundMarkMap& marks,
                            const RoutingHealthReport& report) {
    std::map<std::string, std::vector<const RouteTableCheck*>> routes_by_outbound;
    for (const auto& rt : report.route_tables) {
        routes_by_outbound[rt.outbound_tag].push_back(&rt);
    }

    std::map<uint32_t, std::vector<const PolicyRuleCheck*>> rules_by_mark;
    for (const auto& pr : report.policy_rules) {
        rules_by_mark[pr.fwmark].push_back(&pr);
    }

    const terminal::Style s(STDOUT_FILENO);
    s.section(std::cout, "Подключения:", "Outbounds:");

    const auto& outbounds = config.outbounds.value_or(std::vector<Outbound>{});
    for (const auto& ob : outbounds) {
        uint32_t fwmark = 0;
        auto mark_it = marks.find(ob.tag);
        if (mark_it != marks.end()) {
            fwmark = mark_it->second;
        }

        const auto policy_it = rules_by_mark.find(fwmark);
        const auto route_it = routes_by_outbound.find(ob.tag);
        std::optional<uint32_t> table_id;
        if (policy_it != rules_by_mark.end() && !policy_it->second.empty()) {
            table_id = policy_it->second.front()->expected_table;
        } else if (route_it != routes_by_outbound.end() &&
                   !route_it->second.empty()) {
            table_id = route_it->second.front()->table_id;
        } else if (ob.type == OutboundType::TABLE && ob.table.has_value()) {
            table_id = static_cast<uint32_t>(*ob.table);
        }

        std::cout << "  " << ob.tag << " [" << outbound_type_label(ob.type) << "]";
        if (ob.type == OutboundType::INTERFACE) {
            std::cout << s.label(" ", " iface=") << ob.interface.value_or("")
                      << " fwmark=" << fwmark_hex(fwmark);
            if (table_id.has_value()) {
                std::cout << s.label(" табл.=", " table=") << *table_id;
            }
        } else if (ob.type == OutboundType::TABLE) {
            if (table_id.has_value()) {
                std::cout << s.label(" табл.=", " table=") << *table_id;
            }
            std::cout << " fwmark=" << fwmark_hex(fwmark);
        } else if (ob.type == OutboundType::URLTEST) {
            std::cout << " fwmark=" << fwmark_hex(fwmark);
            if (table_id.has_value()) {
                std::cout << s.label(" табл.=", " table=") << *table_id;
            }
        }
        std::cout << "\n";

        if (route_it != routes_by_outbound.end()) {
            for (const auto* rt : route_it->second) {
                const std::string route_desc = s.label("маршрут ", "route   ") + format_route_brief(*rt);
                std::cout << "    " << pad_dots(route_desc, check_status_label(rt->status)) << "\n";
                if (rt->status != CheckStatus::ok) {
                    print_detail_if_needed(rt->detail, "      ");
                }
            }
        }

        if (policy_it != rules_by_mark.end()) {
            for (const auto* pr : policy_it->second) {
                std::string suffix = check_status_label(pr->status);
                const auto families = format_rule_presence(*pr);
                if (!families.empty()) {
                    suffix += " " + families;
                }
                const std::string rule_desc = keen_pbr3::format(s.label("правило {}/{} → табл. {} приоритет {}", "rule    {}/{} -> table={} pri={}"),
                                                                fwmark_hex(pr->fwmark),
                                                                fwmark_hex(pr->fwmask),
                                                                pr->expected_table,
                                                                pr->priority);
                std::cout << "    " << pad_dots(rule_desc, suffix) << "\n";
                if (pr->status != CheckStatus::ok) {
                    print_detail_if_needed(pr->detail, "      ");
                }
            }
        }
    }
}

void print_firewall_section(const std::vector<DisplayFirewallRule>& firewall_rules,
                            const RoutingHealthReport& report) {
    const terminal::Style s(STDOUT_FILENO);
    s.section(std::cout, "Правила файрвола:", "Firewall:");
    const bool chain_ok = report.firewall_chain.chain_present &&
                          report.firewall_chain.prerouting_hook_present;
    std::cout << "  "
              << pad_dots(s.label("цепочка KeenPbrTable / PREROUTING", "chain   KeenPbrTable / prerouting hook"),
                          chain_ok ? "OK" : "MISSING")
              << "\n";
    if (!chain_ok) {
        print_detail_if_needed(report.firewall_chain.detail, "    ");
    }

    for (const auto& fr : firewall_rules) {
        std::string rule_desc = s.label("правило ", "rule    ") + fr.set_name + " -> ";
        if (fr.action == "mark") {
            rule_desc += "MARK " + fwmark_hex(fr.expected_fwmark.value_or(0));
            if (fr.selected_outbound) {
                rule_desc += s.label(" выход=", " selected=") + *fr.selected_outbound;
            }
        } else if (fr.action == "drop") {
            rule_desc += "DROP";
        } else {
            rule_desc += "PASS";
        }
        const std::string status_label =
            fr.status_label_override.value_or(check_status_label(fr.status));
        std::cout << "  " << pad_dots(rule_desc, status_label) << "\n";
        if (fr.status != CheckStatus::ok) {
            print_detail_if_needed(fr.detail, "    ");
        }
    }
}

void print_ppe_deoffload_section(const RoutingHealthReport& report) {
    if (!report.ppe_deoffload.has_value()) return;
    const auto& ppe = *report.ppe_deoffload;
    const terminal::Style s(STDOUT_FILENO);
    s.section(std::cout, "Исключения из ускорения PPE:", "PPE de-offload:");
    std::cout << s.label("  режим=", "  mode=") << ppe_deoffload_mode_name(ppe.mode)
              << s.label(" состояние=", " state=") << ppe_deoffload_state_name(ppe.state)
              << "\n";
    if (!ppe.desired_tcp_ports.empty() || !ppe.applied_tcp_ports.empty()) {
        std::cout << s.label("  TCP задано=", "  TCP desired=");
        for (std::size_t i = 0; i < ppe.desired_tcp_ports.size(); ++i) {
            if (i != 0U) std::cout << ",";
            std::cout << ppe.desired_tcp_ports[i];
        }
        std::cout << s.label(" применено=", " applied=");
        for (std::size_t i = 0; i < ppe.applied_tcp_ports.size(); ++i) {
            if (i != 0U) std::cout << ",";
            std::cout << ppe.applied_tcp_ports[i];
        }
        std::cout << "\n";
    }
    if (ppe.desired_quic || ppe.applied_quic) {
        std::cout << s.label("  QUIC/443 задано=", "  QUIC/443 desired=")
                  << (ppe.desired_quic ? s.label("да", "yes") : s.label("нет", "no"))
                  << s.label(" применено=", " applied=") << (ppe.applied_quic ? s.label("да", "yes") : s.label("нет", "no"))
                  << "\n";
    }
    if (ppe.counters.available) {
        std::cout << s.label("  пакетов prerouting=", "  packets prerouting=")
                  << ppe.counters.prerouting_packets
                  << " forward=" << ppe.counters.forward_packets
                  << " tcp=" << ppe.counters.tcp_packets
                  << " quic=" << ppe.counters.quic_packets
                  << s.label(" время=", " observed_at=")
                  << ppe.counters.observed_at_unix_seconds << "\n";
    }
    print_detail_if_needed(ppe.detail, "  ");
}

void print_overall_summary(const RoutingHealthReport& report,
                            const std::vector<DisplayFirewallRule>& firewall_rules,
                            bool runtime_ok) {
    const int failed = count_failed_checks(report, firewall_rules);
    const terminal::Style s(STDOUT_FILENO);
    std::cout << "\n" << s.label("Итог: ", "Overall: ");
    if (!report.error.empty()) {
        std::cout << s.error << s.label("Ошибка", "ERROR") << s.reset << "\n";
    } else if (failed == 0 && report.overall_ok && runtime_ok) {
        std::cout << s.success << s.label("Исправно", "OK") << s.reset << "\n";
    } else if (failed == 0) {
        std::cout << s.warning << s.label("Нужна проверка", "DEGRADED") << s.reset << "\n";
    } else {
        std::cout << s.warning << s.label("Нужна проверка", "DEGRADED") << s.reset << " (" << failed
                  << s.label(" проверок с ошибками)\n", " check(s) failed)\n");
    }

    if (!s.tty) std::cout << "Status values: OK / MISSING / MISMATCH / ERROR\n";
}

int render_status_report(const Config& config,
                         const std::string& config_path,
                         const RoutingHealthReport& report,
                         std::optional<RuntimeStatusContext> runtime =
                             std::nullopt) {
    auto marks = allocate_outbound_marks(
        config.fwmark.value_or(FwmarkConfig{}),
        config.outbounds.value_or(std::vector<Outbound>{}));
    const auto display_firewall_rules =
        build_display_firewall_rules(config, marks, report.firewall_rules);
    const bool runtime_ok =
        !runtime.has_value() ||
        (runtime->state == "running" && runtime->routing_runtime_active);

    print_header(report, config_path);
    print_runtime_status(runtime);
    print_outbound_section(config, marks, report);
    print_firewall_section(display_firewall_rules, report);
    print_ppe_deoffload_section(report);
    print_overall_summary(report, display_firewall_rules, runtime_ok);
    return runtime_ok && report.overall_ok &&
                   count_failed_checks(report, display_firewall_rules) == 0
               ? 0
               : 1;
}

CheckStatus check_status_from_api(api::CheckStatus status) {
    switch (status) {
        case api::CheckStatus::OK:
            return CheckStatus::ok;
        case api::CheckStatus::MISSING:
            return CheckStatus::missing;
        case api::CheckStatus::MISMATCH:
            return CheckStatus::mismatch;
    }
    throw std::runtime_error("unknown API check status");
}

uint32_t hex_uint32_from_string(const std::string& text) {
    uint32_t result = 0;
    const char* first = text.data();
    const char* last = first + text.size();
    if (text.size() >= 2 && text[0] == '0' && text[1] == 'x') {
        first += 2;
    }
    const auto parsed = std::from_chars(first, last, result, 16);
    if (first == last || parsed.ec != std::errc{} || parsed.ptr != last) {
        throw std::runtime_error(
            "invalid hexadecimal value in status response: " + text);
    }
    return result;
}

uint32_t uint32_from_api(int64_t value, const char* field_name) {
    if (value < 0 ||
        value > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
        throw std::runtime_error(
            std::string("invalid value for ") + field_name +
            " in status response");
    }
    return static_cast<uint32_t>(value);
}

std::uint64_t uint64_from_api(int64_t value, const char* field_name) {
    if (value < 0) {
        throw std::runtime_error(
            std::string("invalid value for ") + field_name +
            " in status response");
    }
    return static_cast<std::uint64_t>(value);
}

PpeDeoffloadState ppe_state_from_api(
    const api::PpeDeoffloadHealth& health) {
    if (health.reason.has_value()) {
        const std::string& reason = *health.reason;
        const PpeDeoffloadState states[] = {
            PpeDeoffloadState::disabled,
            PpeDeoffloadState::admissible,
            PpeDeoffloadState::active,
            PpeDeoffloadState::unknown,
            PpeDeoffloadState::ppe_target_missing,
            PpeDeoffloadState::connskip_match_missing,
            PpeDeoffloadState::backend_incompatible,
            PpeDeoffloadState::nfqueue_inactive,
            PpeDeoffloadState::strategy_ports_unavailable,
            PpeDeoffloadState::conntrack_accounting_unknown,
            PpeDeoffloadState::conntrack_accounting_disabled,
            PpeDeoffloadState::ppe_state_unknown,
            PpeDeoffloadState::ppe_already_disabled,
            PpeDeoffloadState::userspace_incompatible,
            PpeDeoffloadState::graph_conflict,
            PpeDeoffloadState::reconcile_failed,
        };
        for (const auto state : states) {
            if (reason == ppe_deoffload_state_name(state)) return state;
        }
    }
    switch (health.state) {
        case api::PpeDeoffloadHealthState::OFF:
            return PpeDeoffloadState::disabled;
        case api::PpeDeoffloadHealthState::INACTIVE:
            return PpeDeoffloadState::nfqueue_inactive;
        case api::PpeDeoffloadHealthState::ADMISSIBLE:
            return PpeDeoffloadState::admissible;
        case api::PpeDeoffloadHealthState::ACTIVE:
            return PpeDeoffloadState::active;
        case api::PpeDeoffloadHealthState::DEGRADED:
            return PpeDeoffloadState::reconcile_failed;
        case api::PpeDeoffloadHealthState::UNKNOWN:
            return PpeDeoffloadState::unknown;
    }
    return PpeDeoffloadState::unknown;
}

void copy_ppe_counter(
    const std::optional<api::PpeDeoffloadCounter>& source,
    std::uint64_t& packets,
    std::uint64_t& bytes,
    const char* field_name) {
    if (!source.has_value()) return;
    if (source->packets.has_value()) {
        packets = uint64_from_api(
            *source->packets,
            (std::string{field_name} + " packets").c_str());
    }
    if (source->bytes.has_value()) {
        bytes = uint64_from_api(
            *source->bytes,
            (std::string{field_name} + " bytes").c_str());
    }
}

PpeDeoffloadSnapshot ppe_snapshot_from_api(
    const api::PpeDeoffloadHealth& health) {
    PpeDeoffloadSnapshot snapshot;
    snapshot.mode = health.mode == api::PpeDeoffloadMode::AUTO
        ? PpeDeoffloadMode::automatic
        : PpeDeoffloadMode::off;
    snapshot.state = ppe_state_from_api(health);
    snapshot.detail = health.detail.value_or("");
    snapshot.supported =
        health.capability == api::PpeDeoffloadCapability::SUPPORTED;
    snapshot.active = health.state == api::PpeDeoffloadHealthState::ACTIVE;
    snapshot.degraded =
        health.state == api::PpeDeoffloadHealthState::DEGRADED ||
        health.state == api::PpeDeoffloadHealthState::UNKNOWN;
    snapshot.desired_tcp_ports = health.tcp.desired_ports;
    snapshot.applied_tcp_ports = health.tcp.applied_ports;
    snapshot.desired_quic = std::find(
        health.quic.desired_ports.begin(),
        health.quic.desired_ports.end(),
        "443") != health.quic.desired_ports.end();
    snapshot.applied_quic = std::find(
        health.quic.applied_ports.begin(),
        health.quic.applied_ports.end(),
        "443") != health.quic.applied_ports.end();
    if (health.connskip_packets.has_value()) {
        snapshot.connskip_window = uint32_from_api(
            *health.connskip_packets, "PPE connskip_packets");
    }
    if (health.last_reconcile_ts.has_value()) {
        snapshot.last_reconcile_unix_seconds = uint64_from_api(
            *health.last_reconcile_ts, "PPE last_reconcile_ts");
    }
    copy_ppe_counter(
        health.prerouting,
        snapshot.counters.prerouting_packets,
        snapshot.counters.prerouting_bytes,
        "PPE prerouting");
    copy_ppe_counter(
        health.forward,
        snapshot.counters.forward_packets,
        snapshot.counters.forward_bytes,
        "PPE forward");
    copy_ppe_counter(
        health.tcp.counters,
        snapshot.counters.tcp_packets,
        snapshot.counters.tcp_bytes,
        "PPE TCP");
    copy_ppe_counter(
        health.quic.counters,
        snapshot.counters.quic_packets,
        snapshot.counters.quic_bytes,
        "PPE QUIC");
    snapshot.counters.available = health.prerouting.has_value() ||
        health.forward.has_value() || health.tcp.counters.has_value() ||
        health.quic.counters.has_value();
    if (health.observed_at.has_value()) {
        snapshot.counters.observed_at_unix_seconds = uint64_from_api(
            *health.observed_at, "PPE observed_at");
    }
    return snapshot;
}

RoutingHealthReport routing_health_report_from_api(
    const api::RoutingHealthResponse& health) {
    RoutingHealthReport report;
    report.firewall_backend =
        health.firewall_backend ==
                api::RoutingHealthResponseFirewallBackend::NFTABLES
            ? FirewallBackend::nftables
            : FirewallBackend::iptables;
    report.overall_ok =
        health.overall == api::RoutingHealthResponseOverall::OK;
    report.firewall_chain.chain_present = health.firewall.chain_present;
    report.firewall_chain.prerouting_hook_present =
        health.firewall.prerouting_hook_present;
    report.firewall_chain.detail = health.firewall.detail.value_or("");
    if (health.ppe_deoffload.has_value()) {
        report.ppe_deoffload =
            ppe_snapshot_from_api(*health.ppe_deoffload);
    }

    for (const auto& item : health.firewall_rules) {
        FirewallRuleCheck check;
        check.set_name = item.set_name;
        check.action = item.action;
        if (item.expected_fwmark.has_value()) {
            check.expected_fwmark =
                hex_uint32_from_string(*item.expected_fwmark);
        }
        if (item.actual_fwmark.has_value()) {
            check.actual_fwmark =
                hex_uint32_from_string(*item.actual_fwmark);
        }
        check.status = check_status_from_api(item.status);
        check.detail = item.detail.value_or("");
        report.firewall_rules.push_back(std::move(check));
    }

    for (const auto& item : health.route_tables) {
        RouteTableCheck check;
        check.table_id =
            uint32_from_api(item.table_id, "route table_id");
        check.outbound_tag = item.outbound_tag;
        check.expected_destination = item.expected_destination;
        check.expected_interface = item.expected_interface;
        check.expected_gateway = item.expected_gateway;
        if (item.expected_metric.has_value()) {
            check.expected_metric = uint32_from_api(
                *item.expected_metric, "route expected_metric");
        }
        check.expected_route_type = item.expected_route_type;
        check.table_exists = item.table_exists;
        check.default_route_present = item.default_route_present;
        check.interface_matches = item.interface_matches;
        check.gateway_matches = item.gateway_matches;
        check.status = check_status_from_api(item.status);
        check.detail = item.detail.value_or("");
        report.route_tables.push_back(std::move(check));
    }

    for (const auto& item : health.policy_rules) {
        PolicyRuleCheck check;
        check.fwmark = hex_uint32_from_string(item.fwmark);
        check.fwmask = hex_uint32_from_string(item.fwmask);
        check.expected_table =
            uint32_from_api(item.expected_table, "policy expected_table");
        check.priority =
            uint32_from_api(item.priority, "policy priority");
        check.rule_present_v4 = item.rule_present_v4;
        check.rule_present_v6 = item.rule_present_v6;
        check.status = check_status_from_api(item.status);
        check.detail = item.detail.value_or("");
        report.policy_rules.push_back(std::move(check));
    }
    return report;
}

RoutingHealthReport routing_health_report_from_json(
    const nlohmann::json& value) {
    if (value.contains("error")) {
        RoutingHealthReport report;
        report.error =
            value.get<api::RoutingHealthErrorResponse>().error;
        return report;
    }
    return routing_health_report_from_api(
        value.get<api::RoutingHealthResponse>());
}

} // namespace

int run_status_command(const Config& config, const std::string& config_path) {
    const int64_t verify_max_bytes = config.daemon.value_or(DaemonConfig{})
        .firewall_verify_max_bytes.value_or(static_cast<int64_t>(DEFAULT_FIREWALL_VERIFY_CAPTURE_MAX_BYTES));
    set_firewall_verifier_capture_max_bytes(static_cast<size_t>(verify_max_bytes));
    const auto cache_dir = config.daemon.value_or(DaemonConfig{})
                               .cache_dir.value_or("/var/cache/keen-pbr");
    auto marks = allocate_outbound_marks(config.fwmark.value_or(FwmarkConfig{}),
                                         config.outbounds.value_or(std::vector<Outbound>{}));

    NetlinkManager netlink;
    const auto urltest_selections = infer_urltest_selections(config, netlink);
    RouteTable routes(netlink, true);
    PolicyRuleManager rules(netlink, true);
    const Ipv6SupportDecision ipv6_decision = resolve_ipv6_support(config);
    log_ipv6_support_decision_once(ipv6_decision);
    const auto main_table_routes = netlink.dump_routes_in_table(254);
    OutboundFamilyReachabilitySnapshot family_reachability;
    for (const auto& outbound : config.outbounds.value_or(std::vector<Outbound>{})) {
        if (outbound.type == OutboundType::INTERFACE) {
            family_reachability.emplace(outbound.tag,
                interface_outbound_family_reachability(outbound, main_table_routes));
        }
    }
    populate_routing_state(
        config,
        marks,
        routes,
        rules,
        {},
        &urltest_selections,
        ipv6_decision.enabled,
        &family_reachability);

    CacheManager cache(cache_dir, max_file_size_bytes(config));
    ListStreamer list_streamer(cache);
    auto fw_rules = build_fw_rule_states(
        config, marks, &urltest_selections, nullptr, &family_reachability);
    prune_fw_rule_states_to_realized_sets(
        config,
        fw_rules,
        [&list_streamer](const std::string& list_name, const ListConfig& list_cfg) {
            return analyze_list_set_usage(list_name, list_cfg, list_streamer);
        },
        ipv6_decision.enabled);

    FirewallState fw_state;
    fw_state.set_outbound_marks(marks);
    fw_state.set_fwmark_mask(fwmark_mask_value(config.fwmark.value_or(FwmarkConfig{})));
    fw_state.set_rules(std::move(fw_rules));

    RoutingHealthReport report = build_routing_health_report(
        resolve_firewall_backend(firewall_backend_preference(config)),
        RawPreroutingMode{},
        fw_state,
        routes.get_routes(),
        rules.get_rules(),
        netlink);
    return render_status_report(config, config_path, report);
}

int run_status_command(const nlohmann::json& response) {
    if (!response.value("ok", false)) {
        return 1;
    }

    try {
        const auto& result = response.at("result");
        if (!result.contains("config") ||
            !result.contains("routing_health") ||
            !result.contains("runtime_state") ||
            !result.contains("routing_runtime_active")) {
            std::cerr
                << terminal::Style(STDERR_FILENO).label(
                    "Сервис вернул несовместимый ответ. Перезапустите keen-pbr после обновления.\n",
                    "keen-pbr status: incompatible daemon response; restart keen-pbr after upgrading the package\n");
            return 1;
        }

        RuntimeStatusContext runtime{
            result.at("runtime_state").get<std::string>(),
            result.at("routing_runtime_active").get<bool>(),
        };
        return render_status_report(
            parse_config(result.at("config").dump()),
            result.value("config_path", KEEN_PBR_DEFAULT_CONFIG_PATH),
            routing_health_report_from_json(result.at("routing_health")),
            std::move(runtime));
    } catch (const ConfigError& error) {
        std::cerr
            << terminal::Style(STDERR_FILENO).label("Несовместимая конфигурация сервиса: ", "keen-pbr status: incompatible daemon configuration: ")
            << error.what()
            << terminal::Style(STDERR_FILENO).label(". Перезапустите keen-pbr после обновления.\n",
                "; restart keen-pbr after upgrading the package\n");
        return 1;
    } catch (const nlohmann::json::exception& error) {
        std::cerr
            << terminal::Style(STDERR_FILENO).label("Несовместимый ответ сервиса: ", "keen-pbr status: incompatible daemon response: ")
            << error.what()
            << terminal::Style(STDERR_FILENO).label(". Перезапустите keen-pbr после обновления.\n",
                "; restart keen-pbr after upgrading the package\n");
        return 1;
    }
}

} // namespace keen_pbr3
