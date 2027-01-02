#include "config.hpp"
#include "config_migration.hpp"
#include "dns_clients.hpp"
#include "device_dns.hpp"
#include "json_validation.hpp"
#include "addr_spec.hpp"
#include "routing_state.hpp"
#include "list_parser.hpp"
#include "../lists/list_source_decoder.hpp"
#include "../dns/dns_server.hpp"
#include "../dns/doh_plan.hpp"
#include "../util/display_name.hpp"
#include "../util/system_info.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <limits>
#include <net/if.h>
#include <set>
#include <sstream>

#include <nlohmann/json.hpp>

#include "../dns/dns_probe_server.hpp"
#include "../util/cron.hpp"

namespace keen_pbr3 {

using json = nlohmann::json;

namespace {

bool is_valid_ipv4_address(const std::string& ip) {
    in_addr addr{};
    return inet_pton(AF_INET, ip.c_str(), &addr) == 1;
}

bool is_valid_ipv6_address(const std::string& ip) {
    in6_addr addr{};
    return inet_pton(AF_INET6, ip.c_str(), &addr) == 1;
}

bool is_http_url(const std::string& url) {
    const auto separator = url.find("://");
    if (separator == std::string::npos || separator + 3 >= url.size()) return false;

    std::string scheme = url.substr(0, separator);
    std::transform(scheme.begin(), scheme.end(), scheme.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return scheme == "http" || scheme == "https";
}

void add_issue(std::vector<ConfigValidationIssue>& issues,
               std::string path,
               std::string message,
               std::string code,
               std::map<std::string, std::string> params = {}) {
    issues.push_back({std::move(path), std::move(message),
                      std::move(code), std::move(params)});
}

void validate_optional_integer_field(const json& root,
                                     const char* parent_key,
                                     const char* child_key,
                                     const std::string& path,
                                     std::vector<ConfigValidationIssue>& issues) {
    const auto parent_it = root.find(parent_key);
    if (parent_it == root.end() || !parent_it->is_object()) {
        return;
    }

    const auto child_it = parent_it->find(child_key);
    if (child_it == parent_it->end() || child_it->is_null()) {
        return;
    }

    if (!child_it->is_number_integer()) {
        add_issue(issues, path, path + " must be an integer", "config.value.integer");
    }
}

void validate_optional_string_field(const json& root,
                                    const char* parent_key,
                                    const char* child_key,
                                    const std::string& path,
                                    std::vector<ConfigValidationIssue>& issues) {
    const auto parent_it = root.find(parent_key);
    if (parent_it == root.end() || !parent_it->is_object()) {
        return;
    }

    const auto child_it = parent_it->find(child_key);
    if (child_it == parent_it->end() || child_it->is_null()) {
        return;
    }

    if (!child_it->is_string()) {
        add_issue(issues, path, path + " must be a string", "config.value.string");
    }
}

void validate_optional_boolean_field(const json& root,
                                     const char* parent_key,
                                     const char* child_key,
                                     const std::string& path,
                                     std::vector<ConfigValidationIssue>& issues) {
    const auto parent_it = root.find(parent_key);
    if (parent_it == root.end() || !parent_it->is_object()) {
        return;
    }

    const auto child_it = parent_it->find(child_key);
    if (child_it == parent_it->end() || child_it->is_null()) {
        return;
    }

    if (!child_it->is_boolean()) {
        add_issue(issues, path, path + " must be a boolean", "config.value.boolean");
    }
}

void validate_meta_udp443_policy_field(
    const json& root,
    std::vector<ConfigValidationIssue>& issues) {
    const auto daemon_it = root.find("daemon");
    if (daemon_it == root.end() || !daemon_it->is_object()) return;

    const auto policy_it = daemon_it->find("meta_udp443_policy");
    if (policy_it == daemon_it->end() || policy_it->is_null()) return;

    constexpr const char* path = "daemon.meta_udp443_policy";
    if (!policy_it->is_string()) {
        add_issue(issues, path, std::string(path) + " must be a string", "config.value.string");
        return;
    }

    const auto& policy = policy_it->get_ref<const std::string&>();
    if (policy != "balanced" && policy != "messages_first") {
        add_issue(
            issues,
            path,
            std::string(path) + " must be one of: balanced, messages_first",
            "config.daemon.meta_udp443_policy");
    }
}

void validate_ppe_deoffload_mode_field(
    const json& root,
    std::vector<ConfigValidationIssue>& issues) {
    const auto daemon_it = root.find("daemon");
    if (daemon_it == root.end() || !daemon_it->is_object()) return;

    const auto mode_it = daemon_it->find("ppe_deoffload_mode");
    if (mode_it == daemon_it->end() || mode_it->is_null()) return;

    constexpr const char* path = "daemon.ppe_deoffload_mode";
    if (!mode_it->is_string()) {
        add_issue(issues, path, std::string(path) + " must be a string", "config.value.string");
        return;
    }

    const auto& mode = mode_it->get_ref<const std::string&>();
    if (mode != "off" && mode != "auto") {
        add_issue(
            issues,
            path,
            std::string(path) + " must be one of: off, auto",
            "config.daemon.ppe_deoffload_mode");
    }
}

void validate_optional_hex_string_field(const json& root,
                                        const char* parent_key,
                                        const char* child_key,
                                        const std::string& path,
                                        std::vector<ConfigValidationIssue>& issues) {
    const auto parent_it = root.find(parent_key);
    if (parent_it == root.end() || !parent_it->is_object()) {
        return;
    }

    const auto child_it = parent_it->find(child_key);
    if (child_it == parent_it->end() || child_it->is_null()) {
        return;
    }

    if (!child_it->is_string()) {
        add_issue(issues, path, path + " must be a string in hex format (e.g. 0x00010000)",
                  "config.value.hex");
    }
}

std::string trim_copy(const std::string& value) {
    const auto begin = value.find_first_not_of(" \t\n\r\f\v");
    if (begin == std::string::npos) {
        return {};
    }

    const auto end = value.find_last_not_of(" \t\n\r\f\v");
    return value.substr(begin, end - begin + 1);
}

void validate_optional_string_array_field(
    const json& root,
    const char* parent_key,
    const char* child_key,
    const std::string& path,
    std::vector<ConfigValidationIssue>& issues) {
    const auto parent_it = root.find(parent_key);
    if (parent_it == root.end() || !parent_it->is_object()) return;
    const auto child_it = parent_it->find(child_key);
    if (child_it == parent_it->end() || child_it->is_null()) return;
    if (!child_it->is_array()) {
        add_issue(issues, path, path + " must be an array of strings", "config.value.string_array");
        return;
    }
    for (std::size_t index = 0; index < child_it->size(); ++index) {
        if (!child_it->at(index).is_string()) {
            add_issue(
                issues,
                path + "[" + std::to_string(index) + "]",
                path + " must be an array of strings", "config.value.string_array");
        }
    }
}

bool is_valid_iptables_interface_name(const std::string& interface_name) {
    if (interface_name.empty() || trim_copy(interface_name).empty() ||
        interface_name.size() >= IFNAMSIZ || interface_name == "." ||
        interface_name == ".." || interface_name.back() == '+') {
        return false;
    }

    return std::none_of(
        interface_name.begin(),
        interface_name.end(),
        [](unsigned char ch) {
            return ch == '/' || ch == ':' || ch == '"' || ch == '\\' ||
                   std::isspace(ch) != 0 || std::iscntrl(ch) != 0;
        });
}

std::string iptables_interface_name_requirement(const std::string& path) {
    return path +
           " must be a valid iptables interface name (shorter than IFNAMSIZ, "
           "without '/', ':', quotes, backslashes, whitespace, or control "
           "characters, and not ending in '+')";
}

FirewallBackendPreference to_firewall_backend_preference(api::DaemonConfigFirewallBackend backend) {
    switch (backend) {
        case api::DaemonConfigFirewallBackend::AUTO:
            return FirewallBackendPreference::auto_detect;
        case api::DaemonConfigFirewallBackend::IPTABLES:
            return FirewallBackendPreference::iptables;
        case api::DaemonConfigFirewallBackend::NFTABLES:
            return FirewallBackendPreference::nftables;
    }

    throw std::runtime_error("Unexpected daemon.firewall_backend value");
}

bool parse_uint_in_range(const std::string& raw, int min_value, int max_value, int& out) {
    if (raw.empty()) {
        return false;
    }

    long long value = 0;
    for (char c : raw) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            return false;
        }

        value = value * 10 + (c - '0');
        if (value > std::numeric_limits<int>::max()) {
            return false;
        }
    }

    if (value < min_value || value > max_value) {
        return false;
    }

    out = static_cast<int>(value);
    return true;
}

constexpr size_t IPSET_MAX_NAME = 31;
constexpr size_t IPSET_PREFIX_LEN = 7; // len("kpbr4d_")
constexpr size_t MAX_TAG_LEN = IPSET_MAX_NAME - IPSET_PREFIX_LEN; // 24
constexpr size_t MAX_HIDDEN_NATIVE_INTERFACE_IDS = 128;
constexpr size_t MAX_NATIVE_INTERFACE_ID_CODE_POINTS = 128;
constexpr size_t MAX_PLAIN_DNS_TEMPLATES = 32;
constexpr size_t MAX_INTERNAL_VPN_SERVERS = 128;
constexpr size_t MAX_INTERNAL_VPN_SERVICES = 32;

bool is_valid_internal_vpn_service_id(const std::string& value) {
    return !value.empty() && value.size() <= 128U &&
           std::all_of(
               value.begin(),
               value.end(),
               [](const unsigned char character) {
                   const bool ascii_letter =
                       (character >= 'A' && character <= 'Z') ||
                       (character >= 'a' && character <= 'z');
                   const bool ascii_digit =
                       character >= '0' && character <= '9';
                   return ascii_letter || ascii_digit ||
                          character == '.' || character == '_' ||
                          character == ':' || character == '-';
               });
}

void validate_display_name(
    std::vector<ConfigValidationIssue>& issues,
    const std::string& path,
    const std::string& kind,
    const std::optional<std::string>& display_name) {
    if (!display_name.has_value()) return;
    switch (keen_pbr3::display_name::validate(*display_name, false)) {
        case keen_pbr3::display_name::ValidationError::none:
            return;
        case keen_pbr3::display_name::ValidationError::invalid_utf8:
            add_issue(issues, path, kind + " must be valid UTF-8", "config.name.encoding");
            return;
        case keen_pbr3::display_name::ValidationError::ascii_control:
            add_issue(
                issues, path,
                kind + " must not contain ASCII control characters", "config.name.controls");
            return;
        case keen_pbr3::display_name::ValidationError::c1_or_bidirectional_control:
            add_issue(
                issues, path,
                kind +
                    " must not contain C1 or bidirectional control characters", "config.name.controls");
            return;
        case keen_pbr3::display_name::ValidationError::whitespace_only:
            add_issue(
                issues, path,
                kind + " must contain a non-whitespace character", "config.value.required");
            return;
        case keen_pbr3::display_name::ValidationError::too_long:
            add_issue(
                issues, path,
                kind + " must not exceed " +
                    std::to_string(keen_pbr3::display_name::MAX_CODE_POINTS) +
                    " Unicode code points", "config.name.too_long",
                {{"max", std::to_string(keen_pbr3::display_name::MAX_CODE_POINTS)}});
            return;
    }
}

std::string ascii_lower_copy(std::string value) {
    std::transform(
        value.begin(), value.end(), value.begin(), [](unsigned char character) {
            return static_cast<char>(std::tolower(character));
        });
    return value;
}

void validate_ui_preferences(
    std::vector<ConfigValidationIssue>& issues,
    const std::optional<UiPreferencesConfig>& preferences) {
    if (!preferences.has_value()) return;

    const auto hidden_ids =
        preferences->hidden_native_interface_ids.value_or(
            std::vector<std::string>{});
    if (hidden_ids.size() > MAX_HIDDEN_NATIVE_INTERFACE_IDS) {
        add_issue(
            issues,
            "ui_preferences.hidden_native_interface_ids",
            "ui_preferences.hidden_native_interface_ids must not contain more than " +
                std::to_string(MAX_HIDDEN_NATIVE_INTERFACE_IDS) + " entries",
            "config.value.too_many", {{"max", std::to_string(MAX_HIDDEN_NATIVE_INTERFACE_IDS)}});
    }

    std::set<std::string> seen_hidden_ids;
    for (size_t index = 0; index < hidden_ids.size(); ++index) {
        const auto& interface_id = hidden_ids[index];
        const std::string path =
            "ui_preferences.hidden_native_interface_ids[" +
            std::to_string(index) + "]";
        const auto summary = display_name::summarize_utf8(interface_id);
        if (!summary.has_value()) {
            add_issue(issues, path, path + " must be valid UTF-8", "config.name.encoding");
        } else if (!summary->has_non_whitespace ||
                   trim_copy(interface_id) != interface_id) {
            add_issue(
                issues,
                path,
                path + " must be a non-blank identifier without surrounding whitespace",
                "config.identifier.whitespace");
        } else if (summary->code_points >
                   MAX_NATIVE_INTERFACE_ID_CODE_POINTS) {
            add_issue(
                issues,
                path,
                path + " must not exceed " +
                    std::to_string(MAX_NATIVE_INTERFACE_ID_CODE_POINTS) +
                    " Unicode code points", "config.name.too_long",
                {{"max", std::to_string(MAX_NATIVE_INTERFACE_ID_CODE_POINTS)}});
        } else if (summary->has_ascii_control) {
            add_issue(issues, path, path + " must not contain control characters", "config.name.controls");
        }

        if (!seen_hidden_ids.insert(interface_id).second) {
            add_issue(
                issues, path,
                path + " duplicates native interface id '" + interface_id + "'", "config.value.duplicate");
        }
    }

    const auto templates =
        preferences->plain_dns_templates.value_or(
            std::vector<PlainDnsTemplate>{});
    if (templates.size() > MAX_PLAIN_DNS_TEMPLATES) {
        add_issue(
            issues,
            "ui_preferences.plain_dns_templates",
            "ui_preferences.plain_dns_templates must not contain more than " +
                std::to_string(MAX_PLAIN_DNS_TEMPLATES) + " entries",
            "config.value.too_many", {{"max", std::to_string(MAX_PLAIN_DNS_TEMPLATES)}});
    }

    std::set<std::string> seen_names;
    std::set<std::string> seen_definitions;
    for (size_t index = 0; index < templates.size(); ++index) {
        const auto& dns_template = templates[index];
        const std::string path =
            "ui_preferences.plain_dns_templates[" +
            std::to_string(index) + "]";

        validate_display_name(
            issues,
            path + ".name",
            "Plain DNS template name",
            std::optional<std::string>{dns_template.name});
        if (trim_copy(dns_template.name) != dns_template.name) {
            add_issue(
                issues,
                path + ".name",
                "Plain DNS template name must not contain surrounding whitespace", "config.identifier.whitespace");
        }

        if (!is_valid_ipv4_address(dns_template.primary_ipv4)) {
            add_issue(
                issues,
                path + ".primary_ipv4",
                "Plain DNS template primary_ipv4 must be a valid IPv4 address", "config.address.ipv4");
        }
        if (dns_template.secondary_ipv4.has_value() &&
            !is_valid_ipv4_address(*dns_template.secondary_ipv4)) {
            add_issue(
                issues,
                path + ".secondary_ipv4",
                "Plain DNS template secondary_ipv4 must be a valid IPv4 address", "config.address.ipv4");
        }
        if (dns_template.secondary_ipv4.has_value() &&
            *dns_template.secondary_ipv4 == dns_template.primary_ipv4) {
            add_issue(
                issues,
                path + ".secondary_ipv4",
                "Plain DNS template secondary_ipv4 must differ from primary_ipv4", "config.dns.different");
        }

        const std::string normalized_name =
            ascii_lower_copy(trim_copy(dns_template.name));
        if (!seen_names.insert(normalized_name).second) {
            add_issue(
                issues,
                path + ".name",
                "Plain DNS template name '" + dns_template.name +
                    "' is duplicated", "config.value.duplicate");
        }

        const std::string definition =
            dns_template.primary_ipv4 + "|" +
            dns_template.secondary_ipv4.value_or("");
        if (!seen_definitions.insert(definition).second) {
            add_issue(
                issues,
                path,
                "Plain DNS template duplicates an existing resolver definition", "config.dns.template_duplicate");
        }
    }
}

bool is_valid_tag(const std::string& value) {
    if (value.empty() || value.size() > MAX_TAG_LEN) {
        return false;
    }

    const unsigned char first = static_cast<unsigned char>(value[0]);
    if (first < 'a' || first > 'z') {
        return false;
    }

    for (size_t i = 1; i < value.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(value[i]);
        const bool valid = (c >= 'a' && c <= 'z') ||
                           (c >= '0' && c <= '9') ||
                           c == '_';
        if (!valid) {
            return false;
        }
    }

    return true;
}

void validate_tag(std::vector<ConfigValidationIssue>& issues,
                  const std::string& path,
                  const std::string& kind,
                  const std::string& value) {
    if (value.empty()) {
        add_issue(issues, path, kind + " must not be empty", "config.value.required");
        return;
    }

    if (value.size() > MAX_TAG_LEN) {
        add_issue(issues, path,
                  kind + " '" + value + "' is too long: " +
                      std::to_string(value.size()) + " chars, maximum is " +
                      std::to_string(MAX_TAG_LEN), "config.tag.too_long",
                  {{"max", std::to_string(MAX_TAG_LEN)}});
    }

    if (!is_valid_tag(value)) {
        add_issue(issues, path,
                  kind + " '" + value +
                      "' must match naming convention [a-z][a-z0-9_]*",
                  "config.tag.invalid");
    }
}

std::set<std::string> collect_list_names(const Config& cfg) {
    std::set<std::string> names;
    for (const auto& [name, _] : cfg.lists.value_or(std::map<std::string, ListConfig>{})) {
        names.insert(name);
    }
    return names;
}

std::set<std::string> collect_outbound_tags(const std::vector<Outbound>& outbounds) {
    std::set<std::string> tags;
    for (const auto& outbound : outbounds) {
        tags.insert(outbound.tag);
    }
    return tags;
}

void validate_required_reference(std::vector<ConfigValidationIssue>& issues,
                                 const std::set<std::string>& known_refs,
                                 const std::string& path,
                                 const std::string& owner_path,
                                 const std::string& value,
                                 const std::string& ref_kind,
                                 const std::string& missing_code) {
    const std::string ref = trim_copy(value);
    if (ref.empty()) {
        add_issue(issues, path, path + " must not be empty", "config.value.required");
        return;
    }

    if (known_refs.find(ref) == known_refs.end()) {
        add_issue(issues, path, owner_path + " references unknown " + ref_kind + " '" + ref + "'",
                  missing_code);
    }
}

void validate_rule_list_references(std::vector<ConfigValidationIssue>& issues,
                                   const std::set<std::string>& known_lists,
                                   const std::string& rule_path,
                                   const std::vector<std::string>& list_refs) {
    for (size_t i = 0; i < list_refs.size(); ++i) {
        validate_required_reference(issues,
                                    known_lists,
                                    rule_path + ".list[" + std::to_string(i) + "]",
                                    rule_path,
                                    list_refs[i],
                                    "list", "config.reference.list_missing");
    }
}

struct RuleSpecValidationError {
    std::string message;
    std::string code;
};

std::optional<RuleSpecValidationError> validate_port_spec(const std::optional<std::string>& value) {
    if (!value.has_value()) {
        return std::nullopt;
    }

    const std::string normalized = trim_copy(*value);
    if (normalized.empty()) {
        return std::nullopt;
    }

    const std::string content = normalized[0] == '!' ? normalized.substr(1) : normalized;
    if (content.empty() || content.front() == ',' || content.back() == ',') {
        return RuleSpecValidationError{"Use comma-separated ports or ranges.", "config.port.list"};
    }

    std::stringstream ss(content);
    std::string token;
    while (std::getline(ss, token, ',')) {
        const std::string part = trim_copy(token);
        if (part.empty()) {
            return RuleSpecValidationError{"Use comma-separated ports or ranges.", "config.port.list"};
        }

        const auto dash = part.find('-');
        if (dash != std::string::npos) {
            if (part.find('-', dash + 1) != std::string::npos) {
                return RuleSpecValidationError{"Port ranges must use valid ports such as 8000-9000.", "config.port.range"};
            }

            const std::string start_part = trim_copy(part.substr(0, dash));
            const std::string end_part = trim_copy(part.substr(dash + 1));
            int start = 0;
            int end = 0;
            if (!parse_uint_in_range(start_part, 1, 65535, start) ||
                !parse_uint_in_range(end_part, 1, 65535, end)) {
                return RuleSpecValidationError{"Port ranges must use valid ports such as 8000-9000.", "config.port.range"};
            }

            if (start > end) {
                return RuleSpecValidationError{"Port range start must be less than or equal to end.", "config.port.range_order"};
            }

            continue;
        }

        int port = 0;
        if (!parse_uint_in_range(part, 1, 65535, port)) {
            return RuleSpecValidationError{"Ports must be integers between 1 and 65535.", "config.port.number"};
        }
    }

    return std::nullopt;
}

std::optional<RuleSpecValidationError> validate_address_spec(const std::optional<std::string>& value) {
    if (!value.has_value()) {
        return std::nullopt;
    }

    const std::string normalized = trim_copy(*value);
    if (normalized.empty()) {
        return std::nullopt;
    }

    const std::string content = normalized[0] == '!' ? normalized.substr(1) : normalized;
    if (content.empty() || content.front() == ',' || content.back() == ',') {
        return RuleSpecValidationError{"Use comma-separated IP addresses or CIDRs.", "config.address.list"};
    }

    try {
        (void)parse_addr_spec(normalized);
    } catch (const std::invalid_argument&) {
        return RuleSpecValidationError{"Addresses must be valid IPv4 or IPv6 hosts or CIDR ranges, for example 10.0.0.1, 10.0.0.0/8, or 2001:db8::/32.", "config.address.invalid"};
    }

    return std::nullopt;
}

std::optional<std::string> get_optional_string_field(const json& object, const char* key) {
    const auto it = object.find(key);
    if (it == object.end() || it->is_null() || !it->is_string()) {
        return std::nullopt;
    }

    return it->get<std::string>();
}

bool rule_has_list_condition(const json& rule) {
    const auto list_it = rule.find("list");
    if (list_it == rule.end() || !list_it->is_array()) {
        return false;
    }

    for (const auto& value : *list_it) {
        if (value.is_string() && !trim_copy(value.get<std::string>()).empty()) {
            return true;
        }
    }

    return false;
}

bool rule_has_string_condition(const json& rule, const char* key) {
    const auto value = get_optional_string_field(rule, key);
    return value.has_value() && !trim_copy(*value).empty();
}

bool rule_has_present_condition(const json& rule, const char* key) {
    const auto it = rule.find(key);
    return it != rule.end() && !it->is_null();
}

void validate_dscp_field(const json& rule,
                         const std::string& rule_path,
                         std::vector<ConfigValidationIssue>& issues) {
    const auto it = rule.find("dscp");
    if (it == rule.end() || it->is_null()) {
        return;
    }

    const std::string path = rule_path + ".dscp";
    if (!it->is_number_integer()) {
        add_issue(issues, path, path + " must be an integer between 1 and 63",
                  "config.value.integer_range", {{"min", "1"}, {"max", "63"}});
        return;
    }

    const int value = it->get<int>();
    if (value < 1 || value > 63) {
        add_issue(issues, path, path + " must be between 1 and 63",
                  "config.value.range", {{"min", "1"}, {"max", "63"}});
    }
}

std::optional<PortSpecKind> classify_optional_port_spec(const std::optional<std::string>& value) {
    if (!value.has_value()) {
        return std::nullopt;
    }

    const std::string normalized = trim_copy(*value);
    if (normalized.empty()) {
        return std::nullopt;
    }

    const std::string content =
        normalized[0] == '!' ? trim_copy(normalized.substr(1)) : normalized;
    if (content.empty()) {
        return std::nullopt;
    }

    return parse_port_spec(content).kind();
}

void validate_route_rule_specs(const json& root, std::vector<ConfigValidationIssue>& issues) {
    const auto route_it = root.find("route");
    if (route_it == root.end() || !route_it->is_object()) {
        return;
    }

    const auto rules_it = route_it->find("rules");
    if (rules_it == route_it->end() || !rules_it->is_array()) {
        return;
    }

    for (size_t index = 0; index < rules_it->size(); ++index) {
        const auto& rule = rules_it->at(index);
        if (!rule.is_object()) {
            continue;
        }

        const std::string rule_path = "route.rules[" + std::to_string(index) + "]";
        const auto schedule = rule.find("active_window");
        if (schedule != rule.end() && !schedule->is_null() &&
            (!schedule->is_string() ||
             !RouteWindow::parse(schedule->get_ref<const std::string&>()))) {
            add_issue(issues, rule_path + ".active_window",
                      "Invalid weekly schedule. Use weekdays@HH:MM-HH:MM+HH:MM with distinct times.",
                      "config.route.invalid_schedule");
        }
        const bool has_any_condition =
            rule_has_list_condition(rule) ||
            rule_has_present_condition(rule, "dscp") ||
            rule_has_string_condition(rule, "src_port") ||
            rule_has_string_condition(rule, "dest_port") ||
            rule_has_string_condition(rule, "src_addr") ||
            rule_has_string_condition(rule, "dest_addr");

        if (!has_any_condition) {
            add_issue(issues,
                      rule_path,
                      "Route rule must include at least one condition: list, dscp, src_port, dest_port, src_addr, or dest_addr.",
                      "config.route.condition_required");
        }

        validate_dscp_field(rule, rule_path, issues);

        const auto policy_it = rule.find("failure_policy");
        if (policy_it != rule.end() && !policy_it->is_null()) {
            const std::string path = rule_path + ".failure_policy";
            if (!policy_it->is_string()) {
                add_issue(issues, path, path + " must be a string", "config.value.string");
            } else {
                const auto& policy = policy_it->get_ref<const std::string&>();
                if (policy != "inherit" && policy != "block" && policy != "fallback") {
                    add_issue(issues, path, path + " must be one of: inherit, block, fallback", "config.route.failure_policy");
                }
            }
        }
        const auto fallback_it = rule.find("fallback_outbound");
        if (fallback_it != rule.end() && !fallback_it->is_null() &&
            !fallback_it->is_string()) {
            const std::string path = rule_path + ".fallback_outbound";
            add_issue(issues, path, path + " must be a string", "config.value.string");
        }

        if (auto error = validate_port_spec(get_optional_string_field(rule, "src_port"))) {
            add_issue(issues, rule_path + ".src_port", error->message, error->code);
        }

        if (auto error = validate_port_spec(get_optional_string_field(rule, "dest_port"))) {
            add_issue(issues, rule_path + ".dest_port", error->message, error->code);
        }

        if (auto error = validate_address_spec(get_optional_string_field(rule, "src_addr"))) {
            add_issue(issues, rule_path + ".src_addr", error->message, error->code);
        }

        if (auto error = validate_address_spec(get_optional_string_field(rule, "dest_addr"))) {
            add_issue(issues, rule_path + ".dest_addr", error->message, error->code);
        }
    }
}

bool route_rule_uses_unsupported_iptables_multiport_combo(const RouteRule& rule) {
    const auto src_kind = classify_optional_port_spec(rule.src_port);
    const auto dst_kind = classify_optional_port_spec(rule.dest_port);
    if (!src_kind.has_value() || !dst_kind.has_value()) {
        return false;
    }

    return *src_kind == PortSpecKind::List || *dst_kind == PortSpecKind::List;
}

std::string route_rule_unsupported_iptables_multiport_path(size_t rule_index,
                                                           const RouteRule& rule) {
    const auto src_kind = classify_optional_port_spec(rule.src_port);
    if (src_kind.has_value() && *src_kind == PortSpecKind::List) {
        return "route.rules[" + std::to_string(rule_index) + "].src_port";
    }

    return "route.rules[" + std::to_string(rule_index) + "].dest_port";
}

void validate_route_inbound_interfaces(const json& root, std::vector<ConfigValidationIssue>& issues) {
    const auto route_it = root.find("route");
    if (route_it == root.end() || !route_it->is_object()) {
        return;
    }

    const auto inbound_it = route_it->find("inbound_interfaces");
    if (inbound_it == route_it->end() || inbound_it->is_null()) {
        return;
    }

    if (!inbound_it->is_array()) {
        add_issue(issues, "route.inbound_interfaces", "route.inbound_interfaces must be an array of strings",
                  "config.value.string_array");
        return;
    }

    std::set<std::string> seen_interfaces;
    for (size_t index = 0; index < inbound_it->size(); ++index) {
        const auto& iface_value = inbound_it->at(index);
        const std::string iface_path =
            "route.inbound_interfaces[" + std::to_string(index) + "]";

        if (!iface_value.is_string()) {
            add_issue(issues, iface_path, iface_path + " must be a string", "config.value.string");
            continue;
        }

        const std::string iface = iface_value.get<std::string>();
        if (trim_copy(iface).empty()) {
            add_issue(issues, iface_path, iface_path + " must not be blank", "config.value.required");
            continue;
        }

        if (!is_valid_iptables_interface_name(iface)) {
            add_issue(issues, iface_path,
                      iptables_interface_name_requirement(iface_path), "config.interface.invalid");
            continue;
        }

        if (!seen_interfaces.insert(iface).second) {
            add_issue(issues, iface_path,
                      iface_path + " duplicates interface '" + iface + "'", "config.value.duplicate");
        }
    }
}

} // namespace

ConfigValidationError::ConfigValidationError(std::vector<ConfigValidationIssue> issues)
    : ConfigError(build_message(issues))
    , issues_(std::move(issues)) {}

std::string ConfigValidationError::build_message(
    const std::vector<ConfigValidationIssue>& issues) {
    if (issues.empty()) {
        return "Config validation failed";
    }

    if (issues.size() == 1) {
        return issues.front().message;
    }

    return "Config validation failed with " + std::to_string(issues.size()) + " errors";
}

static uint32_t normalized_fwmark_mask(uint32_t mask) {
    const uint32_t lowest = mask & (~mask + 1);
    return mask / lowest;
}

static bool has_consecutive_full_f_nibbles(uint32_t normalized_mask) {
    if (normalized_mask == 0) {
        return false;
    }

    while (normalized_mask != 0) {
        if ((normalized_mask & 0xF) != 0xF) {
            return false;
        }
        normalized_mask >>= 4;
    }

    return true;
}

static uint32_t fwmark_mask_mark_capacity(uint32_t mask, uint32_t start) {
    const uint32_t lowest_bit = mask & (~mask + 1);
    const uint32_t first_value = (start & mask) / lowest_bit;
    if (first_value == 0) {
        throw ConfigError(
            "fwmark.start must select a non-zero value within fwmark.mask");
    }

    // A zero value under the configured mask is indistinguishable from
    // unmarked traffic.  Sequential allocation starts at first_value, so only
    // the remaining non-zero masked values are usable.
    return normalized_fwmark_mask(mask) - first_value + 1;
}

// Validate that the fwmark mask has one or more consecutive hex nibbles set to F.
static void validate_fwmark_mask(uint32_t mask) {
    if (mask == 0) {
        throw ConfigError("fwmark.mask must not be zero");
    }

    const uint32_t lowest = mask & (~mask + 1);

    int bit_pos = 0;
    uint32_t tmp = lowest;
    while (tmp > 1) {
        tmp >>= 1;
        ++bit_pos;
    }
    if (bit_pos % 4 != 0) {
        std::ostringstream oss;
        oss << "fwmark.mask must be aligned to nibble boundaries "
            << "(e.g. 0x000F0000, 0x00FF0000), got 0x"
            << std::hex << std::setfill('0') << std::setw(8) << mask;
        throw ConfigError(oss.str());
    }

    if (!has_consecutive_full_f_nibbles(normalized_fwmark_mask(mask))) {
        std::ostringstream oss;
        oss << "fwmark.mask must have one or more consecutive hex nibbles set to F "
            << "(e.g. 0x000F0000, 0x00FF0000, 0x0FFF0000), got 0x"
            << std::hex << std::setfill('0') << std::setw(8) << mask;
        throw ConfigError(oss.str());
    }
}

uint32_t parse_fwmark_hex_or_throw(const std::optional<std::string>& raw,
                                   uint32_t default_value,
                                   const std::string& path) {
    if (!raw.has_value()) {
        return default_value;
    }

    const std::string value = trim_copy(*raw);
    if (value.empty()) {
        throw ConfigError(path + " must not be empty");
    }

    if (value.size() < 3 || value[0] != '0' || (value[1] != 'x' && value[1] != 'X')) {
        throw ConfigError(path + " must be a hexadecimal string with 0x prefix");
    }

    for (size_t i = 2; i < value.size(); ++i) {
        if (!std::isxdigit(static_cast<unsigned char>(value[i]))) {
            throw ConfigError(path + " must contain only hexadecimal digits");
        }
    }

    unsigned long parsed = 0;
    try {
        parsed = std::stoul(value, nullptr, 16);
    } catch (const std::exception&) {
        throw ConfigError(path + " must be a valid 32-bit hexadecimal value");
    }

    if (parsed > std::numeric_limits<uint32_t>::max()) {
        throw ConfigError(path + " must fit into 32 bits (max 0xFFFFFFFF)");
    }

    return static_cast<uint32_t>(parsed);
}

uint32_t parse_fwmark_start_or_throw(const FwmarkConfig& fwmark_cfg) {
    return parse_fwmark_hex_or_throw(fwmark_cfg.start, 0x00010000, "fwmark.start");
}

uint32_t parse_fwmark_mask_or_throw(const FwmarkConfig& fwmark_cfg) {
    return parse_fwmark_hex_or_throw(fwmark_cfg.mask, 0x00FF0000, "fwmark.mask");
}

namespace {

void validate_route_internal_vpn_servers(
    const json& root,
    std::vector<ConfigValidationIssue>& issues);
void validate_route_internal_vpn_services(
    const json& root,
    std::vector<ConfigValidationIssue>& issues);

void validate_list_refresh_fields(
    const json& root,
    std::vector<ConfigValidationIssue>& issues) {
    const auto refresh_it = root.find("list_refresh");
    if (refresh_it != root.end() && !refresh_it->is_null() &&
        !refresh_it->is_object()) {
        add_issue(
            issues,
            "list_refresh",
            "list_refresh must be an object", "config.value.object");
    }

    const auto lists_it = root.find("lists");
    if (lists_it == root.end() || !lists_it->is_object()) return;
    for (auto it = lists_it->begin(); it != lists_it->end(); ++it) {
        if (!it.value().is_object()) continue;
        const auto format = it.value().find("source_format");
        if (format != it.value().end() && !format->is_null()) {
            const auto path = "lists." + it.key() + ".source_format";
            if (!format->is_string()) {
                add_issue(issues, path, path + " must be a string", "config.value.string");
            } else if (!valid_list_source_format(format->get_ref<const std::string&>())) {
                add_issue(issues, path, path + " must be one of: text, json-array, yaml-payload",
                          "config.list.source_format");
            }
        }
        const auto mode_it = it.value().find("refresh_detour_mode");
        if (mode_it == it.value().end() || mode_it->is_null()) continue;

        const std::string path =
            "lists." + it.key() + ".refresh_detour_mode";
        if (!mode_it->is_string()) {
            add_issue(issues, path, path + " must be a string", "config.value.string");
            continue;
        }
        const auto& mode = mode_it->get_ref<const std::string&>();
        if (mode != "inherit" && mode != "override") {
            add_issue(
                issues,
                path,
                path + " must be one of: inherit, override", "config.list.refresh_detour_mode");
        }
    }
}

void validate_list_shrink_policy_fields(
    const json& root,
    std::vector<ConfigValidationIssue>& issues) {
    const auto lists = root.find("lists");
    if (lists == root.end() || !lists->is_object()) return;
    for (auto it = lists->begin(); it != lists->end(); ++it) {
        if (!it.value().is_object()) continue;
        const auto policy = it.value().find("shrink_policy");
        if (policy == it.value().end() || policy->is_null()) continue;
        const auto path = "lists." + it.key() + ".shrink_policy";
        if (!policy->is_object()) {
            add_issue(issues, path, path + " must be an object", "config.value.object");
            continue;
        }
        validate_optional_integer_field(
            it.value(), "shrink_policy", "min_previous_entries",
            path + ".min_previous_entries", issues);
        const auto previous = policy->find("min_previous_entries");
        if (previous != policy->end() && previous->is_number_unsigned() &&
            previous->get<uint64_t>() > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            const auto field_path = path + ".min_previous_entries";
            add_issue(issues, field_path, field_path + " must be a signed 64-bit integer",
                      "config.value.integer_range", {{"min", "-9223372036854775808"}, {"max", "9223372036854775807"}});
        }
        const auto fraction = policy->find("min_retained_fraction");
        if (fraction != policy->end() && !fraction->is_null() && !fraction->is_number()) {
            const auto field_path = path + ".min_retained_fraction";
            add_issue(issues, field_path, field_path + " must be a number", "config.value.number");
        }
    }
}

} // namespace

ConfigSchemaVersionError::ConfigSchemaVersionError(std::uint64_t source_version)
    : ConfigValidationError({{"schema_version",
          "Configuration schema version " + std::to_string(source_version) +
          " is newer than supported version " +
          std::to_string(kCurrentConfigSchemaVersion) +
          ". Update keen-pbr-sb before loading this configuration.",
          "config.schema_version.unsupported",
          {{"version", std::to_string(source_version)},
           {"supported", std::to_string(kCurrentConfigSchemaVersion)}}}}),
      source_version_(source_version) {}

nlohmann::json migrate_config_json(nlohmann::json document) {
    if (!document.is_object()) {
        throw ConfigValidationError({{"$", "Configuration must be a JSON object", "config.json.object"}});
    }

    std::uint64_t version = 1;
    const auto declared = document.find("schema_version");
    if (declared != document.end()) {
        if (!declared->is_number_integer() ||
            (!declared->is_number_unsigned() && declared->get<std::int64_t>() <= 0)) {
            throw ConfigValidationError({{"schema_version",
                "schema_version must be a positive integer", "config.schema_version.invalid"}});
        }
        version = declared->get<std::uint64_t>();
        if (version == 0) {
            throw ConfigValidationError({{"schema_version",
                "schema_version must be a positive integer", "config.schema_version.invalid"}});
        }
    }
    if (version > kCurrentConfigSchemaVersion) {
        throw ConfigSchemaVersionError(version);
    }

    // Each incompatible format change gets one consecutive raw-JSON step.
    // Versionless releases used numeric fwmarks, a scalar DNS fallback, and
    // the original test_server name. Convert only their verified shapes;
    // malformed values still receive the normal field validation below.
    while (version < kCurrentConfigSchemaVersion) {
        switch (version) {
        case 1: {
            const auto fwmark = document.find("fwmark");
            if (fwmark != document.end() && fwmark->is_object()) {
                for (const char* key : {"start", "mask"}) {
                    const auto value = fwmark->find(key);
                    if (value == fwmark->end() || !value->is_number_integer() ||
                        (!value->is_number_unsigned() && value->get<std::int64_t>() < 0)) {
                        continue;
                    }
                    const auto numeric = value->get<std::uint64_t>();
                    if (numeric > std::numeric_limits<std::uint32_t>::max()) {
                        continue;
                    }
                    std::ostringstream encoded;
                    encoded << "0x" << std::uppercase << std::hex
                            << std::setw(8) << std::setfill('0') << numeric;
                    *value = encoded.str();
                }
            }
            const auto dns = document.find("dns");
            if (dns != document.end() && dns->is_object()) {
                const auto fallback = dns->find("fallback");
                if (fallback != dns->end() && fallback->is_string()) {
                    *fallback = json::array({*fallback});
                }
                const auto legacy_probe = dns->find("test_server");
                const auto current_probe = dns->find("dns_test_server");
                if (legacy_probe != dns->end() &&
                    (current_probe == dns->end() || current_probe->is_null())) {
                    // Keep the legacy raw key too: unknown nested fields must
                    // survive migration, and an explicit canonical value wins.
                    (*dns)["dns_test_server"] = *legacy_probe;
                }
            }
            document["schema_version"] = 2;
            break;
        }
        default:
            throw ConfigError("Missing configuration schema migration from version " +
                              std::to_string(version));
        }
        ++version;
    }
    return document;
}

Config parse_config(const std::string& json_str) {
    Config cfg;
    json parsed_json;
    std::vector<ConfigValidationIssue> issues;

    try {
        parsed_json = json::parse(json_str, nullptr, true, true);
    } catch (const json::exception& e) {
        // Ловим весь `json::exception`, а не только `parse_error`. Числовой
        // литерал вроде 7777777777777777e777777777777777777777 синтаксически
        // корректен, и nlohmann бросает на нём `out_of_range` (406), а не
        // `parse_error`. Мимо узкого catch такое исключение уходило наружу и
        // роняло демон вместо понятной ошибки валидации: конфигурация из чужой
        // резервной копии или правленная руками — обычный вход, а не выдумка.
        // Найдено фаззингом `keen-pbr-fuzz-config`.
        throw ConfigValidationError(std::vector<ConfigValidationIssue>{
            make_json_validation_issue("$", std::string("Invalid JSON: ") + e.what(), e)
        });
    }

    parsed_json = migrate_config_json(std::move(parsed_json));

    validate_optional_hex_string_field(
        parsed_json, "fwmark", "start", "fwmark.start", issues);
    validate_optional_hex_string_field(
        parsed_json, "fwmark", "mask", "fwmark.mask", issues);
    validate_optional_integer_field(
        parsed_json, "iproute", "table_start", "iproute.table_start", issues);
    validate_optional_integer_field(
        parsed_json, "daemon", "firewall_verify_max_bytes",
        "daemon.firewall_verify_max_bytes", issues);
    validate_optional_integer_field(
        parsed_json, "daemon", "ipset_hashsize", "daemon.ipset_hashsize",
        issues);
    validate_optional_integer_field(
        parsed_json, "daemon", "ipset_maxelem", "daemon.ipset_maxelem",
        issues);
    validate_optional_integer_field(
        parsed_json, "daemon", "max_file_size_bytes", "daemon.max_file_size_bytes", issues);
    validate_optional_string_field(
        parsed_json, "daemon", "firewall_backend", "daemon.firewall_backend", issues);
    validate_meta_udp443_policy_field(parsed_json, issues);
    validate_ppe_deoffload_mode_field(parsed_json, issues);
    validate_optional_boolean_field(
        parsed_json, "daemon", "skip_marked_packets", "daemon.skip_marked_packets", issues);
    validate_optional_boolean_field(
        parsed_json, "daemon", "ppe_deoffload_quic_enabled",
        "daemon.ppe_deoffload_quic_enabled", issues);
    validate_optional_boolean_field(
        parsed_json, "daemon", "clear_dynamic_sets_on_apply",
        "daemon.clear_dynamic_sets_on_apply", issues);
    validate_optional_boolean_field(
        parsed_json, "daemon", "reuse_static_sets_on_runtime_refresh",
        "daemon.reuse_static_sets_on_runtime_refresh", issues);
    validate_optional_boolean_field(
        parsed_json, "daemon", "quic_video_priority",
        "daemon.quic_video_priority", issues);
    validate_optional_boolean_field(
        parsed_json, "daemon", "ttl_bypass_enabled",
        "daemon.ttl_bypass_enabled", issues);
    validate_optional_boolean_field(
        parsed_json, "daemon", "reconnect_unmarked_flows_on_routing_change",
        "daemon.reconnect_unmarked_flows_on_routing_change", issues);
    validate_optional_string_array_field(
        parsed_json,
        "daemon",
        "reconnect_owned_flows_on_routing_change_lists",
        "daemon.reconnect_owned_flows_on_routing_change_lists",
        issues);
    validate_optional_boolean_field(
        parsed_json, "daemon", "ipv6_enabled", "daemon.ipv6_enabled", issues);
    validate_optional_boolean_field(
        parsed_json, "dns", "firefox_doh_canary", "dns.firefox_doh_canary", issues);
    validate_route_rule_specs(parsed_json, issues);
    validate_route_inbound_interfaces(parsed_json, issues);
    validate_route_internal_vpn_servers(parsed_json, issues);
    validate_route_internal_vpn_services(parsed_json, issues);
    validate_list_refresh_fields(parsed_json, issues);
    validate_list_shrink_policy_fields(parsed_json, issues);

    if (!issues.empty()) {
        throw ConfigValidationError(std::move(issues));
    }

    try {
        cfg = parsed_json.get<Config>();
    } catch (const json::exception& e) {
        throw ConfigValidationError(std::vector<ConfigValidationIssue>{
            make_json_validation_issue("$", e.what(), e)
        });
    } catch (const std::exception& e) {
        throw ConfigValidationError(std::vector<ConfigValidationIssue>{
            make_json_validation_issue("$", e.what(), e)
        });
    }

    return cfg;
}

namespace {

constexpr int64_t kMaxUrltestUint32Value =
    static_cast<int64_t>(std::numeric_limits<uint32_t>::max());
constexpr int64_t kMaxUrltestGroupWeight =
    static_cast<int64_t>(std::numeric_limits<uint32_t>::max());
constexpr int64_t kMaxUrltestRetryAttempts = 1000;
constexpr int64_t kMaxCircuitFailureThreshold =
    static_cast<int64_t>(std::numeric_limits<int>::max());

void validate_optional_integer_range(
    std::vector<ConfigValidationIssue>& issues,
    const std::string& path,
    const std::optional<int64_t>& value,
    int64_t minimum,
    int64_t maximum) {
    if (!value.has_value()) {
        return;
    }

    if (*value < minimum || *value > maximum) {
        add_issue(
            issues,
            path,
            path + " must be between " + std::to_string(minimum) + " and " +
                std::to_string(maximum), "config.value.range",
            {{"min", std::to_string(minimum)}, {"max", std::to_string(maximum)}});
    }
}

struct UrltestReference {
    std::string target_tag;
    std::string path;
};

void validate_urltest_cycles(
    std::vector<ConfigValidationIssue>& issues,
    const std::map<std::string, std::vector<UrltestReference>>& graph) {
    enum class VisitState {
        unvisited,
        visiting,
        visited,
    };

    std::map<std::string, VisitState> states;
    for (const auto& [tag, unused] : graph) {
        (void)unused;
        states.emplace(tag, VisitState::unvisited);
    }

    struct VisitFrame {
        std::string tag;
        size_t next_reference{0};
    };

    for (const auto& [tag, unused] : graph) {
        (void)unused;
        if (states[tag] != VisitState::unvisited) {
            continue;
        }

        states[tag] = VisitState::visiting;
        std::vector<VisitFrame> stack{{tag, 0}};
        while (!stack.empty()) {
            auto& frame = stack.back();
            const auto& references = graph.at(frame.tag);
            if (frame.next_reference >= references.size()) {
                states[frame.tag] = VisitState::visited;
                stack.pop_back();
                continue;
            }

            const auto& reference = references[frame.next_reference++];
            const auto state_it = states.find(reference.target_tag);
            if (state_it == states.end()) {
                continue;
            }

            if (state_it->second == VisitState::visiting) {
                add_issue(
                    issues,
                    reference.path,
                    "Urltest outbound '" + frame.tag +
                        "' creates a cyclic reference to urltest outbound '" +
                        reference.target_tag + "'", "config.urltest.cycle");
                continue;
            }

            if (state_it->second == VisitState::unvisited) {
                state_it->second = VisitState::visiting;
                stack.push_back({reference.target_tag, 0});
            }
        }
    }
}

void validate_route_internal_vpn_servers(
    const json& root,
    std::vector<ConfigValidationIssue>& issues) {
    const auto route_it = root.find("route");
    if (route_it == root.end() || !route_it->is_object()) {
        return;
    }

    const auto servers_it = route_it->find("internal_vpn_servers");
    if (servers_it == route_it->end() || servers_it->is_null()) {
        return;
    }

    if (!servers_it->is_array()) {
        add_issue(
            issues,
            "route.internal_vpn_servers",
            "route.internal_vpn_servers must be an array of objects", "config.value.object_array");
        return;
    }

    if (servers_it->size() > MAX_INTERNAL_VPN_SERVERS) {
        add_issue(
            issues,
            "route.internal_vpn_servers",
            "route.internal_vpn_servers must not contain more than " +
                std::to_string(MAX_INTERNAL_VPN_SERVERS) + " entries", "config.value.too_many", {{"max", std::to_string(MAX_INTERNAL_VPN_SERVERS)}});
    }

    std::set<std::string> seen_interfaces;
    std::set<std::string> seen_ndms_ids;
    for (size_t index = 0; index < servers_it->size(); ++index) {
        const auto& server = servers_it->at(index);
        const std::string path =
            "route.internal_vpn_servers[" + std::to_string(index) + "]";
        if (!server.is_object()) {
            add_issue(issues, path, path + " must be an object", "config.value.object");
            continue;
        }

        const auto interface_it = server.find("interface");
        if (interface_it == server.end() || !interface_it->is_string()) {
            add_issue(
                issues,
                path + ".interface",
                path + ".interface must be a string", "config.value.string");
        } else {
            const std::string interface = interface_it->get<std::string>();
            if (!is_valid_iptables_interface_name(interface)) {
                add_issue(
                    issues,
                    path + ".interface",
                    iptables_interface_name_requirement(path + ".interface"), "config.interface.invalid");
            }
            if (!seen_interfaces.insert(interface).second) {
                add_issue(
                    issues,
                    path + ".interface",
                    path + ".interface duplicates interface '" + interface +
                        "'", "config.value.duplicate");
            }
        }

        const auto ndms_id_it = server.find("ndms_id");
        if (ndms_id_it != server.end() && !ndms_id_it->is_null()) {
            if (!ndms_id_it->is_string()) {
                add_issue(
                    issues,
                    path + ".ndms_id",
                    path + ".ndms_id must be a string", "config.value.string");
            } else {
                const std::string ndms_id =
                    ndms_id_it->get<std::string>();
                const auto summary = display_name::summarize_utf8(ndms_id);
                if (!summary.has_value()) {
                    add_issue(
                        issues,
                        path + ".ndms_id",
                        path + ".ndms_id must be valid UTF-8", "config.name.encoding");
                } else if (!summary->has_non_whitespace ||
                           trim_copy(ndms_id) != ndms_id) {
                    add_issue(
                        issues,
                        path + ".ndms_id",
                        path +
                            ".ndms_id must be a non-blank identifier without "
                            "surrounding whitespace", "config.identifier.whitespace");
                } else if (
                    summary->code_points >
                    MAX_NATIVE_INTERFACE_ID_CODE_POINTS) {
                    add_issue(
                        issues,
                        path + ".ndms_id",
                        path + ".ndms_id must not exceed " +
                            std::to_string(
                                MAX_NATIVE_INTERFACE_ID_CODE_POINTS) +
                            " Unicode code points", "config.name.too_long", {{"max", std::to_string(MAX_NATIVE_INTERFACE_ID_CODE_POINTS)}});
                } else if (summary->has_ascii_control) {
                    add_issue(
                        issues,
                        path + ".ndms_id",
                        path + ".ndms_id must not contain control characters", "config.name.controls");
                }
                if (!seen_ndms_ids.insert(ndms_id).second) {
                    add_issue(
                        issues,
                        path + ".ndms_id",
                        path + ".ndms_id duplicates native interface id '" +
                            ndms_id + "'", "config.value.duplicate");
                }
            }
        }

        const auto process_it = server.find("process_clients");
        if (process_it == server.end() || !process_it->is_boolean()) {
            add_issue(
                issues,
                path + ".process_clients",
                path + ".process_clients must be a boolean", "config.value.boolean");
        }
    }
}

void validate_route_internal_vpn_services(
    const json& root,
    std::vector<ConfigValidationIssue>& issues) {
    const auto route_it = root.find("route");
    if (route_it == root.end() || !route_it->is_object()) {
        return;
    }
    const auto services_it = route_it->find("internal_vpn_services");
    if (services_it == route_it->end() || services_it->is_null()) {
        return;
    }
    if (!services_it->is_array()) {
        add_issue(
            issues,
            "route.internal_vpn_services",
            "route.internal_vpn_services must be an array of objects", "config.value.object_array");
        return;
    }
    if (services_it->size() > MAX_INTERNAL_VPN_SERVICES) {
        add_issue(
            issues,
            "route.internal_vpn_services",
            "route.internal_vpn_services must not contain more than " +
                std::to_string(MAX_INTERNAL_VPN_SERVICES) + " entries", "config.value.too_many", {{"max", std::to_string(MAX_INTERNAL_VPN_SERVICES)}});
    }

    std::set<std::string> seen_ids;
    for (size_t index = 0; index < services_it->size(); ++index) {
        const auto& service = services_it->at(index);
        const std::string path =
            "route.internal_vpn_services[" + std::to_string(index) + "]";
        if (!service.is_object()) {
            add_issue(issues, path, path + " must be an object", "config.value.object");
            continue;
        }
        const auto id_it = service.find("service_id");
        if (id_it == service.end() || !id_it->is_string()) {
            add_issue(
                issues,
                path + ".service_id",
                path + ".service_id must be a string", "config.value.string");
        } else {
            const auto& id = id_it->get_ref<const std::string&>();
            if (!is_valid_internal_vpn_service_id(id)) {
                add_issue(
                    issues,
                    path + ".service_id",
                    path +
                        ".service_id must be 1-128 ASCII letters, digits, "
                        "dot, underscore, colon or hyphen", "config.vpn.service_id");
            } else if (!seen_ids.insert(id).second) {
                add_issue(
                    issues,
                    path + ".service_id",
                    path + ".service_id duplicates service id '" + id + "'", "config.value.duplicate");
            }
        }
        const auto process_it = service.find("process_clients");
        if (process_it == service.end() || !process_it->is_boolean()) {
            add_issue(
                issues,
                path + ".process_clients",
                path + ".process_clients must be a boolean", "config.value.boolean");
        }
    }
}

void validate_route_internal_vpn_servers(
    std::vector<ConfigValidationIssue>& issues,
    const std::optional<RouteConfig>& route) {
    if (!route.has_value() || !route->internal_vpn_servers.has_value()) {
        return;
    }

    const auto& servers = *route->internal_vpn_servers;
    if (servers.size() > MAX_INTERNAL_VPN_SERVERS) {
        add_issue(
            issues,
            "route.internal_vpn_servers",
            "route.internal_vpn_servers must not contain more than " +
                std::to_string(MAX_INTERNAL_VPN_SERVERS) + " entries", "config.value.too_many", {{"max", std::to_string(MAX_INTERNAL_VPN_SERVERS)}});
    }

    std::set<std::string> seen_interfaces;
    std::set<std::string> seen_ndms_ids;
    for (size_t index = 0; index < servers.size(); ++index) {
        const auto& server = servers[index];
        const std::string path =
            "route.internal_vpn_servers[" + std::to_string(index) +
            "].interface";
        if (!is_valid_iptables_interface_name(server.interface)) {
            add_issue(
                issues,
                path,
                iptables_interface_name_requirement(path), "config.interface.invalid");
        }
        if (!seen_interfaces.insert(server.interface).second) {
            add_issue(
                issues,
                path,
                path + " duplicates interface '" + server.interface + "'", "config.value.duplicate");
        }
        if (server.ndms_id.has_value()) {
            const std::string ndms_path =
                "route.internal_vpn_servers[" + std::to_string(index) +
                "].ndms_id";
            const auto summary =
                display_name::summarize_utf8(*server.ndms_id);
            if (!summary.has_value()) {
                add_issue(
                    issues, ndms_path, ndms_path + " must be valid UTF-8", "config.name.encoding");
            } else if (
                !summary->has_non_whitespace ||
                trim_copy(*server.ndms_id) != *server.ndms_id) {
                add_issue(
                    issues,
                    ndms_path,
                    ndms_path +
                        " must be a non-blank identifier without surrounding "
                        "whitespace", "config.identifier.whitespace");
            } else if (
                summary->code_points >
                MAX_NATIVE_INTERFACE_ID_CODE_POINTS) {
                add_issue(
                    issues,
                    ndms_path,
                    ndms_path + " must not exceed " +
                        std::to_string(MAX_NATIVE_INTERFACE_ID_CODE_POINTS) +
                        " Unicode code points", "config.name.too_long", {{"max", std::to_string(MAX_NATIVE_INTERFACE_ID_CODE_POINTS)}});
            } else if (summary->has_ascii_control) {
                add_issue(
                    issues,
                    ndms_path,
                    ndms_path + " must not contain control characters", "config.name.controls");
            }
            if (!seen_ndms_ids.insert(*server.ndms_id).second) {
                add_issue(
                    issues,
                    ndms_path,
                    ndms_path + " duplicates native interface id '" +
                        *server.ndms_id + "'", "config.value.duplicate");
            }
        }
    }
}

void validate_route_internal_vpn_services(
    std::vector<ConfigValidationIssue>& issues,
    const std::optional<RouteConfig>& route) {
    if (!route.has_value() || !route->internal_vpn_services.has_value()) {
        return;
    }
    const auto& services = *route->internal_vpn_services;
    if (services.size() > MAX_INTERNAL_VPN_SERVICES) {
        add_issue(
            issues,
            "route.internal_vpn_services",
            "route.internal_vpn_services must not contain more than " +
                std::to_string(MAX_INTERNAL_VPN_SERVICES) + " entries", "config.value.too_many", {{"max", std::to_string(MAX_INTERNAL_VPN_SERVICES)}});
    }
    std::set<std::string> seen_ids;
    for (size_t index = 0; index < services.size(); ++index) {
        const auto& service = services[index];
        const std::string path =
            "route.internal_vpn_services[" + std::to_string(index) +
            "].service_id";
        if (!is_valid_internal_vpn_service_id(service.service_id)) {
            add_issue(
                issues,
                path,
                path +
                    " must be 1-128 ASCII letters, digits, dot, underscore, "
                    "colon or hyphen", "config.vpn.service_id");
        } else if (!seen_ids.insert(service.service_id).second) {
            add_issue(
                issues,
                path,
                path + " duplicates service id '" + service.service_id + "'", "config.value.duplicate");
        }
    }
}

} // namespace

ListRefreshDetourMode effective_list_refresh_detour_mode(
    const ListConfig& list_config) {
    if (list_config.refresh_detour_mode.has_value()) {
        return *list_config.refresh_detour_mode;
    }
    if (list_config.detour.has_value() ||
        !list_config.fallback_detours.value_or(
             std::vector<std::string>{}).empty()) {
        return ListRefreshDetourMode::OVERRIDE;
    }
    return ListRefreshDetourMode::INHERIT;
}

std::vector<std::string> configured_list_refresh_detours(
    const ListRefreshConfig& refresh_config) {
    std::vector<std::string> detours;
    if (refresh_config.detour.has_value()) {
        detours.push_back(*refresh_config.detour);
    }
    const auto fallbacks = refresh_config.fallback_detours.value_or(
        std::vector<std::string>{});
    detours.insert(detours.end(), fallbacks.begin(), fallbacks.end());
    return detours;
}

std::vector<std::string> effective_list_refresh_detours(
    const Config& config,
    const ListConfig& list_config) {
    if (effective_list_refresh_detour_mode(list_config) ==
        ListRefreshDetourMode::OVERRIDE) {
        ListRefreshConfig override_config;
        override_config.detour = list_config.detour;
        override_config.fallback_detours = list_config.fallback_detours;
        return configured_list_refresh_detours(override_config);
    }
    return configured_list_refresh_detours(
        config.list_refresh.value_or(ListRefreshConfig{}));
}

void validate_config(const Config& cfg) {
    std::vector<ConfigValidationIssue> issues;

    if (cfg.schema_version > static_cast<std::int64_t>(kCurrentConfigSchemaVersion)) {
        throw ConfigSchemaVersionError(static_cast<std::uint64_t>(cfg.schema_version));
    }
    if (cfg.schema_version != static_cast<std::int64_t>(kCurrentConfigSchemaVersion)) {
        add_issue(issues, "schema_version",
                  "Configuration must be migrated to schema version " +
                      std::to_string(kCurrentConfigSchemaVersion) + " before validation", "config.schema_version.migration_required", {{"supported", std::to_string(kCurrentConfigSchemaVersion)}});
    }

    validate_ui_preferences(issues, cfg.ui_preferences);
    validate_route_internal_vpn_servers(issues, cfg.route);
    validate_route_internal_vpn_services(issues, cfg.route);

    if (cfg.daemon && cfg.daemon->firewall_verify_max_bytes.has_value() &&
        *cfg.daemon->firewall_verify_max_bytes < 0) {
        add_issue(issues, "daemon.firewall_verify_max_bytes",
                  "daemon.firewall_verify_max_bytes must be >= 0", "config.value.non_negative");
    }

    if (cfg.daemon && cfg.daemon->max_file_size_bytes.has_value() &&
        *cfg.daemon->max_file_size_bytes <= 0) {
        add_issue(issues, "daemon.max_file_size_bytes",
                  "daemon.max_file_size_bytes must be greater than 0", "config.value.positive");
    }

    constexpr int64_t kMaxIpsetMaxelem =
        static_cast<int64_t>(std::numeric_limits<uint32_t>::max());
    constexpr int64_t kMaxIpsetHashsize = int64_t{1} << 31;
    const auto validate_ipset_capacity = [
        &issues](const std::optional<int64_t>& value,
                 const char* path,
                 int64_t maximum) {
        if (value.has_value() && (*value < 1 || *value > maximum)) {
            add_issue(issues, path,
                      std::string(path) + " must be between 1 and " +
                          std::to_string(maximum), "config.value.range",
                      {{"min", "1"}, {"max", std::to_string(maximum)}});
        }
    };
    if (cfg.daemon) {
        validate_ipset_capacity(cfg.daemon->ipset_hashsize,
                                "daemon.ipset_hashsize",
                                kMaxIpsetHashsize);
        validate_ipset_capacity(cfg.daemon->ipset_maxelem,
                                "daemon.ipset_maxelem",
                                kMaxIpsetMaxelem);
    }

    if (cfg.lists_autoupdate) {
        const bool enabled = cfg.lists_autoupdate->enabled.value_or(false);
        const std::string cron = cfg.lists_autoupdate->cron.value_or("");
        if (enabled && cron.empty()) {
            add_issue(issues, "lists_autoupdate.cron",
                      "lists_autoupdate.cron is required when enabled", "config.value.required");
        }
        if (!cron.empty()) {
            try {
                cron_validate(cron);
            } catch (const std::invalid_argument& e) {
                add_issue(issues, "lists_autoupdate.cron",
                          std::string("lists_autoupdate.cron: ") + e.what(), "config.cron.invalid");
            }
        }
    }

    std::map<std::string, std::string> first_catalog_identity_paths;
    for (const auto& [name, list_cfg] : cfg.lists.value_or(std::map<std::string, ListConfig>{})) {
        const std::string list_path = name.empty() ? "lists" : "lists." + name;
        validate_tag(issues, list_path, "List name", name);
        if (list_cfg.source_format && !valid_list_source_format(*list_cfg.source_format)) {
            const auto path = list_path + ".source_format";
            add_issue(issues, path, path + " must be one of: text, json-array, yaml-payload",
                      "config.list.source_format");
        }
        validate_display_name(
            issues,
            list_path + ".display_name",
            "List display name",
            list_cfg.display_name);
        if (list_cfg.shrink_policy) {
            const auto& policy = *list_cfg.shrink_policy;
            if (policy.min_previous_entries && *policy.min_previous_entries < 0) {
                const auto path = list_path + ".shrink_policy.min_previous_entries";
                add_issue(issues, path, path + " must be >= 0", "config.value.non_negative");
            }
            if (policy.min_retained_fraction &&
                (!std::isfinite(*policy.min_retained_fraction) ||
                 *policy.min_retained_fraction < 0.0 || *policy.min_retained_fraction > 1.0)) {
                const auto path = list_path + ".shrink_policy.min_retained_fraction";
                add_issue(issues, path, path + " must be a finite number between 0 and 1",
                          "config.value.fraction");
            }
        }
        if (list_cfg.catalog_identity.has_value()) {
            const auto& identity = *list_cfg.catalog_identity;
            const bool valid =
                identity.size() == 64U &&
                std::all_of(
                    identity.begin(),
                    identity.end(),
                    [](const unsigned char character) {
                        return std::isdigit(character) != 0 ||
                               (character >= 'a' &&
                                character <= 'f');
                    });
            if (!valid) {
                add_issue(
                    issues,
                    list_path + ".catalog_identity",
                    list_path +
                        ".catalog_identity must be a lowercase SHA-256 digest", "config.catalog_identity.invalid");
            } else {
                const auto identity_path =
                    list_path + ".catalog_identity";
                const auto [first, inserted] =
                    first_catalog_identity_paths.emplace(
                        identity, identity_path);
                if (!inserted) {
                    add_issue(
                        issues,
                        identity_path,
                        identity_path +
                            " duplicates catalogue provenance first declared at " +
                            first->second, "config.value.duplicate");
                }
            }
        }

        const bool has_url = list_cfg.url.has_value();
        const bool has_file = list_cfg.file.has_value();
        const bool has_cidrs =
            list_cfg.ip_cidrs.has_value() && !list_cfg.ip_cidrs->empty();
        const bool has_domains =
            list_cfg.domains.has_value() && !list_cfg.domains->empty();
        if (!has_url && !has_file && !has_cidrs && !has_domains) {
            add_issue(issues, list_path,
                      "List '" + name +
                          "' must have at least one of: url, domains, ip_cidrs, file", "config.list.source_required");
        }
    }

    if (cfg.daemon &&
        cfg.daemon->reconnect_owned_flows_on_routing_change_lists.has_value()) {
        const auto& selected =
            *cfg.daemon->reconnect_owned_flows_on_routing_change_lists;
        constexpr std::size_t max_selected_lists = 128U;
        if (selected.size() > max_selected_lists) {
            add_issue(
                issues,
                "daemon.reconnect_owned_flows_on_routing_change_lists",
                "daemon.reconnect_owned_flows_on_routing_change_lists must "
                "not contain more than 128 entries", "config.value.too_many", {{"max", "128"}});
        }
        const auto lists = cfg.lists.value_or(
            std::map<std::string, ListConfig>{});
        std::set<std::string> seen;
        for (std::size_t index = 0; index < selected.size(); ++index) {
            const auto& list_name = selected[index];
            const auto path =
                "daemon.reconnect_owned_flows_on_routing_change_lists[" +
                std::to_string(index) + "]";
            if (!seen.insert(list_name).second) {
                add_issue(
                    issues,
                    path,
                    path + " duplicates list '" + list_name + "'", "config.value.duplicate");
            }
            if (lists.count(list_name) == 0U) {
                add_issue(
                    issues,
                    path,
                    path + " references unknown list '" + list_name + "'", "config.reference.list_missing");
            }
        }
    }

    const auto& outbounds = cfg.outbounds.value_or(std::vector<Outbound>{});
    std::map<std::string, const Outbound*> outbounds_by_tag;
    std::map<std::string, size_t> first_outbound_indexes;
    std::map<std::string, std::vector<UrltestReference>> urltest_graph;
    for (size_t outbound_index = 0; outbound_index < outbounds.size();
         ++outbound_index) {
        const auto& outbound = outbounds[outbound_index];
        const auto [first_index_it, inserted] =
            first_outbound_indexes.emplace(outbound.tag, outbound_index);
        if (!inserted) {
            const std::string path =
                "outbounds[" + std::to_string(outbound_index) + "].tag";
            add_issue(
                issues,
                path,
                path + " duplicates outbound tag '" + outbound.tag +
                    "' first declared at outbounds[" +
                    std::to_string(first_index_it->second) + "].tag", "config.value.duplicate");
        }

        outbounds_by_tag.emplace(outbound.tag, &outbound);
        if (outbound.type == OutboundType::URLTEST) {
            urltest_graph.emplace(outbound.tag, std::vector<UrltestReference>{});
        }
    }

    const auto validate_download_chain =
        [&](const std::optional<std::string>& primary,
            const std::vector<std::string>& fallbacks,
            const std::string& path) {
        if (!fallbacks.empty() && !primary.has_value()) {
            add_issue(
                issues,
                path + ".fallback_detours",
                path +
                    ".fallback_detours requires an explicit primary detour", "config.download.primary_required");
        }
        if (fallbacks.size() > 3U) {
            add_issue(
                issues,
                path + ".fallback_detours",
                path +
                    ".fallback_detours supports at most 3 entries", "config.value.too_many", {{"max", "3"}});
        }

        std::set<std::string> seen_detours;
        const auto validate_download_detour =
            [&](const std::string& tag, const std::string& detour_path) {
                if (tag.empty()) {
                    add_issue(
                        issues,
                        detour_path,
                        detour_path + " must not be empty", "config.value.required");
                    return;
                }
                if (!seen_detours.insert(tag).second) {
                    add_issue(
                        issues,
                        detour_path,
                        detour_path + " repeats outbound tag '" + tag + "'", "config.value.duplicate");
                    return;
                }

                const auto outbound_it = outbounds_by_tag.find(tag);
                if (outbound_it == outbounds_by_tag.end()) {
                    add_issue(
                        issues,
                        detour_path,
                        detour_path + ": unknown outbound tag '" + tag + "'", "config.reference.outbound_missing");
                    return;
                }
                const auto type = outbound_it->second->type;
                if (type != OutboundType::INTERFACE &&
                    type != OutboundType::TABLE &&
                    type != OutboundType::URLTEST) {
                    add_issue(
                        issues,
                        detour_path,
                        detour_path + ": outbound '" + tag +
                            "' has no routable download table", "config.outbound.routing_table_required");
                }
            };

        if (primary.has_value()) {
            validate_download_detour(
                *primary, path + ".detour");
        }
        for (std::size_t index = 0; index < fallbacks.size(); ++index) {
            validate_download_detour(
                fallbacks[index],
                path + ".fallback_detours[" +
                    std::to_string(index) + "]");
        }
    };

    if (cfg.list_refresh.has_value()) {
        validate_download_chain(
            cfg.list_refresh->detour,
            cfg.list_refresh->fallback_detours.value_or(
                std::vector<std::string>{}),
            "list_refresh");
    }

    for (const auto& [name, list_cfg] :
         cfg.lists.value_or(std::map<std::string, ListConfig>{})) {
        const std::string list_path =
            name.empty() ? "lists" : "lists." + name;
        const auto fallbacks = list_cfg.fallback_detours.value_or(
            std::vector<std::string>{});
        const bool has_local_chain =
            list_cfg.detour.has_value() || !fallbacks.empty();
        const auto mode = effective_list_refresh_detour_mode(list_cfg);

        if (list_cfg.refresh_detour_mode.has_value() &&
            !list_cfg.url.has_value()) {
            add_issue(
                issues,
                list_path + ".refresh_detour_mode",
                list_path +
                    ".refresh_detour_mode is only valid for URL-backed lists", "config.download.url_required");
        }
        if (mode == ListRefreshDetourMode::INHERIT && has_local_chain) {
            add_issue(
                issues,
                list_path + ".refresh_detour_mode",
                list_path +
                    " cannot inherit the global download route while local "
                    "detours are configured", "config.download.inherit_conflict");
        }
        if (mode == ListRefreshDetourMode::OVERRIDE &&
            !list_cfg.detour.has_value()) {
            add_issue(
                issues,
                list_path + ".detour",
                list_path +
                    ".detour is required when refresh_detour_mode is override", "config.value.required");
        }
        if (has_local_chain && !list_cfg.url.has_value()) {
            add_issue(
                issues,
                list_path + ".detour",
                list_path +
                    " download detours are only valid for URL-backed lists", "config.download.url_required");
        }

        if (has_local_chain ||
            mode == ListRefreshDetourMode::OVERRIDE) {
            validate_download_chain(
                list_cfg.detour, fallbacks, list_path);
        }
    }

    for (const auto& ob : outbounds) {
        validate_tag(issues, "outbounds." + ob.tag + ".tag", "Outbound tag", ob.tag);
        validate_display_name(
            issues,
            "outbounds." + ob.tag + ".display_name",
            "Outbound display name",
            ob.display_name);
        if (ob.type != OutboundType::URLTEST &&
            ob.conntrack_on_switch.has_value()) {
            add_issue(
                issues,
                "outbounds." + ob.tag + ".conntrack_on_switch",
                "conntrack_on_switch is only valid for urltest outbounds", "config.conntrack.urltest_only");
        }

        if (ob.type == OutboundType::INTERFACE) {
            const std::string iface = trim_copy(ob.interface.value_or(""));
            const std::string interface_path =
                "outbounds." + ob.tag + ".interface";
            if (iface.empty()) {
                add_issue(issues,
                          interface_path,
                          "Interface outbound '" + ob.tag +
                              "' requires a non-empty interface name", "config.value.required");
            } else if (!is_valid_iptables_interface_name(
                           ob.interface.value_or(""))) {
                add_issue(
                    issues,
                    interface_path,
                    iptables_interface_name_requirement(interface_path), "config.interface.invalid");
            }
            if (ob.gateway.has_value() && !is_valid_ipv4_address(*ob.gateway)) {
                add_issue(issues,
                          "outbounds." + ob.tag + ".gateway",
                          "Interface outbound '" + ob.tag +
                              "' gateway must be a valid IPv4 address", "config.address.ipv4");
            }
            if (ob.gateway6.has_value() && !is_valid_ipv6_address(*ob.gateway6)) {
                add_issue(issues,
                          "outbounds." + ob.tag + ".gateway6",
                          "Interface outbound '" + ob.tag +
                              "' gateway6 must be a valid IPv6 address", "config.address.ipv6");
            }
        }

        if (ob.type != OutboundType::URLTEST) continue;

        // delete_on_failure used to require selection_mode='priority', on the
        // reasoning that only a priority group has a notion of "failed away
        // from". That reasoning did not survive: a latency group retires an
        // unhealthy child for exactly the same reason, and since failure-only
        // cleanup became the unset default (see
        // should_cleanup_retired_urltest_flows) the restriction would have
        // forbidden writing down what the default already does.

        if (!ob.url.has_value() || ob.url->empty()) {
            add_issue(issues, "outbounds." + ob.tag + ".url",
                      "Urltest outbound '" + ob.tag + "' requires a URL", "config.value.required");
        } else if (!is_http_url(*ob.url)) {
            add_issue(issues, "outbounds." + ob.tag + ".url",
                      "Urltest URL must use the http or https scheme", "config.url.scheme");
        }

        const std::string outbound_path = "outbounds." + ob.tag;
        validate_optional_integer_range(
            issues,
            outbound_path + ".interval_ms",
            ob.interval_ms,
            1,
            kMaxUrltestUint32Value);
        validate_optional_integer_range(
            issues,
            outbound_path + ".probe_timeout_ms",
            ob.probe_timeout_ms,
            1,
            kMaxUrltestUint32Value);
        validate_optional_integer_range(
            issues,
            outbound_path + ".tolerance_ms",
            ob.tolerance_ms,
            0,
            kMaxUrltestUint32Value);

        if (ob.retry.has_value()) {
            validate_optional_integer_range(
                issues,
                outbound_path + ".retry.attempts",
                ob.retry->attempts,
                1,
                kMaxUrltestRetryAttempts);
            validate_optional_integer_range(
                issues,
                outbound_path + ".retry.interval_ms",
                ob.retry->interval_ms,
                0,
                kMaxUrltestUint32Value);
        }

        if (ob.circuit_breaker.has_value()) {
            validate_optional_integer_range(
                issues,
                outbound_path + ".circuit_breaker.failure_threshold",
                ob.circuit_breaker->failure_threshold,
                1,
                kMaxCircuitFailureThreshold);
            validate_optional_integer_range(
                issues,
                outbound_path + ".circuit_breaker.success_threshold",
                ob.circuit_breaker->success_threshold,
                1,
                kMaxUrltestUint32Value);
            validate_optional_integer_range(
                issues,
                outbound_path + ".circuit_breaker.timeout_ms",
                ob.circuit_breaker->timeout_ms,
                0,
                kMaxUrltestUint32Value);
            validate_optional_integer_range(
                issues,
                outbound_path + ".circuit_breaker.half_open_max_requests",
                ob.circuit_breaker->half_open_max_requests,
                1,
                kMaxUrltestUint32Value);
        }

        if (!ob.outbound_groups.has_value() || ob.outbound_groups->empty()) {
            add_issue(issues, "outbounds." + ob.tag + ".outbound_groups",
                      "Urltest outbound '" + ob.tag +
                          "' 'outbound_groups' array must not be empty", "config.value.non_empty_array");
            continue;
        }

        std::map<std::string, std::string> first_child_paths;
        for (size_t group_index = 0; group_index < ob.outbound_groups->size(); ++group_index) {
            const auto& group = ob.outbound_groups->at(group_index);
            const std::string group_path =
                "outbounds." + ob.tag + ".outbound_groups[" + std::to_string(group_index) + "]";

            if (group.outbounds.empty()) {
                add_issue(issues, group_path + ".outbounds",
                          "Urltest outbound '" + ob.tag +
                              "' outbound_group has empty 'outbounds' array", "config.value.non_empty_array");
            }

            validate_optional_integer_range(
                issues,
                group_path + ".weight",
                group.weight,
                1,
                kMaxUrltestGroupWeight);

            for (size_t child_index = 0; child_index < group.outbounds.size();
                 ++child_index) {
                const auto& ref_tag = group.outbounds[child_index];
                const std::string child_path =
                    group_path + ".outbounds[" + std::to_string(child_index) + "]";

                auto [first_path_it, inserted] =
                    first_child_paths.emplace(ref_tag, child_path);
                if (!inserted) {
                    add_issue(
                        issues,
                        child_path,
                        "Urltest outbound '" + ob.tag + "' repeats outbound '" +
                            ref_tag + "' first declared at " + first_path_it->second, "config.value.duplicate");
                }

                const auto target_it = outbounds_by_tag.find(ref_tag);
                if (target_it == outbounds_by_tag.end()) {
                    add_issue(
                        issues,
                        child_path,
                        "Urltest outbound '" + ob.tag +
                            "' references unknown outbound tag '" + ref_tag + "'", "config.reference.outbound_missing");
                    continue;
                }

                const auto& target = *target_it->second;
                // A group may also nest another group: routing follows the
                // chain of selections down to a leaf interface.
                if (target.type != OutboundType::INTERFACE &&
                    target.type != OutboundType::TABLE &&
                    target.type != OutboundType::BLACKHOLE &&
                    target.type != OutboundType::URLTEST) {
                    add_issue(
                        issues,
                        child_path,
                        "Urltest outbound '" + ob.tag +
                            "' references outbound '" + ref_tag +
                            "' which is not an interface, table, blackhole, "
                            "or urltest outbound", "config.urltest.child_type");
                }

                if (target.type == OutboundType::URLTEST) {
                    urltest_graph[ob.tag].push_back({ref_tag, child_path});
                }
            }
        }
    }
    validate_urltest_cycles(issues, urltest_graph);

    const auto list_names = collect_list_names(cfg);
    const auto outbound_tags = collect_outbound_tags(outbounds);
    const auto& route_rules =
        cfg.route.value_or(RouteConfig{}).rules.value_or(std::vector<RouteRule>{});
    std::map<std::string, size_t> first_route_rule_ids;
    for (size_t rule_index = 0; rule_index < route_rules.size(); ++rule_index) {
        const auto& rule = route_rules[rule_index];
        const std::string rule_path = "route.rules[" + std::to_string(rule_index) + "]";

        if (rule.id.has_value()) {
            validate_tag(
                issues,
                rule_path + ".id",
                "Route rule id",
                *rule.id);
            const auto [first_it, inserted] =
                first_route_rule_ids.emplace(*rule.id, rule_index);
            if (!inserted) {
                add_issue(
                    issues,
                    rule_path + ".id",
                    "Route rule id '" + *rule.id +
                        "' duplicates route.rules[" +
                        std::to_string(first_it->second) + "].id", "config.value.duplicate");
            }
        }
        validate_display_name(
            issues,
            rule_path + ".display_name",
            "Route rule display name",
            rule.display_name);

        validate_required_reference(issues,
                                    outbound_tags,
                                    rule_path + ".outbound",
                                    rule_path,
                                    rule.outbound,
                                    "outbound tag", "config.reference.outbound_missing");
        const auto failure_policy = rule.failure_policy.value_or(api::FailurePolicy::INHERIT);
        const auto routable_failure_target = [](OutboundType type) {
            return type == OutboundType::INTERFACE || type == OutboundType::URLTEST;
        };
        if (failure_policy != api::FailurePolicy::INHERIT) {
            const auto primary = outbounds_by_tag.find(rule.outbound);
            if (primary == outbounds_by_tag.end() &&
                outbounds_by_tag.find(trim_copy(rule.outbound)) != outbounds_by_tag.end()) {
                add_issue(issues, rule_path + ".outbound",
                          "A rule failure policy requires an exact configured primary outbound tag", "config.route.primary_exact");
            } else if (primary != outbounds_by_tag.end() &&
                       !routable_failure_target(primary->second->type)) {
                add_issue(issues, rule_path + ".failure_policy",
                          "A rule failure policy requires an interface or urltest primary outbound", "config.route.primary_routable");
            }
        }
        const auto fallback_tag = rule.fallback_outbound.value_or(std::string{});
        if (failure_policy == api::FailurePolicy::FALLBACK) {
            const std::string path = rule_path + ".fallback_outbound";
            const auto fallback = outbounds_by_tag.find(fallback_tag);
            if (fallback_tag.empty()) {
                add_issue(issues, path, path + " is required when failure_policy is fallback", "config.value.required");
            } else if (fallback == outbounds_by_tag.end()) {
                add_issue(issues, path, rule_path + " references unknown fallback outbound tag '" +
                                          fallback_tag + "'", "config.reference.outbound_missing");
            } else {
                if (fallback_tag == rule.outbound) {
                    add_issue(issues, path, "Fallback outbound must differ from the primary outbound", "config.route.fallback_different");
                }
                if (!routable_failure_target(fallback->second->type)) {
                    add_issue(issues, path, "Fallback outbound must be an interface or urltest outbound", "config.route.fallback_routable");
                }
            }
        } else if (!fallback_tag.empty()) {
            add_issue(issues, rule_path + ".fallback_outbound",
                      "fallback_outbound is only used when failure_policy is fallback", "config.route.fallback_mode");
        }
        validate_rule_list_references(issues, list_names, rule_path, route_rule_lists(rule));
    }

    const FwmarkConfig fwmark_cfg = cfg.fwmark.value_or(FwmarkConfig{});
    bool fwmark_start_valid = true;
    try {
        (void)parse_fwmark_start_or_throw(fwmark_cfg);
    } catch (const ConfigError& e) {
        fwmark_start_valid = false;
        add_issue(issues, "fwmark.start", e.what(), "config.fwmark.start_invalid");
    }

    uint32_t fwmark_mask = 0;
    bool fwmark_mask_valid = true;
    try {
        fwmark_mask = parse_fwmark_mask_or_throw(fwmark_cfg);
        validate_fwmark_mask(fwmark_mask);
    } catch (const ConfigError& e) {
        fwmark_mask_valid = false;
        add_issue(issues, "fwmark.mask", e.what(), "config.fwmark.mask_invalid");
    }

    if (fwmark_start_valid && fwmark_mask_valid) {
        try {
            (void)allocate_outbound_marks(fwmark_cfg, outbounds);
        } catch (const ConfigError& e) {
            add_issue(issues, "outbounds", e.what(), "config.fwmark.allocation");
        }
    }

    {
        const uint32_t table_start = static_cast<uint32_t>(
            cfg.iproute.value_or(IprouteConfig{}).table_start.value_or(150));
        if (is_reserved_table(table_start)) {
            add_issue(issues, "iproute.table_start",
                      "iproute.table_start " + std::to_string(table_start) +
                          " is reserved. Use a different value (e.g. 150).", "config.iproute.reserved");
        }
    }

    if (firewall_backend_preference(cfg) == FirewallBackendPreference::iptables) {
        for (size_t i = 0; i < route_rules.size(); ++i) {
            const auto& rule = route_rules[i];
            if (!route_rule_uses_unsupported_iptables_multiport_combo(rule)) {
                continue;
            }

            add_issue(
                issues,
                route_rule_unsupported_iptables_multiport_path(i, rule),
                "When you use port lists (e.g. 444,555) you can't combine src_port and dest_port condition. This is a xt_multiport module limitation. Consider using nftables firewall backend or create multiple rules.", "config.route.multiport_combo");
        }
    }

    if (cfg.dns.has_value()) {
        const auto& enforcement = cfg.dns->client_dns_enforcement;
        if (enforcement && !dns_clients::valid(enforcement->only_clients)) {
            add_issue(issues, "dns.client_dns_enforcement.only_clients",
                      "Specify 1 to 32 unique IPv4 or IPv6 device addresses without prefixes",
                      "config.dns.clients");
        } else if (enforcement && enforcement->device_servers) {
            try {
                (void)dns_clients::make_policy(*cfg.dns);
            } catch (const std::exception&) {
                add_issue(issues, "dns.client_dns_enforcement.device_servers",
                          "Choose DoH or an external static DNS server on port 53 matching the client address family",
                          "config.dns.device_server");
            }
        }
        const SystemInfo system_info = cached_system_info();
        const auto& dns_servers = cfg.dns->servers.value_or(std::vector<DnsServer>{});
        std::set<std::string> dns_server_tags;
        std::set<std::string> dns_server_identities;
        size_t keenetic_servers_count = 0;
        for (const auto& srv : dns_servers) {
            validate_tag(issues, "dns.servers." + srv.tag + ".tag", "DNS server tag", srv.tag);
            validate_display_name(
                issues,
                "dns.servers." + srv.tag + ".display_name",
                "DNS server display name",
                srv.display_name);
            if (srv.domains.has_value()) {
                for (size_t index = 0; index < srv.domains->size(); ++index) {
                    if (!ListParser::normalize_domain((*srv.domains)[index])) {
                        add_issue(
                            issues,
                            "dns.servers." + srv.tag + ".domains." +
                                std::to_string(index),
                            "Enter a DNS domain without a URL scheme, path or IP address", "config.dns.domain");
                    }
                }
            }
            if (!dns_server_tags.insert(srv.tag).second) {
                add_issue(issues, "dns.servers." + srv.tag + ".tag",
                          "Duplicate DNS server tag \"" + srv.tag + "\"", "config.value.duplicate");
            }

            const auto srv_type = srv.type.value_or(api::DnsServerType::STATIC);
            const std::string srv_addr = srv.address.value_or("");
            std::string srv_identity =
                std::to_string(static_cast<int>(srv_type)) + "|" + srv_addr;
            if (srv_type == api::DnsServerType::STATIC &&
                !srv_addr.empty()) {
                try {
                    const auto parsed =
                        parse_dns_address_str(srv_addr);
                    srv_identity =
                        std::to_string(static_cast<int>(srv_type)) + "|" +
                        parsed.ip + "|" + std::to_string(parsed.port);
                } catch (const DnsError& error) {
                    add_issue(
                        issues,
                        "dns.servers." + srv.tag + ".address",
                        error.what(), error.code());
                }
            }
            if (!dns_server_identities.insert(srv_identity).second) {
                add_issue(issues, "dns.servers." + srv.tag,
                          "DNS server \"" + srv.tag +
                              "\" duplicates an existing DNS server definition (same type/address)", "config.value.duplicate");
            }

            if (srv_type == api::DnsServerType::KEENETIC) {
                ++keenetic_servers_count;
#ifndef USE_KEENETIC_API
                add_issue(issues, "dns.servers." + srv.tag + ".type",
                          "dns.servers[\"" + srv.tag +
                              "\"].type='keenetic' requires build with USE_KEENETIC_API=ON", "config.dns.keenetic_build");
#endif
                const auto encrypted_dns_supported =
                    keenetic_version_supports_encrypted_dns(
                        system_info.os_version);
                if (system_info.os_type == "keenetic" &&
                    encrypted_dns_supported.has_value() &&
                    !*encrypted_dns_supported) {
                    add_issue(issues, "dns.servers." + srv.tag + ".type",
                              "dns.servers[\"" + srv.tag +
                                  "\"].type='keenetic' requires KeeneticOS 3.x or newer; detected " +
                                  system_info.os_version, "config.dns.keenetic_version");
                }
                if (srv.address.has_value() && !srv.address->empty()) {
                    add_issue(issues, "dns.servers." + srv.tag + ".address",
                              "dns.servers[\"" + srv.tag +
                                  "\"].address must not be set for type='keenetic' (resolved via RCI)", "config.dns.keenetic_address");
                }
            } else if (srv_type == api::DnsServerType::STATIC) {
                if (!srv.address.has_value() || srv.address->empty()) {
                    add_issue(issues, "dns.servers." + srv.tag + ".address",
                              "dns.servers[\"" + srv.tag +
                                  "\"].address is required for type='static'", "config.value.required");
                }
            } else if (srv_type != api::DnsServerType::DOH) {
                add_issue(issues, "dns.servers." + srv.tag + ".type",
                          "dns.servers[\"" + srv.tag +
                              "\"].type must be one of: static, keenetic, doh", "config.dns.type");
            }

            if (!srv.detour.has_value()) continue;

            const std::string& dtag = srv.detour.value();
            bool found = false;
            for (const auto& ob : outbounds) {
                if (ob.tag != dtag) {
                    continue;
                }

                found = true;
                if (ob.type == OutboundType::BLACKHOLE ||
                    ob.type == OutboundType::IGNORE) {
                    add_issue(
                        issues,
                        "dns.servers." + srv.tag + ".detour",
                        "dns.servers[\"" + srv.tag + "\"].detour: outbound \""
                            + dtag + "\" has no routing table", "config.outbound.routing_table_required");
                }
                break;
            }

            if (!found) {
                add_issue(
                    issues,
                    "dns.servers." + srv.tag + ".detour",
                    "dns.servers[\"" + srv.tag + "\"].detour: unknown outbound tag \""
                        + dtag + "\"", "config.reference.outbound_missing");
            }
        }
        try { (void)make_doh_plan(*cfg.dns); }
        catch (const DohPlanError& error) {
            add_issue(issues, error.path(), error.what(), error.code());
        }
        if (keenetic_servers_count > 1) {
            add_issue(
                issues,
                "dns.servers",
                "at most one dns.servers entry may use type='keenetic'", "config.dns.keenetic_limit");
        }

        if (cfg.dns->fallback.has_value()) {
            std::set<std::string> seen_fallback_tags;
            for (size_t i = 0; i < cfg.dns->fallback->size(); ++i) {
                const std::string& fallback_tag = (*cfg.dns->fallback)[i];
                const std::string path = "dns.fallback." + std::to_string(i);

                if (fallback_tag.empty()) {
                    add_issue(issues, path,
                              "dns.fallback[" + std::to_string(i) + "] must not be empty", "config.value.required");
                    continue;
                }

                if (!seen_fallback_tags.insert(fallback_tag).second) {
                    add_issue(issues, path,
                              "dns.fallback[" + std::to_string(i) +
                                  "] duplicates DNS server tag \"" + fallback_tag + "\"", "config.value.duplicate");
                }

                if (dns_server_tags.find(fallback_tag) == dns_server_tags.end()) {
                    add_issue(issues, path,
                              "dns.fallback[" + std::to_string(i) +
                                  "] references unknown DNS server tag \"" + fallback_tag + "\"", "config.reference.dns_server_missing");
                }
            }
        }

        if (cfg.dns->system_resolver.has_value()) {
            const auto& resolver = *cfg.dns->system_resolver;

            if (resolver.address.empty()) {
                add_issue(issues, "dns.system_resolver.address",
                          "dns.system_resolver.address must not be empty", "config.value.required");
            }
        } else {
            add_issue(issues, "dns.system_resolver",
                      "dns.system_resolver must be present", "config.value.required");
        }

        const auto dns_rules = cfg.dns->rules.value_or(std::vector<DnsRule>{});
        std::map<std::string, size_t> first_dns_rule_ids;
        for (size_t rule_index = 0; rule_index < dns_rules.size(); ++rule_index) {
            const auto& rule = dns_rules[rule_index];
            const std::string rule_path = "dns.rules[" + std::to_string(rule_index) + "]";

            if (rule.id.has_value()) {
                validate_tag(
                    issues,
                    rule_path + ".id",
                    "DNS rule id",
                    *rule.id);
                const auto [first_it, inserted] =
                    first_dns_rule_ids.emplace(*rule.id, rule_index);
                if (!inserted) {
                    add_issue(
                        issues,
                        rule_path + ".id",
                        rule_path + ".id duplicates DNS rule id '" +
                            *rule.id + "' first declared at dns.rules[" +
                            std::to_string(first_it->second) + "].id", "config.value.duplicate");
                }
            }
            validate_display_name(
                issues,
                rule_path + ".display_name",
                "DNS rule display name",
                rule.display_name);
            const auto rule_servers = dns_rule_server_tags(rule);
            if (rule_servers.empty()) {
                add_issue(issues, rule_path + ".servers",
                          "DNS rule must include at least one DNS server",
                          "config.value.non_empty_array");
            }
            if (rule.servers && rule.server &&
                (rule.servers->empty() || rule.servers->front() != *rule.server)) {
                add_issue(issues, rule_path + ".server",
                          "Legacy server must match the first servers entry",
                          "config.dns.rule_servers_conflict");
            }
            std::set<std::string> seen_rule_servers;
            for (size_t server_index = 0; server_index < rule_servers.size(); ++server_index) {
                const auto server_path = rule.servers
                    ? rule_path + ".servers[" + std::to_string(server_index) + "]"
                    : rule_path + ".server";
                validate_required_reference(issues, dns_server_tags, server_path,
                                            rule_path, rule_servers[server_index],
                                            "DNS server tag", "config.reference.dns_server_missing");
                if (!seen_rule_servers.insert(rule_servers[server_index]).second) {
                    add_issue(issues, server_path, "Duplicate DNS server in rule",
                              "config.value.duplicate");
                }
            }
            if (rule.list.empty()) {
                add_issue(issues,
                          rule_path + ".list",
                          rule_path + ".list must include at least one list name", "config.value.non_empty_array");
            } else {
                validate_rule_list_references(issues, list_names, rule_path, rule.list);
            }
        }

        if (cfg.dns->dns_test_server.has_value()) {
            try {
                const auto& test_cfg = *cfg.dns->dns_test_server;
                const std::string* answer_ip =
                    test_cfg.answer_ipv4 ? &*test_cfg.answer_ipv4 : nullptr;
                (void)parse_dns_probe_server_settings(test_cfg.listen, answer_ip);
            } catch (const std::exception& e) {
                add_issue(issues, "dns.dns_test_server",
                          std::string("dns.dns_test_server: ") + e.what(), "config.dns.probe_invalid");
            }
        }
    } else {
        add_issue(issues, "dns.system_resolver",
                  "dns.system_resolver must be present", "config.value.required");
    }

    // Deleting conntrack entries by a selected child's fwmark is safe only
    // when that mark belongs exclusively to one urltest selector. Otherwise a
    // failover could also terminate unrelated flows routed directly through
    // the same child. Preserve mode has no such ownership restriction.
    std::map<std::string, std::set<std::string>> urltest_parents_by_child;
    for (const auto& outbound : outbounds) {
        if (outbound.type != OutboundType::URLTEST ||
            !outbound.outbound_groups.has_value()) {
            continue;
        }
        for (const auto& group : *outbound.outbound_groups) {
            for (const auto& child_tag : group.outbounds) {
                urltest_parents_by_child[child_tag].insert(outbound.tag);
            }
        }
    }

    std::set<std::string> directly_routed_outbounds;
    for (const auto& rule : route_rules) {
        directly_routed_outbounds.insert(rule.outbound);
        if (rule.failure_policy == api::FailurePolicy::FALLBACK &&
            rule.fallback_outbound && !rule.fallback_outbound->empty()) {
            directly_routed_outbounds.insert(*rule.fallback_outbound);
        }
    }

    std::set<std::string> direct_dns_detours;
    if (cfg.dns.has_value()) {
        for (const auto& server :
             cfg.dns->servers.value_or(std::vector<DnsServer>{})) {
            if (server.detour.has_value()) {
                direct_dns_detours.insert(*server.detour);
            }
        }
    }

    std::set<std::string> direct_list_detours;
    for (const auto& [list_name, list] :
         cfg.lists.value_or(std::map<std::string, ListConfig>{})) {
        (void)list_name;
        if (!list.url.has_value()) {
            continue;
        }
        for (const auto& detour :
             effective_list_refresh_detours(cfg, list)) {
            direct_list_detours.insert(detour);
        }
    }

    for (const auto& outbound : outbounds) {
        const auto cleanup_mode =
            outbound.conntrack_on_switch.value_or(
                ConntrackOnSwitch::PRESERVE);
        if (outbound.type != OutboundType::URLTEST ||
            cleanup_mode == ConntrackOnSwitch::PRESERVE ||
            !outbound.outbound_groups.has_value()) {
            continue;
        }

        const std::string mode_path =
            "outbounds." + outbound.tag + ".conntrack_on_switch";
        const std::string mode_name =
            cleanup_mode == ConntrackOnSwitch::DELETE
                ? "delete"
                : "delete_on_failure";
        std::set<std::string> checked_children;
        for (const auto& group : *outbound.outbound_groups) {
            for (const auto& child_tag : group.outbounds) {
                if (!checked_children.insert(child_tag).second) {
                    continue;
                }

                const auto child_it = outbounds_by_tag.find(child_tag);
                if (child_it != outbounds_by_tag.end() &&
                    child_it->second->type == OutboundType::URLTEST) {
                    add_issue(
                        issues,
                        mode_path,
                        "conntrack_on_switch='" + mode_name +
                            "' does not support nested "
                        "urltest child '" + child_tag +
                            "'; use 'preserve' for nested selectors", "config.conntrack.nested");
                }

                // Failure-only cleanup deliberately targets every flow using
                // the failed physical child. Direct rules, DNS/list downloads
                // and another selector using that same failed child are not
                // collateral in this mode. Symmetric cleanup can also run
                // while the retired child is healthy (for example on
                // failback), so only that legacy mode requires exclusive
                // ownership.
                if (cleanup_mode != ConntrackOnSwitch::DELETE) {
                    continue;
                }

                const auto parents_it =
                    urltest_parents_by_child.find(child_tag);
                if (parents_it != urltest_parents_by_child.end() &&
                    parents_it->second.size() > 1) {
                    add_issue(
                        issues,
                        mode_path,
                        "conntrack_on_switch='" + mode_name +
                            "' requires exclusive child "
                        "marks, but outbound '" + child_tag +
                            "' is shared by multiple urltest selectors", "config.conntrack.shared_child");
                }
                if (directly_routed_outbounds.count(child_tag) > 0) {
                    add_issue(
                        issues,
                        mode_path,
                        "conntrack_on_switch='" + mode_name +
                            "' cannot use child '" +
                            child_tag +
                            "' because a routing rule also references it "
                            "directly", "config.conntrack.route_child");
                }
                if (direct_dns_detours.count(child_tag) > 0) {
                    add_issue(
                        issues,
                        mode_path,
                        "conntrack_on_switch='" + mode_name +
                            "' cannot use child '" +
                            child_tag +
                            "' because a DNS server also references it "
                            "directly", "config.conntrack.dns_child");
                }
                if (direct_list_detours.count(child_tag) > 0) {
                    add_issue(
                        issues,
                        mode_path,
                        "conntrack_on_switch='" + mode_name +
                            "' cannot use child '" + child_tag +
                            "' because a URL list download also references it "
                            "directly", "config.conntrack.list_child");
                }
            }
        }
    }

    if (!issues.empty()) {
        throw ConfigValidationError(std::move(issues));
    }
}

void normalize_changed_list_ip_cidrs(Config& candidate, const Config& previous) {
    if (!candidate.lists) return;
    std::map<std::string, std::vector<std::string>> prepared;
    std::vector<ConfigValidationIssue> issues;
    for (const auto& [name, list] : *candidate.lists) {
        if (!list.ip_cidrs) continue;
        if (previous.lists) {
            const auto old = previous.lists->find(name);
            if (old != previous.lists->end() && old->second.ip_cidrs == list.ip_cidrs) continue;
        }
        std::vector<std::string> normalized;
        std::set<std::string> seen;
        for (std::size_t index = 0; index < list.ip_cidrs->size(); ++index) {
            const auto& entry = list.ip_cidrs->at(index);
            const auto first = entry.find_first_not_of(" \t\r");
            if (first == std::string::npos || entry[first] == '#') continue;
            ListParser::IpCidrError reason;
            auto value = ListParser::normalize_ip_or_cidr(entry, &reason);
            if (!value) {
                const char* code = "";
                switch (reason) {
                case ListParser::IpCidrError::none: break;
                case ListParser::IpCidrError::leading_zeros:
                    code = "config.ip_cidr.leading_zeros";
                    break;
                case ListParser::IpCidrError::invalid_address:
                    code = "config.ip_cidr.invalid_address";
                    break;
                case ListParser::IpCidrError::invalid_prefix:
                    code = "config.ip_cidr.invalid_prefix";
                    break;
                }
                add_issue(issues, "lists." + name + ".ip_cidrs[" + std::to_string(index) + "]",
                          ListParser::ip_cidr_error_message(reason), code);
            } else if (seen.insert(*value).second) {
                normalized.push_back(std::move(*value));
            }
        }
        prepared.emplace(name, std::move(normalized));
    }
    if (!issues.empty()) throw ConfigValidationError(std::move(issues));
    for (auto& [name, entries] : prepared) candidate.lists->at(name).ip_cidrs = std::move(entries);
}

size_t max_file_size_bytes(const Config& config) {
    const auto bytes = config.daemon.value_or(DaemonConfig{})
                           .max_file_size_bytes.value_or(
                               static_cast<int64_t>(kDefaultMaxFileSizeBytes));
    return static_cast<size_t>(bytes);
}

FirewallBackendPreference firewall_backend_preference(const Config& config) {
    if (!config.daemon || !config.daemon->firewall_backend.has_value()) {
        return FirewallBackendPreference::auto_detect;
    }

    return to_firewall_backend_preference(*config.daemon->firewall_backend);
}

Config parse_and_validate_config(const std::string& json_str) {
    Config config = parse_config(json_str);
    validate_config(config);
    return config;
}

std::string serialize_config_document(const Config& config) {
    json document = config;
    (void)api::prune_config_json_for_persistence(document, config);
    return document.dump(1, '\t') + "\n";
}

OutboundMarkMap allocate_outbound_marks(const FwmarkConfig& fwmark_cfg,
                                         const std::vector<Outbound>& outbounds) {
    uint32_t mask  = parse_fwmark_mask_or_throw(fwmark_cfg);
    uint32_t start = parse_fwmark_start_or_throw(fwmark_cfg);

    validate_fwmark_mask(mask);

    uint32_t lowest_bit = mask & (~mask + 1);
    uint32_t step = lowest_bit;

    const uint32_t max_marks = fwmark_mask_mark_capacity(mask, start);

    std::vector<const Outbound*> routable_outbounds;
    routable_outbounds.reserve(outbounds.size());
    for (const auto& outbound : outbounds) {
        if (outbound.type == OutboundType::INTERFACE ||
            outbound.type == OutboundType::TABLE ||
            outbound.type == OutboundType::URLTEST) {
            routable_outbounds.push_back(&outbound);
        }
    }
    std::sort(
        routable_outbounds.begin(),
        routable_outbounds.end(),
        [](const Outbound* lhs, const Outbound* rhs) {
            return lhs->tag < rhs->tag;
        });

    OutboundMarkMap mark_map;
    uint32_t current_mark = start;
    uint32_t count = 0;

    for (const auto* outbound : routable_outbounds) {
        if (count >= max_marks) {
            throw ConfigError(
                "Too many routable outbounds: maximum " + std::to_string(max_marks) +
                " supported with current fwmark.mask");
        }

        mark_map[outbound->tag] = current_mark;
        current_mark += step;
        ++count;
    }

    return mark_map;
}

uint32_t fwmark_start_value(const FwmarkConfig& fwmark_cfg) {
    return parse_fwmark_start_or_throw(fwmark_cfg);
}

uint32_t fwmark_mask_value(const FwmarkConfig& fwmark_cfg) {
    const uint32_t mask = parse_fwmark_mask_or_throw(fwmark_cfg);
    validate_fwmark_mask(mask);
    return mask;
}

} // namespace keen_pbr3
