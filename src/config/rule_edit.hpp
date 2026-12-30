#pragma once

#include "config.hpp"

#include <algorithm>
#include <tuple>

namespace keen_pbr3::rule_edit {

template<class T>
inline bool same_section(const std::optional<T>& a, const std::optional<T>& b) {
    if (!a || !b) return a.has_value() == b.has_value();
    return nlohmann::json(*a) == nlohmann::json(*b);
}

inline bool same_lists(const Config& base, const Config& next) {
    if (!base.lists || !next.lists) {
        return base.lists.has_value() == next.lists.has_value();
    }
    if (base.lists->size() != next.lists->size()) return false;
    // Avoid constructing two JSON trees for potentially large inline lists.
    const auto fields = [](const ListConfig& list) {
        return std::tie(list.catalog_identity, list.detour, list.display_name,
                        list.domains, list.fallback_detours, list.file, list.ip_cidrs,
                        list.refresh_detour_mode, list.source_format, list.ttl_ms,
                        list.url, list._config_unknown_fields);
    };
    auto old = base.lists->begin();
    for (const auto& [name, list] : *next.lists) {
        if (old->first != name || fields(old->second) != fields(list) ||
            !same_section(old->second.shrink_policy, list.shrink_policy)) {
            return false;
        }
        ++old;
    }
    return true;
}

// Bind every generated field so a schema extension fails compilation here
// rather than silently widening the single-switch shortcut. Keep optional
// defaults and opaque fields distinct; only the outbound is compared separately.
inline auto rule_fields_except_outbound(const RouteRule& rule) {
    const auto& [window, dest, dport, label, dscp, enabled, failure, fallback, id,
                 lists, outbound, proto, source, sport, extensions] = rule;
    (void)outbound;
    return std::tie(window, dest, dport, label, dscp, enabled, failure, fallback, id,
                    lists, proto, source, sport, extensions);
}

inline bool same_non_rule_sections(const Config& base, const Config& next) {
    return base.route && next.route && base.schema_version == next.schema_version &&
        base._config_unknown_fields == next._config_unknown_fields &&
        base.route->_config_unknown_fields == next.route->_config_unknown_fields &&
        base.route->inbound_interfaces == next.route->inbound_interfaces &&
        same_section(base.route->internal_vpn_services, next.route->internal_vpn_services) &&
        same_section(base.route->internal_vpn_servers, next.route->internal_vpn_servers) &&
        same_section(base.daemon, next.daemon) && same_section(base.dns, next.dns) &&
        same_section(base.outbounds, next.outbounds) && same_section(base.fwmark, next.fwmark) &&
        same_section(base.iproute, next.iproute) && same_section(base.api, next.api) &&
        same_section(base.list_refresh, next.list_refresh) &&
        same_section(base.lists_autoupdate, next.lists_autoupdate) &&
        same_section(base.tunnel_probe, next.tunnel_probe) &&
        same_section(base.ui_preferences, next.ui_preferences) && same_lists(base, next);
}

inline bool comparable_rules(const Config& base, const Config& next) {
    return base.route && next.route && base.route->rules && next.route->rules &&
           base.route->rules->size() == next.route->rules->size();
}

inline bool only_existing_rules_changed(const Config& base, const Config& next) {
    if (!comparable_rules(base, next)) return false;
    bool changed = false;
    for (std::size_t i = 0; i < next.route->rules->size(); ++i) {
        const auto& a = base.route->rules->at(i);
        const auto& b = next.route->rules->at(i);
        // The panel materializes defaults (enabled=true and list=[]) when
        // saving older rules. Compare exactly what the generators consume.
        if (a.id != b.id || a.active_window != b.active_window ||
            route_rule_lists(a) != route_rule_lists(b) ||
            route_rule_enabled(a) != route_rule_enabled(b) ||
            a._config_unknown_fields != b._config_unknown_fields) return false;
        changed = changed || a.outbound != b.outbound ||
                  rule_fields_except_outbound(a) != rule_fields_except_outbound(b);
    }
    return changed && same_non_rule_sections(base, next);
}

// A direct (draftless) save may take the rules-only path only for this
// narrow delta. Preserve rule order, optional fields and unknown extensions.
inline std::size_t switched_list_count(const Config& base, const Config& next) {
    if (!comparable_rules(base, next) || !base.lists || !base.outbounds) return 0;
    std::size_t count = 0;
    for (std::size_t i = 0; i < base.route->rules->size(); ++i) {
        const auto& a = base.route->rules->at(i);
        const auto& b = next.route->rules->at(i);
        if (rule_fields_except_outbound(a) != rule_fields_except_outbound(b)) return 0;
        if (a.outbound == b.outbound) continue;
        const auto& names = route_rule_lists(a);
        if (!a.id || a.id->empty() || !route_rule_enabled(a) ||
            names.size() != 1 || !base.lists->count(names.front())) return 0;
        const auto configured = [&](const std::string& tag) {
            return std::any_of(base.outbounds->begin(), base.outbounds->end(),
                [&](const auto& outbound) { return outbound.tag == tag; });
        };
        if (!configured(a.outbound) || !configured(b.outbound)) return 0;
        ++count;
    }
    return count && same_non_rule_sections(base, next) ? count : 0;
}

// History can elide the general diff only for exactly one changed rule.
inline bool single_list_switch(const Config& base, const Config& next) {
    return switched_list_count(base, next) == 1;
}

} // namespace keen_pbr3::rule_edit
