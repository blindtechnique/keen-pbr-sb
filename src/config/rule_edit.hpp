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

inline bool only_existing_rules_changed(const Config& base, const Config& next) {
    if (!base.route || !next.route || !base.route->rules || !next.route->rules ||
        base.route->rules->size() != next.route->rules->size()) return false;
    bool changed = false;
    for (std::size_t i = 0; i < next.route->rules->size(); ++i) {
        const auto& a = base.route->rules->at(i);
        const auto& b = next.route->rules->at(i);
        // The panel materializes defaults (enabled=true and list=[]) when
        // saving older rules. Compare exactly what the generators consume.
        if (a.id != b.id || route_rule_lists(a) != route_rule_lists(b) ||
            route_rule_enabled(a) != route_rule_enabled(b) ||
            a._config_unknown_fields != b._config_unknown_fields) return false;
        changed = changed || nlohmann::json(a) != nlohmann::json(b);
    }
    return changed && base.schema_version == next.schema_version &&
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

// A direct (draftless) save may take the rules-only path only for this
// narrow delta. Preserve rule order, optional fields and unknown extensions.
inline bool single_list_switch(const Config& base, const Config& next) {
    if (!base.route || !next.route || !base.route->rules || !next.route->rules ||
        !base.lists || !base.outbounds ||
        base.route->rules->size() != next.route->rules->size()) return false;
    bool found = false;
    for (std::size_t i = 0; i < base.route->rules->size(); ++i) {
        const auto& a = base.route->rules->at(i);
        const auto& b = next.route->rules->at(i);
        if (a.outbound == b.outbound) {
            if (nlohmann::json(a) != nlohmann::json(b)) return false;
            continue;
        }
        const auto& names = route_rule_lists(a);
        if (found || !a.id || a.id->empty() || !route_rule_enabled(a) ||
            names.size() != 1 || !base.lists->count(names.front())) return false;
        const auto configured = [&](const std::string& tag) {
            return std::any_of(base.outbounds->begin(), base.outbounds->end(),
                [&](const auto& outbound) { return outbound.tag == tag; });
        };
        if (!configured(a.outbound) || !configured(b.outbound)) return false;
        auto switched = a;
        switched.outbound = b.outbound;
        if (nlohmann::json(switched) != nlohmann::json(b)) return false;
        found = true;
    }
    return found && only_existing_rules_changed(base, next);
}

} // namespace keen_pbr3::rule_edit
