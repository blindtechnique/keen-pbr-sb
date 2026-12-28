#pragma once

#include "runtime_firewall_core_publication.hpp"
#include "runtime_recovery_policy.hpp"
#include "../firewall/firewall_runtime.hpp"
#include <algorithm>
#include <iterator>

namespace keen_pbr3 {

// Walk the sorted map once. A list can have hundreds of tracked destinations;
// comparing both ways previously visited every unchanged destination twice.
inline std::set<std::string> changed_list_coverage(
    const AppliedListContentState& before, const AppliedListContentState& after) {
    std::set<std::string> changed;
    auto old = before.static_destinations.begin();
    const auto end = before.static_destinations.end();
    for (const auto& [name, entries] : after.static_destinations) {
        while (old != end && old->first < name) {
            changed.insert(old->first);
            ++old;
        }
        if (old == end || name != old->first) {
            changed.insert(name);
        } else {
            if (old->second != entries) changed.insert(name);
            ++old;
        }
    }
    for (; old != end; ++old) changed.insert(old->first);
    const auto compare = [&](const auto& a, const auto& b) {
        std::set_symmetric_difference(a.begin(), a.end(), b.begin(), b.end(),
                                      std::inserter(changed, changed.end()));
    };
    compare(before.domain_entry_lists, after.domain_entry_lists);
    compare(before.truncated_static_destination_lists, after.truncated_static_destination_lists);
    return changed;
}

struct ConfigTransitionCleanupPlan final {
    bool forwarded_scope_exact{false};
    std::vector<std::string> native_source_cleanup_cidrs;
    ConntrackDestinationRetirementCoverage normal_retirement;
    ConntrackDestinationRetirementCoverage aggressive_retirement;
};

inline ConfigTransitionCleanupPlan prepare_config_transition_cleanup_plan(
    bool previous_runtime_active,
    const Config& previous_config,
    const std::vector<RuleState>& previous_rules,
    const AppliedListContentState& previous_list_content,
    const std::vector<FirewallSourceEgressSnatSelector>&
        previous_native_snat_selectors,
    const std::vector<InternalVpnServer>& previous_internal_vpn_servers,
    const std::vector<InternalVpnRuntimeTarget>&
        previous_internal_vpn_targets,
    const Config& next_config,
    const RuntimeFirewallCorePublication&
        next_publication) {
    ConfigTransitionCleanupPlan result;
    const bool previous_forwarded_scope_restricted =
        config_forwarded_scope_restricted(
            previous_config,
            previous_internal_vpn_servers,
            previous_internal_vpn_targets);
    const bool next_forwarded_scope_restricted =
        config_forwarded_scope_restricted(
            next_config,
            next_publication.internal_vpn_servers,
            next_publication.internal_vpn_service_targets);
    result.forwarded_scope_exact = !next_forwarded_scope_restricted;
    result.native_source_cleanup_cidrs =
        changed_native_vpn_direct_egress_source_cidrs(
            previous_native_snat_selectors,
            next_publication.native_vpn_direct_egress_snat_selectors);

    if (!previous_runtime_active ||
        !reconnect_unmarked_flows_on_routing_change_enabled(next_config)) {
        return result;
    }

    const auto previous_owned_lists =
        reconnect_owned_flows_on_routing_change_list_names(previous_config);
    const auto next_owned_lists =
        reconnect_owned_flows_on_routing_change_list_names(next_config);
    std::set<std::string> newly_enabled_owned_lists;
    std::set_difference(
        next_owned_lists.begin(),
        next_owned_lists.end(),
        previous_owned_lists.begin(),
        previous_owned_lists.end(),
        std::inserter(
            newly_enabled_owned_lists,
            newly_enabled_owned_lists.end()));

    const auto changed_list_names = changed_list_coverage(
        previous_list_content, next_publication.list_content_state);
    const std::vector<RuleState> no_previous_rules;
    const auto& comparison_rules =
        previous_forwarded_scope_restricted &&
            !next_forwarded_scope_restricted
        ? no_previous_rules
        : previous_rules;
    const auto normal_plan =
        plan_conntrack_destination_retirement(
            comparison_rules,
            next_publication.rules,
            changed_list_names);
    result.normal_retirement =
        merge_conntrack_destination_retirement_coverage(
            collect_conntrack_destination_retirement_coverage(
                normal_plan,
                next_publication.list_content_state),
            collect_conntrack_destination_retirement_coverage(
                normal_plan,
                previous_list_content));

    const auto owned_reconnect_lists =
        plan_conntrack_owned_destination_reconnect(
            previous_rules,
            next_publication.rules,
            next_owned_lists,
            changed_list_names,
            newly_enabled_owned_lists);
    if (!owned_reconnect_lists.empty()) {
        const auto owned_plan =
            destination_retirement_plan_for_lists(
                owned_reconnect_lists);
        result.aggressive_retirement =
            merge_conntrack_destination_retirement_coverage(
                collect_conntrack_destination_retirement_coverage(
                    owned_plan,
                    next_publication.list_content_state),
                collect_conntrack_destination_retirement_coverage(
                    owned_plan,
                    previous_list_content));
    }
    return result;
}

} // namespace keen_pbr3
