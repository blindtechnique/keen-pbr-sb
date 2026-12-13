#pragma once

#include "../health/tunnel_probe_automation.hpp"
#include "runtime_state_store.hpp"

#include <algorithm>

namespace keen_pbr3 {

// Resolve only from the published firewall, not a pending URLTest winner or
// tunnel_probe.outbound (the latter seeds a rule when it is first created).
inline TunnelProbeSetupResult resolve_applied_tunnel_probe_setup(
    const Config& config, const RuntimeStateSnapshot& runtime) {
    using Refusal = TunnelProbeRefusal;
    if (!config.tunnel_probe || !config.tunnel_probe->enabled.value_or(false)) {
        return {{}, Refusal::disabled};
    }
    const auto& list = config.tunnel_probe->list;
    if (!list || list->empty()) return {{}, Refusal::no_list_named};
    if (!config.route || !config.route->rules) return {{}, Refusal::no_active_list_route};
    if (!runtime.routing_runtime_active || runtime.runtime_state != RuntimeState::running ||
        !runtime.routing_inventory_complete || !runtime.routing_kernel_state_known) {
        return {{}, Refusal::route_unavailable};
    }

    const auto& firewall = runtime.firewall_state;
    const auto& states = firewall.get_rules();
    const auto& marks = firewall.get_outbound_marks();
    const auto& rules = *config.route->rules;
    std::optional<std::string> target;
    for (std::size_t index = 0; index < rules.size(); ++index) {
        const auto& rule = rules[index];
        const auto& lists = route_rule_lists(rule);
        if (!route_rule_enabled(rule) ||
            std::find(lists.begin(), lists.end(), *list) == lists.end()) continue;

        const auto state = std::find_if(states.begin(), states.end(),
            [index](const RuleState& s) { return s.rule_index == index; });
        if (state == states.end() || state->list_names != lists ||
            state->outbound_tag != rule.outbound || state->action_type != RuleActionType::Mark ||
            state->fwmark == 0) {
            return {{}, Refusal::route_unavailable};
        }
        // One host annotation affects both families. Never claim one path
        // covers two different marks or conflicting device-specific rules.
        if (state->fwmark_ipv6 && *state->fwmark_ipv6 != state->fwmark) {
            return {{}, Refusal::ambiguous_list_route};
        }
        const auto leaf = firewall.resolve_effective_outbound(*state);
        const auto mark = marks.find(leaf);
        if (mark == marks.end() || mark->second != state->fwmark) {
            return {{}, Refusal::route_unavailable};
        }
        if (target && *target != leaf) return {{}, Refusal::ambiguous_list_route};
        target = leaf;
    }
    if (!target) return {{}, Refusal::no_active_list_route};
    return resolve_tunnel_probe_setup(config, target);
}

} // namespace keen_pbr3
