#pragma once

#include "../health/tunnel_probe_automation.hpp"
#include "runtime_state_store.hpp"

#include <algorithm>
#include <ctime>

namespace keen_pbr3 {

// Resolve only from the published firewall, not a pending URLTest winner or
// tunnel_probe.outbound (the latter seeds a rule when it is first created).
inline TunnelProbeSetupResult resolve_applied_tunnel_probe_setup(
    const Config& config, const RuntimeStateSnapshot& runtime,
    std::time_t now = std::time(nullptr)) {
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
    std::optional<std::string> notice_tag;
    for (std::size_t index = 0; index < rules.size(); ++index) {
        const auto& rule = rules[index];
        const auto& lists = route_rule_lists(rule);
        if (!route_rule_enabled(rule) ||
            std::find(lists.begin(), lists.end(), *list) == lists.end()) continue;

        const auto state = std::find_if(states.begin(), states.end(),
            [index](const RuleState& s) { return s.rule_index == index; });
        if (state == states.end() || state->list_names != lists ||
            state->outbound_tag != rule.outbound) {
            return {{}, Refusal::route_unavailable};
        }
        // A scheduled sibling is harmless only once the firewall has actually
        // retired it. Never guess a winner while the boundary is publishing.
        if (!in_route_window(rule.active_window, now)) {
            if (state->action_type != RuleActionType::Skip)
                return {{}, Refusal::route_unavailable};
            continue;
        }
        if (state->action_type != RuleActionType::Mark || state->fwmark == 0) {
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
        if (!notice_tag) notice_tag = state->outbound_tag;
        else if (*notice_tag != state->outbound_tag) notice_tag->clear();
    }
    if (!target) return {{}, Refusal::no_active_list_route};
    auto result = resolve_tunnel_probe_setup(config, target);
    if (result.setup && config.outbounds) {
        const auto& tag = notice_tag && !notice_tag->empty() ? *notice_tag : *target;
        for (const auto& outbound : *config.outbounds) {
            if (outbound.tag != tag) continue;
            const auto& label = outbound.display_name;
            result.setup->notice_route = label && !label->empty() && label->size() <= 128
                ? *label : tag;
            break;
        }
    }
    return result;
}

} // namespace keen_pbr3
