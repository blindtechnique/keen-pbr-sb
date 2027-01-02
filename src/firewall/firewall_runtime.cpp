#include "firewall_runtime.hpp"
#include "../log/apply_timings.hpp"
#include "../intercept/intercept_cleanup.hpp"
#include "interception_rules.hpp"
#include "../config/dns_learning.hpp"
#include "../config/device_dns.hpp"
#include "../runtime/nfqws_runtime_contract.hpp"

#include "../runtime/meta_udp_443_policy.hpp"

#include "../config/routing_state.hpp"
#include "../dns/dns_router.hpp"
#include "../lists/list_entry_visitor.hpp"
#include "../lists/list_set_usage.hpp"
#include "../lists/list_streamer.hpp"
#include "../runtime/udp_call_affinity.hpp"
#include "../util/ipv6_support.hpp"
#include "../util/network_routes.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace keen_pbr3 {

namespace {

std::optional<uint32_t> canonical_ipset_hashsize(
    const std::optional<int64_t>& value) {
    const int64_t effective = value.value_or(1024);
    if (effective < 1 ||
        effective > std::numeric_limits<uint32_t>::max()) {
        return std::nullopt;
    }
    return normalize_ipset_hashsize(static_cast<uint32_t>(effective));
}

bool ipset_hashsize_changed(const std::optional<int64_t>& current,
                            const std::optional<int64_t>& candidate) {
    const auto current_canonical = canonical_ipset_hashsize(current);
    const auto candidate_canonical = canonical_ipset_hashsize(candidate);
    if (current_canonical.has_value() && candidate_canonical.has_value()) {
        return current_canonical != candidate_canonical;
    }
    return current != candidate;
}

bool ipset_maxelem_changed(const std::optional<int64_t>& current,
                           const std::optional<int64_t>& candidate) {
    return current.value_or(65536) != candidate.value_or(65536);
}

const Outbound* find_outbound_by_tag(const std::vector<Outbound>& outbounds,
                                     const std::string& tag) {
    for (const auto& outbound : outbounds) {
        if (outbound.tag == tag) {
            return &outbound;
        }
    }
    return nullptr;
}

// Selection-independent closure: a group's backup must be usable as soon as
// routing selects it, not after a second firewall apply. Visit each tag once
// so shared subgroups and malformed cycles cannot duplicate/explode the walk.
std::vector<const Outbound*> reachable_tunnel_outbounds(
    const std::vector<Outbound>& outbounds,
    const Outbound& root) {
    std::vector<const Outbound*> result;
    std::vector<const Outbound*> pending{&root};
    std::set<std::string> visited;
    while (!pending.empty()) {
        const auto* outbound = pending.back();
        pending.pop_back();
        if (!visited.insert(outbound->tag).second ||
            (outbound->type != OutboundType::INTERFACE &&
             outbound->type != OutboundType::URLTEST)) {
            continue;
        }
        result.push_back(outbound);
        if (outbound->type != OutboundType::URLTEST ||
            !outbound->outbound_groups) {
            continue;
        }
        for (const auto& group : *outbound->outbound_groups) {
            for (const auto& tag : group.outbounds) {
                if (const auto* child = find_outbound_by_tag(outbounds, tag)) {
                    pending.push_back(child);
                }
            }
        }
    }
    return result;
}

// Under RulesOnly a list's usage comes from the last committed transaction
// rather than from reading the list. Before trusting it, the realized rule
// state is checked to still describe this rule and list: a reuse planned from
// state that no longer matches would name sets the kernel does not hold.
ListSetUsage reused_list_set_usage(
    const PreviousRuntimeFirewall& previous,
    std::size_t rule_index,
    const std::string& list_name) {
    if (previous.rule_states == nullptr ||
        rule_index >= previous.rule_states->size()) {
        throw FirewallRulesOnlyError(
            "no realized firewall state is available for route rule " +
            std::to_string(rule_index) + " list " + list_name);
    }
    const RuleState& realized = previous.rule_states->at(rule_index);
    if (realized.rule_index != rule_index ||
        std::find(realized.list_names.begin(),
                  realized.list_names.end(),
                  list_name) == realized.list_names.end()) {
        throw FirewallRulesOnlyError(
            "realized firewall state does not contain route rule " +
            std::to_string(rule_index) + " list " + list_name);
    }
    if (previous.list_usage == nullptr) {
        throw FirewallRulesOnlyError(
            "no applied list usage is available to reuse");
    }
    const auto usage = previous.list_usage->find(list_name);
    if (usage == previous.list_usage->end()) {
        throw FirewallRulesOnlyError(
            "applied list usage has no entry for list " + list_name);
    }
    // Planning needs only flags and the timeout. The exact retirement
    // samples stay in previous.list_usage and are published at commit.
    const auto& info = usage->second;
    return ListSetUsage{info.has_static_entries, info.has_domain_entries,
                        info.has_static_ipv4_entries, info.has_static_ipv6_entries,
                        info.dynamic_timeout, {}, info.static_destinations_truncated};
}

bool needs_native_vpn_direct_egress_snat(std::string_view stable_id) {
    constexpr std::string_view kSstpServiceId{
        "ndms-service:sstp-server"};
    constexpr std::string_view kOpenConnectServiceId{
        "ndms-service:oc-server"};
    constexpr std::string_view kL2tpServicePrefix{
        "ndms-crypto-map:l2tp:"};
    constexpr std::string_view kIkev1ServicePrefix{
        "ndms-crypto-map:ikev1:"};

    if (stable_id == kSstpServiceId ||
        stable_id == kOpenConnectServiceId) {
        return true;
    }
    const auto has_nonempty_suffix =
        [stable_id](std::string_view prefix) {
            return stable_id.size() > prefix.size() &&
                   stable_id.compare(0, prefix.size(), prefix) == 0;
        };
    return has_nonempty_suffix(kL2tpServicePrefix) ||
           has_nonempty_suffix(kIkev1ServicePrefix);
}

} // namespace

bool config_forwarded_scope_restricted(
    const Config& config,
    const std::vector<InternalVpnServer>& internal_vpn_servers,
    const std::vector<InternalVpnRuntimeTarget>& internal_vpn_targets) {
    const auto& route = config.route;
    const bool explicit_inbound_scope = route && route->inbound_interfaces &&
        !route->inbound_interfaces->empty();
    const bool native_vpn_bypass = std::any_of(
        internal_vpn_servers.begin(),
        internal_vpn_servers.end(),
        [](const InternalVpnServer& server) {
            return !server.process_clients;
        }) || std::any_of(
        internal_vpn_targets.begin(),
        internal_vpn_targets.end(),
        [](const InternalVpnRuntimeTarget& target) {
            return internal_vpn_target_bypasses_routing(target);
        });
    return explicit_inbound_scope || native_vpn_bypass;
}

FirewallConfigApplyPolicy firewall_config_apply_policy(
    FirewallBackend backend,
    const Config& current,
    const Config& candidate) {
    if (backend != FirewallBackend::iptables) {
        return {};
    }

    const auto current_daemon = current.daemon.value_or(DaemonConfig{});
    const auto candidate_daemon = candidate.daemon.value_or(DaemonConfig{});
    if (!ipset_hashsize_changed(current_daemon.ipset_hashsize,
                                candidate_daemon.ipset_hashsize) &&
        !ipset_maxelem_changed(current_daemon.ipset_maxelem,
                               candidate_daemon.ipset_maxelem)) {
        return {};
    }

    return {FirewallApplyMode::Destructive, true};
}

PpeDeoffloadDesired ppe_deoffload_desired_from_observation(
    PpeDeoffloadMode mode,
    bool quic_enabled,
    const NfqwsPpeRuntimeContractObservation& observation) {
    PpeDeoffloadDesired desired;
    desired.mode = mode;
    desired.quic_enabled = quic_enabled;
    if (desired.mode == PpeDeoffloadMode::off) return desired;

    desired.nfqueue_active = observation.available;
    desired.strategy_ports_available = observation.available;
    desired.runtime_contract_detail = observation.diagnostic;
    if (!observation.available) return desired;

    desired.nfqueue_number = observation.contract.queue_number;
    for (const auto& range : observation.contract.tcp_ranges) {
        desired.tcp_ports.push_back(
            range.first == range.last
                ? std::to_string(range.first)
                : std::to_string(range.first) + ":" +
                      std::to_string(range.last));
    }
    desired.quic_443_active = observation.contract.quic_udp_443;
    return desired;
}

PpeDeoffloadDesired ppe_deoffload_desired_from_observation(
    const Config& config,
    const NfqwsPpeRuntimeContractObservation& observation) {
    const auto daemon_config = config.daemon.value_or(DaemonConfig{});
    return ppe_deoffload_desired_from_observation(
        daemon_config.ppe_deoffload_mode.value_or(
            api::PpeDeoffloadMode::OFF) == api::PpeDeoffloadMode::AUTO
            ? PpeDeoffloadMode::automatic
            : PpeDeoffloadMode::off,
        daemon_config.ppe_deoffload_quic_enabled.value_or(false),
        observation);
}

PpeDeoffloadDesired observe_ppe_deoffload_desired(
    PpeDeoffloadMode mode,
    bool quic_enabled) {
    if (mode == PpeDeoffloadMode::off) {
        return ppe_deoffload_desired_from_observation(
            mode, quic_enabled, {});
    }
    return ppe_deoffload_desired_from_observation(
        mode, quic_enabled, observe_nfqws_ppe_runtime_contract());
}

PpeDeoffloadDesired observe_ppe_deoffload_desired(const Config& config) {
    const auto daemon_config = config.daemon.value_or(DaemonConfig{});
    if (daemon_config.ppe_deoffload_mode.value_or(
            api::PpeDeoffloadMode::OFF) != api::PpeDeoffloadMode::AUTO) {
        // Preserve the explicit no-observation contract for mode=off.
        return ppe_deoffload_desired_from_observation(config, {});
    }
    return ppe_deoffload_desired_from_observation(
        config, observe_nfqws_ppe_runtime_contract());
}

std::vector<FirewallNativeForwardSelector>
select_openconnect_forward_selectors(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::vector<InternalVpnRuntimeTarget>& internal_vpn_targets,
    bool ipv6_enabled) {
    if (!config.outbounds || !config.route || !config.route->rules) {
        return {};
    }
    const auto& outbounds = *config.outbounds;
    std::set<std::string> referenced_tags;
    const auto add_referenced_path = [&](const std::string& tag) {
        const auto* root = find_outbound_by_tag(outbounds, tag);
        if (!root) return;
        for (const auto* outbound : reachable_tunnel_outbounds(outbounds, *root)) {
            referenced_tags.insert(outbound->tag);
        }
    };
    for (const auto& rule : *config.route->rules) {
        if (!route_rule_enabled(rule)) continue;
        add_referenced_path(rule.outbound);
        if (rule.failure_policy.value_or(api::FailurePolicy::INHERIT) ==
                api::FailurePolicy::FALLBACK && rule.fallback_outbound) {
            add_referenced_path(*rule.fallback_outbound);
        }
    }

    const auto mask = fwmark_mask_value(config.fwmark.value_or(FwmarkConfig{}));
    std::set<std::pair<uint32_t, std::string>> marked_egresses;
    for (const auto& tag : referenced_tags) {
        const auto mark = outbound_marks.find(tag);
        if (mark == outbound_marks.end() || (mark->second & mask) == 0) continue;
        const auto* root = find_outbound_by_tag(outbounds, tag);
        if (!root) continue;
        for (const auto* leaf : reachable_tunnel_outbounds(outbounds, *root)) {
            if (leaf->type == OutboundType::INTERFACE && leaf->interface &&
                !leaf->interface->empty()) {
                marked_egresses.emplace(mark->second & mask, *leaf->interface);
            }
        }
    }

    std::set<FirewallNativeForwardSelector> result;
    for (const auto& target : internal_vpn_targets) {
        if (!internal_vpn_target_is_openconnect(target) ||
            !target.process_clients) continue;
        for (const auto& ingress : target.verified_ingress_interfaces) {
            if (ingress.empty()) continue;
            for (const auto& marked_egress : marked_egresses) {
                if (ingress == marked_egress.second) continue;
                const auto append_sources = [&](const auto& sources) {
                    for (const auto& cidr : sources) {
                        if (!cidr.empty()) {
                            result.insert({ingress, cidr, marked_egress.second,
                                           marked_egress.first});
                        }
                    }
                };
                append_sources(target.source_cidrs_v4);
                if (ipv6_enabled) append_sources(target.source_cidrs_v6);
            }
        }
    }
    return {result.begin(), result.end()};
}

std::vector<FirewallSourceEgressSnatSelector>
select_native_vpn_direct_egress_snat_selectors(
    const std::vector<InternalVpnRuntimeTarget>& internal_vpn_targets,
    const std::vector<std::string>& wan_interfaces) {
    std::vector<FirewallSourceEgressSnatSelector> result;
    std::set<std::pair<std::string, std::string>> seen;
    for (const auto& interface : wan_interfaces) {
        if (interface.empty()) {
            continue;
        }
        for (const auto& target : internal_vpn_targets) {
            if (!needs_native_vpn_direct_egress_snat(
                    target.stable_id)) {
                continue;
            }
            // `process_clients` intentionally does not participate here:
            // disabling policy routing must restore ordinary WAN reachability,
            // not remove the source NAT required by the firmware VPN pool.
            for (const auto& cidr : target.source_cidrs_v4) {
                if (cidr.empty() ||
                    !seen.emplace(interface, cidr).second) {
                    continue;
                }
                result.push_back({interface, cidr});
            }
        }
    }
    return result;
}

std::vector<FirewallSourceEgressSnatSelector>
select_native_vpn_direct_egress_snat_selectors(
    const std::vector<InternalVpnRuntimeTarget>& internal_vpn_targets) {
    return select_native_vpn_direct_egress_snat_selectors(
        internal_vpn_targets, default_route_interfaces());
}

std::vector<std::string>
changed_native_vpn_direct_egress_source_cidrs(
    const std::vector<FirewallSourceEgressSnatSelector>& previous,
    const std::vector<FirewallSourceEgressSnatSelector>& current) {
    const std::set<FirewallSourceEgressSnatSelector> previous_set(
        previous.begin(), previous.end());
    const std::set<FirewallSourceEgressSnatSelector> current_set(
        current.begin(), current.end());
    std::set<std::string> changed_sources;

    for (const auto& selector : previous_set) {
        if (current_set.find(selector) == current_set.end() &&
            !selector.cidr.empty()) {
            changed_sources.insert(selector.cidr);
        }
    }
    for (const auto& selector : current_set) {
        if (previous_set.find(selector) == previous_set.end() &&
            !selector.cidr.empty()) {
            changed_sources.insert(selector.cidr);
        }
    }
    return {changed_sources.begin(), changed_sources.end()};
}

static StagedRuntimeFirewall stage_runtime_firewall_with_streamer(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::map<std::string, std::string>& urltest_selections,
    std::unique_ptr<ListStreamer> list_streamer,
    Firewall& firewall,
    FirewallApplyMode mode,
    const std::vector<InternalVpnServer>*
        effective_internal_vpn_servers,
    const std::vector<InternalVpnRuntimeTarget>*
        effective_internal_vpn_targets,
    const std::vector<FirewallSourceEgressSnatSelector>*
        native_vpn_direct_egress_snat_selectors,
    bool udp_call_affinity_ipset_available,
    const std::optional<KeeneticDnsSnapshot>& keenetic_dns_snapshot,
    bool force_clear_dynamic_sets,
    const PreviousRuntimeFirewall& previous,
    const RouteFailureHealthSnapshot* failure_health,
    const OutboundFamilyReachabilitySnapshot* family_reachability) {
    // Resolve and validate the complete DNS registry before preparing the
    // backend transaction.  In particular, a Keenetic DNS server without a
    // prepared snapshot must fail before any firewall state is touched.
    std::optional<DnsServerRegistry> dns_registry;
    if (config.dns.has_value()) {
        dns_registry.emplace(
            *config.dns, keenetic_dns_snapshot);
    }

    const bool rules_only = mode == FirewallApplyMode::RulesOnly;
    if (rules_only &&
        (previous.rule_states == nullptr ||
         previous.list_usage == nullptr ||
         previous.list_content_state == nullptr)) {
        throw FirewallRulesOnlyError(
            "RulesOnly needs the last committed transaction to reuse and "
            "none was supplied");
    }
    // Under RulesOnly no list is read at all. The caller omits the streamer as
    // proof that no cache or local list body can be opened through this path.
    if (!rules_only && !list_streamer) {
        throw std::invalid_argument(
            "runtime firewall staging needs a list streamer");
    }
    auto rule_states = build_fw_rule_states(
        config, outbound_marks, &urltest_selections, failure_health, family_reachability);
    // value_or() copies even an engaged optional. Borrow the immutable
    // generation for this synchronous stage, including its large rule vector.
    static const RouteConfig empty_route;
    const auto& route_config = config.route ? *config.route : empty_route;
    const Ipv6SupportDecision ipv6_decision = resolve_ipv6_support(config);
    log_ipv6_support_decision_once(ipv6_decision);
    firewall.set_ipv6_enabled(ipv6_decision.enabled);
    static const DaemonConfig empty_daemon;
    const auto& daemon_config = config.daemon ? *config.daemon : empty_daemon;
    firewall.set_clear_dynamic_sets_on_apply(
        force_clear_dynamic_sets ||
        daemon_config.clear_dynamic_sets_on_apply.value_or(true));
    firewall.set_ipset_hashsize(
        daemon_config.ipset_hashsize.has_value()
            ? std::optional<uint32_t>{static_cast<uint32_t>(
                  *daemon_config.ipset_hashsize)}
            : std::nullopt);
    firewall.set_ipset_maxelem(
        daemon_config.ipset_maxelem.has_value()
            ? std::optional<uint32_t>{static_cast<uint32_t>(
                  *daemon_config.ipset_maxelem)}
            : std::nullopt);
    firewall.set_ttl_bypass_enabled(
        daemon_config.ttl_bypass_enabled.value_or(true));
    firewall.set_quic_video_priority(daemon_config.quic_video_priority.value_or(false));
    firewall.set_ppe_deoffload_desired(
        observe_ppe_deoffload_desired(config));
    static const std::vector<Outbound> empty_outbounds;
    const auto& all_outbounds = config.outbounds ? *config.outbounds : empty_outbounds;
    auto prefilter = effective_internal_vpn_targets != nullptr
        ? build_firewall_global_prefilter_for_runtime_targets(
              config, *effective_internal_vpn_targets)
        : (effective_internal_vpn_servers != nullptr
               ? build_firewall_global_prefilter(
                     config, *effective_internal_vpn_servers)
               : build_firewall_global_prefilter(config));
    if (config.dns && config.dns->client_dns_enforcement &&
        config.dns->client_dns_enforcement->enabled.value_or(false)) {
        prefilter.dns_only_clients = config.dns->client_dns_enforcement->only_clients;
        prefilter.device_dns_relays = dns_clients::device_relays(dns_clients::make_policy(*config.dns));
        if (!dns_clients::valid(prefilter.dns_only_clients))
            throw std::invalid_argument("Invalid DNS client selection");
    }
    prefilter.restore_conntrack_mark = true;
    const auto mark_mask = fwmark_mask_value(config.fwmark.value_or(FwmarkConfig{}));
    prefilter.conntrack_mark_mask = mark_mask;
    for (const auto& outbound : all_outbounds) {
        if (outbound.type != OutboundType::INTERFACE &&
            outbound.type != OutboundType::TABLE &&
            outbound.type != OutboundType::URLTEST) continue;
        const auto mark = outbound_marks.find(outbound.tag);
        if (mark != outbound_marks.end()) {
            prefilter.configured_outbound_marks.push_back(mark->second);
        }
    }
    firewall.set_global_prefilter(std::move(prefilter));
    firewall.set_fwmark_mask(mark_mask);
    auto interception_update = firewall.begin_interception_update();
    firewall.set_interception_hooks({});
    firewall.prepare_apply(mode);

    static const std::map<std::string, ListConfig> empty_lists;
    const auto& lists_map = config.lists ? *config.lists : empty_lists;
    static const std::vector<RouteRule> empty_rules;
    const auto& route_rules = route_config.rules ? *route_config.rules : empty_rules;
    std::map<std::string, ListSetUsage> list_usage_cache;
    // Unlike list_usage_cache (the first planning pass), this map describes
    // the bytes actually streamed into the pending kernel sets. Remote cache
    // files may be atomically replaced between the two passes, so security
    // policy must authorize family coverage only from this second view.
    std::map<std::string, ListSetUsage> applied_list_usage;
    AppliedListContentState candidate_list_content_state;
    auto cleanup_policy = std::make_shared<InterceptCleanupPolicy>();
    cleanup_policy->owned_mask = firewall.fwmark_mask();
    cleanup_policy->split_negated_addresses = firewall.backend() == FirewallBackend::iptables;
    for (const auto& [tag, mark] : outbound_marks) {
        if (mark != 0 && (mark & ~cleanup_policy->owned_mask) == 0)
            cleanup_policy->owned_marks.insert(mark);
    }

    for (size_t rule_idx = 0; rule_idx < route_rules.size(); ++rule_idx) {
        const auto& rule = route_rules[rule_idx];
        RuleState& rule_state = rule_states[rule_idx];

        if (rule_state.action_type == RuleActionType::Skip) {
            continue;
        }

        rule_state.set_names.clear();

        const bool is_blackhole = rule_state.action_type == RuleActionType::Drop;
        const bool is_pass = rule_state.action_type == RuleActionType::Pass;
        FirewallRuleCriteria criteria = build_firewall_rule_criteria(rule);
        rule_state.criteria = criteria;

        auto apply_rule = [&](const std::optional<std::string>& dst_set_name,
                              int family = AF_UNSPEC) {
            FirewallRuleCriteria rule_criteria = criteria;
            rule_criteria.dst_set_name = dst_set_name;
            auto cleanup_criteria = rule_criteria;
            cleanup_criteria.family = family;
            if (is_blackhole || is_pass || rule_state.mark_for_family(family) != 0)
                cleanup_policy->rules.push_back({std::move(cleanup_criteria),
                    is_blackhole || is_pass ? 0U : rule_state.mark_for_family(family)});

            if (is_blackhole) {
                firewall.create_drop_rule(rule_criteria);
            } else if (is_pass) {
                firewall.create_pass_rule(rule_criteria);
            } else if (rule_state.mark_for_family(family) != 0) {
                rule_criteria.family = family;
                firewall.create_mark_rule(rule_state.mark_for_family(family), rule_criteria);
            }
        };

        const auto& list_names = route_rule_lists(rule);
        if (!list_names.empty()) {
            for (const auto& list_name : list_names) {
                auto list_cfg_it = lists_map.find(list_name);
                if (list_cfg_it == lists_map.end()) {
                    continue;
                }

                const auto& list_cfg = list_cfg_it->second;
                auto usage_it = list_usage_cache.find(list_name);
                const bool first_use = usage_it == list_usage_cache.end();
                if (first_use) {
                    usage_it = list_usage_cache.emplace(
                        list_name,
                        rules_only
                            ? reused_list_set_usage(previous, rule_idx, list_name)
                            : analyze_list_set_usage(list_name, list_cfg, *list_streamer)).first;
                }
                const auto& usage = usage_it->second;

                const std::string set4 = firewall.static_set_name(list_name, AF_INET);
                const std::string set6 = firewall.static_set_name(list_name, AF_INET6);
                const std::string set4d = firewall.dynamic_set_name(list_name, AF_INET);
                const std::string set6d = firewall.dynamic_set_name(list_name, AF_INET6);

                // One loader per list and address family, not per referring rule.
                // Keep all rule-local references and their exact original order.
                if (usage.has_static_entries) {
                    if (first_use) firewall.create_ipset(set4, AF_INET, 0);
                    rule_state.set_names.push_back(set4);
                    if (ipv6_decision.enabled) {
                        if (first_use) firewall.create_ipset(set6, AF_INET6, 0);
                        rule_state.set_names.push_back(set6);
                    }
                }
                if (!rules_only && first_use) {
                    // Only the second pass describes what actually reached the
                    // pending sets. Never sort or rebuild committed data on reuse.
                    ListSetUsage applied_usage{};
                    applied_usage.dynamic_timeout = usage.dynamic_timeout;
                    if (!usage.has_static_entries) {
                        applied_usage.has_domain_entries = usage.has_domain_entries;
                    } else {

                        auto loader4 = firewall.create_batch_loader(set4);
                        auto loader6 = ipv6_decision.enabled
                            ? firewall.create_batch_loader(set6)
                            : nullptr;
                        FunctionalVisitor splitter([&](EntryType type, std::string_view entry) {
                            if (type == EntryType::Domain) {
                                applied_usage.has_domain_entries = true;
                                return;
                            }
                            applied_usage.has_static_entries = true;
                            if (applied_usage.static_destinations.size() <
                                ListSetUsage::kMaxTrackedStaticDestinations) {
                                applied_usage.static_destinations.emplace_back(entry);
                            } else {
                                applied_usage.static_destinations_truncated = true;
                            }
                            const bool is_ipv6 = entry.find(':') != std::string_view::npos;
                            if (is_ipv6) {
                                applied_usage.has_static_ipv6_entries = true;
                            } else {
                                applied_usage.has_static_ipv4_entries = true;
                            }
                            if (is_ipv6) {
                                if (loader6) {
                                    loader6->on_entry(type, entry);
                                }
                            } else {
                                loader4->on_entry(type, entry);
                            }
                        });
                        list_streamer->stream_list(list_name, list_cfg, splitter);
                        loader4->finish();
                        if (loader6) {
                            loader6->finish();
                        }
                    }

                    std::sort(
                        applied_usage.static_destinations.begin(),
                        applied_usage.static_destinations.end());
                    applied_usage.static_destinations.erase(
                        std::unique(
                            applied_usage.static_destinations.begin(),
                            applied_usage.static_destinations.end()),
                        applied_usage.static_destinations.end());
                    candidate_list_content_state.static_destinations
                        .insert_or_assign(
                            list_name, applied_usage.static_destinations);
                    if (applied_usage.has_domain_entries) {
                        candidate_list_content_state
                            .domain_entry_lists.insert(list_name);
                    }
                    if (applied_usage.static_destinations_truncated) {
                        candidate_list_content_state
                            .truncated_static_destination_lists.insert(list_name);
                    }
                    applied_list_usage.insert_or_assign(
                        list_name, std::move(applied_usage));
                }

                if (usage.has_domain_entries) {
                    if (first_use) firewall.create_ipset(set4d, AF_INET, usage.dynamic_timeout);
                    rule_state.set_names.push_back(set4d);
                    if (ipv6_decision.enabled) {
                        if (first_use) firewall.create_ipset(set6d, AF_INET6, usage.dynamic_timeout);
                        rule_state.set_names.push_back(set6d);
                    }
                }

                if (usage.has_static_entries) {
                    apply_rule(set4, AF_INET);
                    if (ipv6_decision.enabled) {
                        apply_rule(set6, AF_INET6);
                    }
                }
                if (usage.has_domain_entries) {
                    apply_rule(set4d, AF_INET);
                    if (ipv6_decision.enabled) {
                        apply_rule(set6d, AF_INET6);
                    }
                }
            }
            // Named lists constrain destinations even when they are empty or
            // unavailable. No entries means no matches, not a selector-only
            // rule that routes/drops/passes every destination for this client.
        } else if (criteria.has_rule_selector()) {
            if (rule_state.fwmark_ipv6.has_value()) {
                apply_rule(std::nullopt, AF_INET);
                if (ipv6_decision.enabled) apply_rule(std::nullopt, AF_INET6);
            } else {
                apply_rule(std::nullopt);
            }
        }
    }

    if (config.dns.has_value()) {
        static const std::vector<DnsServer> empty_servers;
        const auto& dns_servers = config.dns->servers ? *config.dns->servers : empty_servers;
        for (const auto& server : dns_servers) {
            if (!server.detour.has_value()) {
                continue;
            }

            const Outbound* detour_outbound =
                find_outbound_by_tag(all_outbounds, server.detour.value());
            if (!detour_outbound) {
                continue;
            }

            const auto resolved_servers =
                dns_registry->detour_servers(server.tag);

            for (const DnsServerConfig* resolved_server : resolved_servers) {
                const int family = resolved_server->resolved_ip.find(':') != std::string::npos
                    ? AF_INET6 : AF_INET;
                const auto* leaf = resolve_effective_outbound_for_family(
                    all_outbounds, *detour_outbound, &urltest_selections,
                    family, family_reachability);
                const auto mark_it = outbound_marks.find(leaf->tag);
                if (mark_it == outbound_marks.end()) continue;
                FirewallRuleCriteria criteria;
                criteria.family = family;
                criteria.proto = L4Proto::TcpUdp;
                criteria.dst_port = std::to_string(resolved_server->port);
                criteria.dst_addr = {resolved_server->resolved_ip};
                firewall.create_mark_rule(mark_it->second, criteria);
                // dnsmasq upstream queries originate on the router itself and
                // never traverse PREROUTING; mirror the detour mark into the
                // OUTPUT path so they are policy-routed through the detour too.
                firewall.create_output_mark_rule(mark_it->second, criteria);
            }
        }
    }

    if (config.dns.has_value() && config.dns->client_dns_enforcement.has_value()) {
        const auto& enforcement = *config.dns->client_dns_enforcement;
        if (enforcement.enabled.value_or(false)) {
            // Unassigned clients use the local resolver; per-client overrides are explicit.
            firewall.create_dns_redirect_rules();
            if (enforcement.block_dot.value_or(true)) {
                // DNS-over-TLS has a dedicated port and can be blocked outright;
                // clients fall back to plain DNS, which is redirected above.
                FirewallRuleCriteria dot_criteria;
                dot_criteria.proto = L4Proto::TcpUdp;
                dot_criteria.dst_port = "853";
                if (enforcement.only_clients) {
                    for (const auto& host : *enforcement.only_clients) {
                        dot_criteria.family = dns_clients::family(host);
                        dot_criteria.src_addr = {host};
                        firewall.create_drop_rule(dot_criteria);
                    }
                } else {
                    firewall.create_drop_rule(dot_criteria);
                }
            }
        }
    }

    // Masquerade egress on every interface policy routing can steer traffic
    // into. Without it, sources the firmware does not treat as LAN - notably
    // clients of a VPN server running on the router - enter the tunnel with a
    // private address and their connections hang unanswered.
    {
        std::vector<std::string> tunnel_interfaces;
        for (const auto& outbound : all_outbounds) {
            if (outbound.type != OutboundType::INTERFACE ||
                !outbound.interface.has_value() || outbound.interface->empty()) {
                continue;
            }
            tunnel_interfaces.push_back(*outbound.interface);
        }
        firewall.create_tunnel_snat_rules(tunnel_interfaces);
    }
    // Keenetic's legacy filter/FORWARD needs an explicit allow for imported
    // VPN egress. Do not claim the same fix for an independent nft base chain:
    // its ACCEPT cannot override another table's firmware DROP policy.
    if (firewall.backend() == FirewallBackend::iptables) {
        firewall.create_native_vpn_forward_rules(
            effective_internal_vpn_targets
                ? select_openconnect_forward_selectors(
                      config, outbound_marks, *effective_internal_vpn_targets,
                      ipv6_decision.enabled)
                : std::vector<FirewallNativeForwardSelector>{});
    }
    if (native_vpn_direct_egress_snat_selectors != nullptr) {
        firewall.create_source_egress_snat_rules(
            *native_vpn_direct_egress_snat_selectors);
    } else if (effective_internal_vpn_targets != nullptr) {
        firewall.create_source_egress_snat_rules(
            select_native_vpn_direct_egress_snat_selectors(
                *effective_internal_vpn_targets));
    }

    const auto meta_udp_443_selection =
        resolve_meta_udp_443_policy_selection(
            config, rule_states, firewall.fwmark_mask());
    if (meta_udp_443_selection.status ==
        MetaUdp443PolicySelectionStatus::ambiguous) {
        throw FirewallError(
            "daemon.meta_udp443_policy=messages_first requires the "
            "authoritative Meta/WhatsApp IP companion to resolve to one "
            "unambiguous active broad route");
    }
    if (meta_udp_443_selection.active()) {
        // RulesOnly does not rebuild applied_list_usage. Check the same
        // committed data that the transaction will hand to Meta preflight.
        const auto& effective_usage = rules_only ? *previous.list_usage : applied_list_usage;
        for (const auto& list_name : meta_udp_443_selection.list_names) {
            const auto usage = effective_usage.find(list_name);
            if (usage == effective_usage.end() ||
                !usage->second.has_static_entries) {
                throw FirewallError(
                    "daemon.meta_udp443_policy=messages_first requires "
                    "static IP coverage from the authoritative packaged "
                    "Meta/WhatsApp companion list '" + list_name + "'");
            }
            if (!usage->second.has_static_ipv4_entries) {
                throw FirewallError(
                    "daemon.meta_udp443_policy=messages_first requires "
                    "authoritative IPv4 coverage from the packaged "
                    "Meta/WhatsApp companion list '" + list_name + "'");
            }
            if (ipv6_decision.enabled &&
                !usage->second.has_static_ipv6_entries) {
                throw FirewallError(
                    "daemon.meta_udp443_policy=messages_first cannot be "
                    "enabled while IPv6 is active because the packaged "
                    "Meta/WhatsApp companion has no authoritative IPv6 "
                    "coverage; use balanced mode or disable IPv6");
            }

            firewall.create_forward_udp_reject_rule(
                meta_udp_443_selection.fwmark,
                firewall.static_set_name(list_name, AF_INET),
                443U);
            if (ipv6_decision.enabled) {
                firewall.create_forward_udp_reject_rule(
                    meta_udp_443_selection.fwmark,
                    firewall.static_set_name(list_name, AF_INET6),
                    443U);
            }
        }
    }

    // User rules and generated DNS mark/drop rules retain priority. The empty
    // runtime overlay is deliberately the final packet-classification rule,
    // then populated with exact source+destination pairs only after a bounded
    // active-call observation.
    const bool call_affinity_backend_available =
        firewall.backend() != FirewallBackend::iptables ||
        udp_call_affinity_ipset_available;
    const auto call_affinity_targets = call_affinity_backend_available
        ? active_udp_call_affinity_targets(
              whatsapp_call_affinity_list_names(config),
              rule_states,
              firewall.fwmark_mask())
        : std::vector<UdpCallAffinityTarget>{};
    for (const auto& target : call_affinity_targets) {
        // The trusted packaged Meta/WhatsApp companion currently contains
        // authoritative IPv4 ranges only. Do not publish an inert IPv6
        // classifier until the catalog can authorize IPv6 signalling seeds.
        const std::string set_name =
            firewall.media_affinity_set_name(target.list_name, AF_INET);
        firewall.create_udp_peer_set(
            set_name, AF_INET, kUdpCallAffinityPairTimeoutSeconds);
        FirewallRuleCriteria affinity;
        affinity.src_udp_peer_set_name = set_name;
        affinity.proto = L4Proto::Udp;
        affinity.persist_conntrack_mark = false;
        firewall.create_mark_rule(target.fwmark, affinity);
    }

    StagedRuntimeFirewall staged;
    staged.rule_states = std::move(rule_states);
    if (rules_only) {
        // Nothing was read, so nothing about the content is new. Carrying the
        // previous state forward is what keeps the changed-source conntrack
        // eviction and the Meta UDP/443 planning seeing "no change", which is
        // the truth.
        staged.list_content_state = *previous.list_content_state;
        staged.list_usage = *previous.list_usage;
    } else {
        staged.list_content_state = std::move(candidate_list_content_state);
        staged.list_usage = std::move(applied_list_usage);
    }
    staged.mode = mode;
    if (interception_update) {
        auto capture_scope = firewall.global_prefilter();
        // Keep explicit LAN interfaces separate from verified native ingress;
        // pooled services require interface + client prefix, not all of br0.
        capture_scope.inbound_interfaces = route_config.inbound_interfaces;
        const auto verified_targets = effective_internal_vpn_targets != nullptr
            ? *effective_internal_vpn_targets
            : effective_internal_vpn_servers != nullptr
                ? internal_vpn_interface_runtime_targets(*effective_internal_vpn_servers)
                : std::vector<InternalVpnRuntimeTarget>{};
        auto client_scope = interception_client_scope(capture_scope, verified_targets, ipv6_decision.enabled);
        const auto capture_interfaces = interception_interfaces(client_scope);
        const auto learning = dns_learning_enabled(config.dns);
        std::vector<InterceptListBinding> bindings;
        if ((learning.first || learning.second) &&
            !capture_interfaces.empty()) {
            for (const auto& [name, usage] : list_usage_cache) {
                if (!usage.has_domain_entries) continue;
                bindings.push_back({name, nlohmann::json(lists_map.at(name)).dump(),
                    {firewall.dynamic_set_name(name, AF_INET),
                     ipv6_decision.enabled ? firewall.dynamic_set_name(name, AF_INET6) : "",
                     usage.dynamic_timeout}});
            }
        }
        InterceptSnapshotPolicy policy;
        policy.ipv6_enabled = ipv6_decision.enabled;
        for (const auto& selector : client_scope.exclude) {
            if (!selector.cidr.empty()) cleanup_policy->excluded_clients.push_back(selector.cidr);
        }
        for (const auto& binding : bindings) {
            if (!binding.target.set_v4.empty()) cleanup_policy->learned_sets.insert(binding.target.set_v4);
            if (!binding.target.set_v6.empty()) cleanup_policy->learned_sets.insert(binding.target.set_v6);
        }
        // Passive learning must not bypass the user's existing reconnection
        // opt-out. A null policy revokes cleanup while leaving learning active.
        if (!config.daemon || config.daemon->reconnect_unmarked_flows_on_routing_change.value_or(true))
            policy.cleanup = std::move(cleanup_policy);
        auto hooks = interception_update->prepare(bindings, policy,
            [&](const InterceptListBinding& binding, const InterceptDomainConsumer& consume) {
                if (!list_streamer) return false;
                FunctionalVisitor domains([&](EntryType type, std::string_view entry) {
                    if (type == EntryType::Domain) consume(entry);
                });
                list_streamer->stream_list(binding.name, lists_map.at(binding.name), domains);
                return true;
            }, rules_only, {learning.first, learning.second, capture_interfaces});
        hooks.interfaces = capture_interfaces;
        hooks.client_scope = std::move(client_scope);
        firewall.set_interception_hooks(hooks);
        staged.interception_update = std::move(interception_update);
    }
    return staged;
}

StagedRuntimeFirewall stage_runtime_firewall(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::map<std::string, std::string>& urltest_selections,
    const CacheManager& cache_manager,
    Firewall& firewall,
    FirewallApplyMode mode,
    const std::vector<InternalVpnServer>* effective_internal_vpn_servers,
    const std::vector<InternalVpnRuntimeTarget>*
        effective_internal_vpn_targets,
    const std::vector<FirewallSourceEgressSnatSelector>*
        native_vpn_direct_egress_snat_selectors,
    bool udp_call_affinity_ipset_available,
    const std::optional<KeeneticDnsSnapshot>& keenetic_dns_snapshot,
    std::shared_ptr<const ListCacheGenerationSnapshot> list_cache_snapshot,
    bool force_clear_dynamic_sets,
    const PreviousRuntimeFirewall& previous,
    const RouteFailureHealthSnapshot* failure_health,
    const OutboundFamilyReachabilitySnapshot* family_reachability) {
    std::unique_ptr<ListStreamer> list_streamer;
    if (mode != FirewallApplyMode::RulesOnly) {
        list_streamer = list_cache_snapshot
            ? std::make_unique<ListStreamer>(
                  cache_manager, std::move(list_cache_snapshot))
            : std::make_unique<ListStreamer>(cache_manager);
    }
    return stage_runtime_firewall_with_streamer(
        config,
        outbound_marks,
        urltest_selections,
        std::move(list_streamer),
        firewall,
        mode,
        effective_internal_vpn_servers,
        effective_internal_vpn_targets,
        native_vpn_direct_egress_snat_selectors,
        udp_call_affinity_ipset_available,
        keenetic_dns_snapshot,
        force_clear_dynamic_sets,
        previous,
        failure_health, family_reachability);
}

StagedRuntimeFirewall stage_runtime_firewall_from_snapshot(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::map<std::string, std::string>& urltest_selections,
    std::size_t list_max_file_size_bytes,
    std::shared_ptr<const ListCacheGenerationSnapshot> list_cache_snapshot,
    Firewall& firewall,
    FirewallApplyMode mode,
    const std::vector<InternalVpnServer>* effective_internal_vpn_servers,
    const std::vector<InternalVpnRuntimeTarget>*
        effective_internal_vpn_targets,
    const std::vector<FirewallSourceEgressSnatSelector>*
        native_vpn_direct_egress_snat_selectors,
    bool udp_call_affinity_ipset_available,
    const std::optional<KeeneticDnsSnapshot>& keenetic_dns_snapshot,
    bool force_clear_dynamic_sets,
    const PreviousRuntimeFirewall& previous,
    const RouteFailureHealthSnapshot* failure_health,
    const OutboundFamilyReachabilitySnapshot* family_reachability) {
    std::unique_ptr<ListStreamer> list_streamer;
    if (mode != FirewallApplyMode::RulesOnly) {
        list_streamer = std::make_unique<ListStreamer>(
            list_max_file_size_bytes, std::move(list_cache_snapshot));
    }
    return stage_runtime_firewall_with_streamer(
        config,
        outbound_marks,
        urltest_selections,
        std::move(list_streamer),
        firewall,
        mode,
        effective_internal_vpn_servers,
        effective_internal_vpn_targets,
        native_vpn_direct_egress_snat_selectors,
        udp_call_affinity_ipset_available,
        keenetic_dns_snapshot,
        force_clear_dynamic_sets,
        previous,
        failure_health, family_reachability);
}

void commit_runtime_firewall(Firewall& firewall,
                             const StagedRuntimeFirewall& staged) {
    ApplyTimer commit(ApplyStage::firewall_commit);
    firewall.apply(staged.mode);
    if (staged.interception_update) staged.interception_update->commit();
}

StagedRuntimeFirewall commit_runtime_firewall_with_rules_only_fallback(
    Firewall& firewall,
    StagedRuntimeFirewall staged,
    RuntimeFirewallFallbackStage fallback_stage) {
    try {
        commit_runtime_firewall(firewall, staged);
    } catch (const FirewallRulesOnlyError& error) {
        if (staged.mode != FirewallApplyMode::RulesOnly || !fallback_stage) {
            throw;
        }
        staged = fallback_stage(error);
        if (staged.mode == FirewallApplyMode::RulesOnly) {
            throw FirewallRulesOnlyError(
                "RulesOnly fallback produced another RulesOnly transaction");
        }
        commit_runtime_firewall(firewall, staged);
    }
    return staged;
}

std::vector<RuleState> apply_runtime_firewall(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::map<std::string, std::string>& urltest_selections,
    const CacheManager& cache_manager,
    Firewall& firewall,
    FirewallApplyMode mode,
    const std::vector<InternalVpnServer>*
        effective_internal_vpn_servers,
    const std::vector<InternalVpnRuntimeTarget>*
        effective_internal_vpn_targets,
    const std::vector<FirewallSourceEgressSnatSelector>*
        native_vpn_direct_egress_snat_selectors,
    AppliedListContentState* applied_list_content_state,
    bool udp_call_affinity_ipset_available,
    const std::optional<KeeneticDnsSnapshot>& keenetic_dns_snapshot,
    std::shared_ptr<const ListCacheGenerationSnapshot>
        list_cache_snapshot,
    bool force_clear_dynamic_sets) {
    auto staged = stage_runtime_firewall(
        config,
        outbound_marks,
        urltest_selections,
        cache_manager,
        firewall,
        mode,
        effective_internal_vpn_servers,
        effective_internal_vpn_targets,
        native_vpn_direct_egress_snat_selectors,
        udp_call_affinity_ipset_available,
        keenetic_dns_snapshot,
        std::move(list_cache_snapshot),
        force_clear_dynamic_sets);
    commit_runtime_firewall(firewall, staged);
    // Published only after the commit, exactly as before: a transaction that
    // never reached the kernel must not advertise the list content it was
    // built from.
    if (applied_list_content_state != nullptr) {
        *applied_list_content_state =
            std::move(staged.list_content_state);
    }
    return std::move(staged.rule_states);
}

} // namespace keen_pbr3
