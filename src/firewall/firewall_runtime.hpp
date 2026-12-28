#pragma once

#include "../cache/cache_manager.hpp"
#include "../config/config.hpp"
#include "../config/route_failure_policy.hpp"
#include "../config/routing_state.hpp"
#include "../dns/keenetic_dns.hpp"
#include "../keenetic/internal_vpn_runtime_target.hpp"
#include "../lists/list_set_usage.hpp"
#include "../routing/firewall_state.hpp"
#include "../runtime/nfqws_runtime_contract.hpp"
#include "firewall.hpp"

#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace keen_pbr3 {

// A firewall transaction that is fully described in memory but has not been
// committed to the kernel yet. Backend preparation is part of staging and may
// inspect or repair kernel state, execute helpers, retry, and sleep. A delayed
// recovery worker must therefore own both stage and commit; moving only commit
// off the control loop is not sufficient. The strict Meta boundary is
// narrower: staging never publishes the Meta UDP/443 filter and never deletes
// conntrack tuples before the caller completes specialized preflight.
struct StagedRuntimeFirewall {
    std::shared_ptr<FirewallInterceptionUpdate> interception_update;
    // The realized rule-state snapshot to store for verification and status.
    std::vector<RuleState> rule_states;
    // Which list content this transaction was built from.
    AppliedListContentState list_content_state;
    // What each list's content implied for its kernel sets. Kept with the
    // content state so a later RulesOnly refresh can reuse it instead of
    // re-deriving it from a list it does not stream.
    std::map<std::string, ListSetUsage> list_usage;
    // Carried through because the backend needs the same mode for both
    // `prepare_apply()` during staging and `apply()` at commit; splitting them
    // across two different modes would build one transaction and commit
    // another.
    FirewallApplyMode mode{FirewallApplyMode::Destructive};
};

struct FirewallConfigApplyPolicy {
    FirewallApplyMode mode{FirewallApplyMode::PreserveSets};
    bool force_clear_dynamic_sets{false};
};

// What a RulesOnly stage reuses instead of streaming. All three come from the
// last committed transaction; a RulesOnly stage that cannot find what it needs
// in them throws FirewallRulesOnlyError rather than guessing.
struct PreviousRuntimeFirewall {
    const std::vector<RuleState>* rule_states{nullptr};
    const std::map<std::string, ListSetUsage>* list_usage{nullptr};
    const AppliedListContentState* list_content_state{nullptr};
};

// Both the immediate refresh and the delayed worker must use the same
// generation fence. Reject cheaper mismatches before touching local files.
inline bool can_reuse_runtime_sets(
    const std::map<std::string, std::string>& previous,
    const std::map<std::string, std::string>& requested,
    const std::shared_ptr<const ListCacheGenerationSnapshot>& snapshot) {
    return !previous.empty() && previous == requested &&
           (!snapshot || snapshot->local_files_current());
}

// A probe can append to a local list during prepare_apply. Do not retry
// PreserveSets (or any commit) here: that failure belongs to the caller.
template<class Stage, class OnRefusal>
StagedRuntimeFirewall stage_with_list_refresh(
    FirewallApplyMode mode,
    const std::shared_ptr<const ListCacheGenerationSnapshot>& snapshot,
    Stage&& stage, OnRefusal&& refused) {
    if (mode != FirewallApplyMode::RulesOnly) return stage(mode);
    try {
        auto prepared = stage(mode);
        if (!snapshot || snapshot->local_files_current()) return prepared;
        // Release prepared (including its interception transaction) before
        // asking the backend to start a new one.
    } catch (const FirewallRulesOnlyError& error) {
        refused(error);
    }
    return stage(FirewallApplyMode::PreserveSets);
}

// Shared by config publication, rollback and runtime refresh. Never widen
// the scope of conntrack cleanup when a client bypass exists.
bool config_forwarded_scope_restricted(
    const Config& config,
    const std::vector<InternalVpnServer>& internal_vpn_servers,
    const std::vector<InternalVpnRuntimeTarget>& internal_vpn_targets);

// Capacity changes alter the schema of existing ipsets. Only iptables needs
// a destructive replacement; nftables ignores these optional hints.
FirewallConfigApplyPolicy firewall_config_apply_policy(
    FirewallBackend backend,
    const Config& current,
    const Config& candidate);

// Convert one stable active-runtime observation into the typed firewall
// desired state. The overload taking an observation is deterministic for
// tests; the production overload performs the bounded read-only observation.
PpeDeoffloadDesired ppe_deoffload_desired_from_observation(
    const Config& config,
    const NfqwsPpeRuntimeContractObservation& observation);
PpeDeoffloadDesired observe_ppe_deoffload_desired(const Config& config);
PpeDeoffloadDesired ppe_deoffload_desired_from_observation(
    PpeDeoffloadMode mode,
    bool quic_enabled,
    const NfqwsPpeRuntimeContractObservation& observation);
PpeDeoffloadDesired observe_ppe_deoffload_desired(
    PpeDeoffloadMode mode,
    bool quic_enabled);

// Build the complete backend transaction. It does not publish the Meta
// UDP/443 filter or delete conntrack tuples; see the staging note above.
StagedRuntimeFirewall stage_runtime_firewall(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::map<std::string, std::string>& urltest_selections,
    const CacheManager& cache_manager,
    Firewall& firewall,
    FirewallApplyMode mode,
    const std::vector<InternalVpnServer>*
        effective_internal_vpn_servers = nullptr,
    const std::vector<InternalVpnRuntimeTarget>*
        effective_internal_vpn_targets = nullptr,
    const std::vector<FirewallSourceEgressSnatSelector>*
        native_vpn_direct_egress_snat_selectors = nullptr,
    bool udp_call_affinity_ipset_available = true,
    const std::optional<KeeneticDnsSnapshot>& keenetic_dns_snapshot =
        std::nullopt,
    std::shared_ptr<const ListCacheGenerationSnapshot>
        list_cache_snapshot = nullptr,
    bool force_clear_dynamic_sets = false,
    const PreviousRuntimeFirewall& previous = {},
    const RouteFailureHealthSnapshot* failure_health = nullptr,
    const OutboundFamilyReachabilitySnapshot* family_reachability = nullptr);

// Worker-safe staging entry point. The list generation and its size limit are
// immutable values captured on the control loop; no CacheManager reference is
// retained or consulted while the backend transaction is prepared.
StagedRuntimeFirewall stage_runtime_firewall_from_snapshot(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::map<std::string, std::string>& urltest_selections,
    std::size_t list_max_file_size_bytes,
    std::shared_ptr<const ListCacheGenerationSnapshot> list_cache_snapshot,
    Firewall& firewall,
    FirewallApplyMode mode,
    const std::vector<InternalVpnServer>*
        effective_internal_vpn_servers = nullptr,
    const std::vector<InternalVpnRuntimeTarget>*
        effective_internal_vpn_targets = nullptr,
    const std::vector<FirewallSourceEgressSnatSelector>*
        native_vpn_direct_egress_snat_selectors = nullptr,
    bool udp_call_affinity_ipset_available = true,
    const std::optional<KeeneticDnsSnapshot>& keenetic_dns_snapshot =
        std::nullopt,
    bool force_clear_dynamic_sets = false,
    const PreviousRuntimeFirewall& previous = {},
    const RouteFailureHealthSnapshot* failure_health = nullptr,
    const OutboundFamilyReachabilitySnapshot* family_reachability = nullptr);

// Hand the staged transaction to the kernel. This is a blocking publication
// step; staging can also block while the backend prepares the transaction.
void commit_runtime_firewall(Firewall& firewall,
                             const StagedRuntimeFirewall& staged);

// Own the one safe RulesOnly fallback boundary. A backend refusal is allowed
// to rebuild exactly one PreserveSets candidate, including any caller-owned
// preflight that must happen before COMMIT. The returned transaction is the
// one that actually reached the kernel. Any failure from the fallback stage
// or its commit propagates without attempting a second fallback.
using RuntimeFirewallFallbackStage = std::function<StagedRuntimeFirewall(
    const FirewallRulesOnlyError&)>;
StagedRuntimeFirewall commit_runtime_firewall_with_rules_only_fallback(
    Firewall& firewall,
    StagedRuntimeFirewall staged,
    RuntimeFirewallFallbackStage fallback_stage);

// Materialize the runtime firewall configuration using the real backend.
// Returns the realized rule-state snapshot that should be stored for later
// verification and status reporting.
//
// Staging and commit back to back, which is what every current caller wants:
// they run inside a synchronous transaction whose rollback depends on the
// commit having already happened or not.
std::vector<RuleState> apply_runtime_firewall(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::map<std::string, std::string>& urltest_selections,
    const CacheManager& cache_manager,
    Firewall& firewall,
    FirewallApplyMode mode,
    const std::vector<InternalVpnServer>*
        effective_internal_vpn_servers = nullptr,
    const std::vector<InternalVpnRuntimeTarget>*
        effective_internal_vpn_targets = nullptr,
    const std::vector<FirewallSourceEgressSnatSelector>*
        native_vpn_direct_egress_snat_selectors = nullptr,
    AppliedListContentState* applied_list_content_state = nullptr,
    bool udp_call_affinity_ipset_available = true,
    const std::optional<KeeneticDnsSnapshot>& keenetic_dns_snapshot =
        std::nullopt,
    std::shared_ptr<const ListCacheGenerationSnapshot>
        list_cache_snapshot = nullptr,
    bool force_clear_dynamic_sets = false);

// Permit OpenConnect clients to reach every interface referenced by enabled
// routing rules, including all nested group members and fallback marks.
// Only enabled OpenConnect processing participates. With the checkbox off,
// clients bypass keen-pbr policy routing and use their ordinary WAN path.
std::vector<FirewallNativeForwardSelector>
select_openconnect_forward_selectors(
    const Config& config,
    const OutboundMarkMap& outbound_marks,
    const std::vector<InternalVpnRuntimeTarget>& internal_vpn_targets,
    bool ipv6_enabled);

// Build the source-scoped direct-egress SNAT contract for Keenetic's SSTP,
// OpenConnect, L2TP and IKEv1 servers. Their clients need this on the ordinary
// WAN path regardless of whether policy routing is enabled for them. Other
// native VPN services are deliberately excluded so their established
// firmware/runtime paths remain unchanged.
std::vector<FirewallSourceEgressSnatSelector>
select_native_vpn_direct_egress_snat_selectors(
    const std::vector<InternalVpnRuntimeTarget>& internal_vpn_targets,
    const std::vector<std::string>& wan_interfaces);

// Runtime convenience overload. It uses the same current main-table default
// route inventory as the nfqws WAN configuration.
std::vector<FirewallSourceEgressSnatSelector>
select_native_vpn_direct_egress_snat_selectors(
    const std::vector<InternalVpnRuntimeTarget>& internal_vpn_targets);

// Return only source pools whose exact (egress, CIDR) contract changed.
// Reordering or adding another service must not retire unrelated live flows.
std::vector<std::string>
changed_native_vpn_direct_egress_source_cidrs(
    const std::vector<FirewallSourceEgressSnatSelector>& previous,
    const std::vector<FirewallSourceEgressSnatSelector>& current);

} // namespace keen_pbr3
