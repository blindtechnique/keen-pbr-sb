#include "resolver_health.hpp"
#include "../dns/dns_server.hpp"

#include <chrono>

namespace keen_pbr3 {

bool probe_local_resolver_for_reuse(const std::string& address,
                                    std::string_view expected_hash) {
    // The TXT client supports IPv4 only. Never ask an external resolver
    // to attest to a local configuration, even on a custom DNS port.
    if (expected_hash.empty()) return false;
    try {
        if (parse_dns_address_str(address).ip != "127.0.0.1") return false;
    } catch (const DnsError&) {
        return false;
    }
    constexpr auto timeout = std::chrono::milliseconds{100};
    const auto hash = query_resolver_config_hash_txt(
        address, "config-hash.keen.pbr", timeout, 1);
    if (hash.status != ResolverConfigHashProbeStatus::SUCCESS ||
        hash.parsed_value.hash != expected_hash) return false;
    return resolver_reuse_confirmed(expected_hash, hash,
        query_dns_txt_record(address, "resolver-state.keen.pbr", timeout));
}

bool resolver_reuse_confirmed(
    std::string_view expected_hash,
    const ResolverConfigHashProbeResult& probe,
    const std::optional<std::string>& state_txt) {
    if (!state_txt || probe.status != ResolverConfigHashProbeStatus::SUCCESS ||
        !probe.parsed_value.ts || *probe.parsed_value.ts <= 0 ||
        !is_valid_resolver_config_hash_txt_value(probe.parsed_value)) return false;
    const auto state = parse_resolver_state_txt(*state_txt);
    // Both records are generated sequentially, possibly across a second
    // boundary. A matching hash alone does not exclude fallback mode.
    return state.ts && *state.ts >= *probe.parsed_value.ts &&
        *state.ts - *probe.parsed_value.ts <= 1 &&
        state.mode == ResolverRuntimeMode::ACTIVE && state.reason == "runtime_active" &&
        !resolver_reload_required(expected_hash, probe.parsed_value.hash,
                                  api::ResolverLiveStatus::HEALTHY);
}

bool resolver_reload_required(std::string_view expected_hash,
                              std::string_view actual_hash,
                              api::ResolverLiveStatus live_status) {
    return expected_hash.empty() ||
           expected_hash != actual_hash ||
           live_status != api::ResolverLiveStatus::HEALTHY;
}

ResolverActualState build_resolver_actual_state(
    bool routing_runtime_active,
    bool resolver_configured,
    const std::optional<ResolverConfigHashProbeResult>& probe_result,
    std::optional<std::int64_t> probe_completed_ts) {
    ResolverActualState state;
    if (!routing_runtime_active || !resolver_configured) {
        return state;
    }

    if (!probe_result.has_value()) {
        return state;
    }

    state.last_probe_ts = probe_completed_ts;
    switch (probe_result->status) {
    case ResolverConfigHashProbeStatus::SUCCESS:
        state.live_status = api::ResolverLiveStatus::HEALTHY;
        state.actual_hash = probe_result->parsed_value.hash;
        state.actual_ts = probe_result->parsed_value.ts;
        break;
    case ResolverConfigHashProbeStatus::NO_USABLE_TXT:
    case ResolverConfigHashProbeStatus::INVALID_TXT:
        state.live_status = api::ResolverLiveStatus::DEGRADED;
        break;
    case ResolverConfigHashProbeStatus::QUERY_FAILED:
        state.live_status = api::ResolverLiveStatus::UNAVAILABLE;
        break;
    }

    return state;
}

std::optional<api::ResolverConfigSyncState> classify_resolver_config_sync_state(
    const std::optional<std::int64_t>& actual_ts,
    const std::optional<std::int64_t>& apply_started_ts,
    std::int64_t now_ts,
    bool hash_equal) {
    if (!actual_ts.has_value()) {
        return std::nullopt;
    }
    if (!apply_started_ts.has_value()) {
        return hash_equal
            ? std::optional<api::ResolverConfigSyncState>(api::ResolverConfigSyncState::CONVERGED)
            : std::optional<api::ResolverConfigSyncState>(api::ResolverConfigSyncState::STALE);
    }
    constexpr std::int64_t kConvergingWindowSeconds = 15;
    if (*actual_ts < *apply_started_ts) {
        if ((now_ts - *apply_started_ts) <= kConvergingWindowSeconds) {
            return api::ResolverConfigSyncState::CONVERGING;
        }
        return hash_equal
            ? std::optional<api::ResolverConfigSyncState>(api::ResolverConfigSyncState::CONVERGED)
            : std::optional<api::ResolverConfigSyncState>(api::ResolverConfigSyncState::STALE);
    }
    return hash_equal
        ? std::optional<api::ResolverConfigSyncState>(api::ResolverConfigSyncState::CONVERGED)
        : std::optional<api::ResolverConfigSyncState>(api::ResolverConfigSyncState::STALE);
}

} // namespace keen_pbr3
