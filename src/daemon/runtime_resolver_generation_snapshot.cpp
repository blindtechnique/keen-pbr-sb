#include "runtime_resolver_generation_snapshot.hpp"
#include "list_service.hpp"

#include "../config/rule_edit.hpp"
#include "../dns/dns_router.hpp"
#include "../lists/list_streamer.hpp"
#include "../runtime/runtime_state_machine.hpp"

#include <keen-pbr/version.hpp>

#include <algorithm>
#include <map>
#include <stdexcept>
#include <utility>

namespace keen_pbr3 {


RuntimeResolverStreamSelection select_runtime_resolver_stream_generation(
    std::string_view requested_attempt_id,
    std::string_view active_attempt_id,
    const std::shared_ptr<const ResolverGenerationSnapshot>&
        committed_generation,
    const std::shared_ptr<const ResolverGenerationSnapshot>&
        active_generation) noexcept {
    RuntimeResolverStreamSelection selection;

    if (active_attempt_id.empty()) {
        selection.generation = committed_generation;
        if (selection.generation) {
            selection.stream_epoch = selection.generation->stream_epoch;
        } else {
            selection.error =
                RuntimeResolverStreamSelectionError::generation_unavailable;
        }
        return selection;
    }

    if (requested_attempt_id.empty()) {
        selection.error =
            RuntimeResolverStreamSelectionError::stream_busy;
        return selection;
    }
    if (requested_attempt_id != active_attempt_id) {
        selection.error =
            RuntimeResolverStreamSelectionError::attempt_mismatch;
        return selection;
    }
    if (!active_generation || active_generation->stream_epoch == 0U) {
        selection.error =
            RuntimeResolverStreamSelectionError::generation_unavailable;
        return selection;
    }

    selection.generation = active_generation;
    selection.stream_epoch = active_generation->stream_epoch;
    selection.correlated_attempt = true;
    return selection;
}

std::string_view runtime_resolver_stream_selection_error_code(
    RuntimeResolverStreamSelectionError error) noexcept {
    switch (error) {
        case RuntimeResolverStreamSelectionError::none:
            return {};
        case RuntimeResolverStreamSelectionError::stream_busy:
            return "resolver_stream_busy";
        case RuntimeResolverStreamSelectionError::attempt_mismatch:
            return "resolver_attempt_mismatch";
        case RuntimeResolverStreamSelectionError::generation_unavailable:
            return "resolver_generation_unavailable";
    }
    return "resolver_generation_unavailable";
}

bool runtime_resolver_stream_selection_available(
    RuntimeState runtime_state,
    bool routing_runtime_active,
    const RuntimeResolverStreamSelection& selection,
    const std::shared_ptr<const ResolverGenerationSnapshot>&
        committed_generation,
    const std::shared_ptr<const ResolverGenerationSnapshot>&
        inactive_activation_generation) noexcept {
    if (!selection || !selection.generation->list_cache_snapshot) {
        return false;
    }

    if (selection.correlated_attempt) {
        if (selection.stream_epoch == 0U ||
            selection.generation->stream_epoch !=
                selection.stream_epoch) {
            return false;
        }
    } else if (selection.generation != committed_generation) {
        // A manual request must never use a private pointer, including when a
        // caller accidentally retains one after the exact attempt retires.
        return false;
    }

    if (routing_runtime_active) {
        return runtime_state != RuntimeState::stopped &&
               runtime_state != RuntimeState::shutting_down;
    }

    // Cold boot and stopped-runtime config bootstrap intentionally keep this
    // generation private until the exact stream succeeds. The correlated
    // attempt plus this lifecycle pointer is the admission authority.
    const bool exact_inactive_activation =
        selection.correlated_attempt && inactive_activation_generation &&
        selection.generation == inactive_activation_generation;
    return exact_inactive_activation &&
           (runtime_state == RuntimeState::starting ||
            runtime_state == RuntimeState::applying);
}

bool runtime_resolver_stream_completion_is_exact(
    std::string_view completed_attempt_id,
    std::uint64_t completed_stream_epoch,
    const std::shared_ptr<const ResolverGenerationSnapshot>&
        completed_generation,
    std::string_view active_attempt_id,
    const std::shared_ptr<const ResolverGenerationSnapshot>&
        active_generation) noexcept {
    return !completed_attempt_id.empty() &&
           completed_attempt_id == active_attempt_id &&
           completed_stream_epoch != 0U && completed_generation &&
           active_generation &&
           completed_generation == active_generation &&
           completed_generation->stream_epoch == completed_stream_epoch &&
           active_generation->stream_epoch == completed_stream_epoch;
}

namespace {
ResolverGenerationSnapshot take_generation(RuntimeResolverGenerationInput&& input) {
    ResolverGenerationSnapshot snapshot;
    snapshot.config = std::move(input.config);
    snapshot.keenetic_dns = std::move(input.keenetic_dns);
    snapshot.list_cache_snapshot = std::move(input.list_cache_snapshot);
    snapshot.resolver_type = input.resolver_type;
    snapshot.ipv6_policy = input.ipv6_policy;
    snapshot.trusted_dns_interfaces = std::move(input.trusted_dns_interfaces);
    snapshot.generation = input.generation;
    return snapshot;
}
} // namespace

std::optional<ResolverGenerationSnapshot> reuse_rule_edit_generation(
    const ResolverGenerationSnapshot& committed,
    const RuntimeResolverGenerationInput& candidate,
    bool has_staged_draft) {
    auto private_input = candidate;
    return try_take_rule_edit_generation(committed, private_input, has_staged_draft);
}

std::optional<ResolverGenerationSnapshot> try_take_rule_edit_generation(
    const ResolverGenerationSnapshot& committed,
    RuntimeResolverGenerationInput& candidate,
    bool has_staged_draft) {
    if (!committed.list_cache_snapshot || !candidate.list_cache_snapshot ||
        !committed.dns_registry || committed.expected_hash.empty() ||
        candidate.list_max_file_size_bytes == 0 ||
        committed.generation == 0 || candidate.generation != committed.generation + 1 ||
        candidate.resolver_type != committed.resolver_type ||
        candidate.ipv6_policy.targets_enabled != committed.ipv6_policy.targets_enabled ||
        candidate.ipv6_policy.suppress_aaaa != committed.ipv6_policy.suppress_aaaa ||
        candidate.trusted_dns_interfaces != committed.trusted_dns_interfaces ||
        !(has_staged_draft
            ? rule_edit::only_existing_rules_changed(committed.config, candidate.config)
            : rule_edit::switched_list_count(committed.config, candidate.config) > 0)) {
        return std::nullopt;
    }
    const auto& old_dns = committed.keenetic_dns.snapshot;
    const auto& new_dns = candidate.keenetic_dns.snapshot;
    if (old_dns.has_value() != new_dns.has_value() ||
        (old_dns && !keenetic_dns_snapshots_equal(*old_dns, *new_dns))) {
        return std::nullopt;
    }
    const bool shared_cache = committed.list_cache_snapshot == candidate.list_cache_snapshot;
    if (!candidate.list_cache_snapshot->local_files_current() ||
        (!shared_cache && !committed.list_cache_snapshot->local_files_current())) return std::nullopt;
    const auto& fingerprints = candidate.list_cache_snapshot->fingerprints();
    if (!shared_cache && fingerprints != committed.list_cache_snapshot->fingerprints())
        return std::nullopt;
    for (const auto& name : collect_relevant_list_names(candidate.config)) {
        if (!candidate.config.lists || !fingerprints.count(name)) return std::nullopt;
        const auto it = candidate.config.lists->find(name);
        // A path is not a content identity. Inline data was compared above;
        // a remote source also needs an actual pinned body.
        if (it == candidate.config.lists->end()) return std::nullopt;
        if (it->second.file &&
            (!candidate.list_cache_snapshot->covers_file(name, *it->second.file) ||
             (!shared_cache && !committed.list_cache_snapshot->covers_file(name, *it->second.file))))
            return std::nullopt;
        if (it->second.url) {
            const auto* handle = candidate.list_cache_snapshot->find(name);
            if (!handle || fingerprints.at(name).empty() ||
                !handle->matches_source(*it->second.url,
                                        it->second.source_format.value_or("text"))) {
                return std::nullopt;
            }
        }
    }
    auto next = take_generation(std::move(candidate));
    next.dns_registry = committed.dns_registry;
    next.device_policy = committed.device_policy;
    next.expected_hash = committed.expected_hash;
    return next;
}

ResolverGenerationSnapshot build_runtime_resolver_generation_snapshot(
    RuntimeResolverGenerationInput input,
    std::shared_ptr<const DnsServerRegistry> dns_registry) {
    if (!input.list_cache_snapshot) {
        throw std::invalid_argument(
            "runtime resolver generation requires a pinned list snapshot");
    }
    if (input.list_max_file_size_bytes == 0) {
        throw std::invalid_argument(
            "runtime resolver generation requires a non-zero list size limit");
    }

    const auto max_size = input.list_max_file_size_bytes;
    auto snapshot = take_generation(std::move(input));
    ListStreamer streamer(max_size, snapshot.list_cache_snapshot);
    const DnsConfig empty_dns{};
    const auto& dns_cfg = snapshot.config.dns ? *snapshot.config.dns : empty_dns;
    snapshot.dns_registry = dns_registry ? std::move(dns_registry) :
        std::make_shared<const DnsServerRegistry>(dns_cfg, snapshot.keenetic_dns.snapshot);
    // DnsmasqGenerator retains references while computing the hash. Keep
    // optional defaults alive for the complete call.
    const RouteConfig empty_route{};
    const std::map<std::string, ListConfig> empty_lists;
    const auto& route_cfg = snapshot.config.route ? *snapshot.config.route : empty_route;
    const auto& lists = snapshot.config.lists ? *snapshot.config.lists : empty_lists;
    DnsmasqGenerator generator(
        *snapshot.dns_registry,
        streamer,
        route_cfg,
        dns_cfg,
        lists,
        snapshot.resolver_type,
        KEEN_PBR3_VERSION_FULL_STRING,
        snapshot.ipv6_policy,
        snapshot.trusted_dns_interfaces);
    const auto& groups = snapshot.dns_registry->proxy_groups();
    const bool has_devices = std::any_of(groups.begin(), groups.end(),
        [](const auto& group) { return !group.lan_address.empty(); });
    snapshot.expected_hash = generator.compute_config_hash(has_devices ? &snapshot.device_policy : nullptr);
    return snapshot;
}

} // namespace keen_pbr3
