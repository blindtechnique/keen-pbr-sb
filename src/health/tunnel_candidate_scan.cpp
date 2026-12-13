#include "tunnel_candidate_scan.hpp"

#include <algorithm>

namespace keen_pbr3 {

TunnelCandidateScan::TunnelCandidateScan(CoverageIndex coverage,
                                         TunnelScanConfig config)
    : coverage_(std::move(coverage)),
      config_(config),
      // The predicate holds a reference to coverage_, which lives as long as
      // this object does. Built here rather than taken from outside so the
      // lifetime is one thing to reason about instead of two.
      queue_([this](const std::string& host) {
                 return coverage_excludes_candidate(
                     classify_coverage(coverage_, host));
             },
             config.queue_cap) {}

bool proposal_confirmed_by_registry(
    const TunnelCandidateProposal& proposal) noexcept {
    return proposal.verdict == DifferentialVerdict::blocked_here &&
           proposal.registry_blocked.has_value() && *proposal.registry_blocked;
}

void TunnelCandidateScan::set_registry_lookup(RegistryFn lookup) {
    registry_lookup_ = std::move(lookup);
}

void TunnelCandidateScan::enable_registry_retry(Clock clock, std::function<bool()> ready) {
    clock_ = std::move(clock);
    ready_ = std::move(ready);
}

void TunnelCandidateScan::observe(const std::vector<std::string>& log_lines) {
    for (const auto& line : log_lines) {
        NfqwsLogEvent event;
        if (!parse_nfqws_log_line(line, event)) {
            continue;
        }
        const auto pending = std::find_if(pending_.begin(), pending_.end(),
            [&](const Pending& p) { return p.candidate.host == event.host; });
        if (pending != pending_.end()) {
            if (event.evidence == NfqwsEvidence::recovered) pending_.erase(pending);
            else if (pending->expires > clock_()) continue;
            else pending_.erase(pending);
        }
        queue_.observe(event);
    }
}

std::size_t TunnelCandidateScan::queued() const noexcept {
    return queue_.size();
}

bool TunnelCandidateScan::has_runnable_candidate() const {
    if (queued()) return true;
    if (pending_.empty() || !clock_ || !ready_ || !ready_()) return false;
    const auto now = clock_();
    return std::any_of(pending_.begin(), pending_.end(), [now](const Pending& p) {
        return p.due <= now && now < p.expires;
    });
}

std::vector<ProbeCandidate> TunnelCandidateScan::queue() const {
    return queue_.ranked();
}

TunnelScanReport TunnelCandidateScan::run_pass(const ProbeFn& probe) {
    return run_pass(probe, config_.max_probes_per_pass);
}

void TunnelCandidateScan::update_coverage(CoverageIndex coverage) {
    coverage_ = std::move(coverage);
    pending_.erase(std::remove_if(pending_.begin(), pending_.end(), [&](const Pending& p) {
        return coverage_excludes_candidate(classify_coverage(coverage_, p.candidate.host));
    }), pending_.end());
    for (const auto& candidate : queue_.ranked()) {
        if (coverage_excludes_candidate(classify_coverage(coverage_, candidate.host))) {
            queue_.forget(candidate.host);
        }
    }
}

TunnelScanReport TunnelCandidateScan::run_pass(const ProbeFn& probe,
                                             std::size_t pass_budget) {
    TunnelScanReport report;
    if (!probe) {
        report.remaining = queue_.size();
        return report;
    }

    auto ranked = queue_.ranked();
    const auto now = clock_ ? clock_() : 0;
    std::optional<Pending> retry;
    // At most one deferred candidate per pass, sharing the normal budget.
    // Never reuse a previous network verdict, even after a short outage.
    pending_.erase(std::remove_if(pending_.begin(), pending_.end(),
        [&](const Pending& p) { return p.expires <= now; }), pending_.end());
    if (pass_budget && !pending_.empty() && ready_ && ready_()) {
        const auto due = std::find_if(pending_.begin(), pending_.end(),
            [&](const Pending& p) { return p.due <= now; });
        if (due != pending_.end()) {
            const bool alternate = !ranked.empty() && pass_budget == 1;
            if (!alternate || retry_turn_) {
                retry = *due;
                pending_.erase(due);
                ranked.insert(ranked.begin(), retry->candidate);
            }
            if (alternate) retry_turn_ = !retry_turn_;
        }
    }
    const auto limit = std::min(ranked.size(),
                                std::min(config_.max_probes_per_pass, pass_budget));

    for (std::size_t index = 0; index < limit; ++index) {
        const auto& candidate = ranked[index];
        const auto answer = probe(candidate.host);
        ++report.probed;

        switch (answer.verdict) {
            case DifferentialVerdict::blocked_here: {
                TunnelCandidateProposal proposal;
                proposal.host = candidate.host;
                proposal.verdict = answer.verdict;
                proposal.failures = candidate.failures;
                proposal.dpi_specific = candidate.dpi_specific;
                proposal.nfqws_was_asked =
                    nfqws_was_asked_about(coverage_, candidate.host);
                proposal.direct_detail = answer.direct.detail;
                proposal.tunnel_detail = answer.tunnel.detail;
                // Asked only here, about a host a tunnel would fix, so the
                // lookups cost one per proposal rather than one per candidate.
                if (registry_lookup_) {
                    proposal.registry_blocked = registry_lookup_(candidate.host);
                }
                if (!proposal.registry_blocked.has_value() && clock_ && ready_ &&
                    pending_.size() < 64) {
                    constexpr std::uint64_t minute = 60000;
                    Pending p{candidate, now + 24 * 60 * minute, now, 0};
                    if (index == 0 && retry) {
                        p = *retry;
                        p.due = now + (minute << ++p.attempts);
                    }
                    if (p.attempts < 6) pending_.push_back(std::move(p));
                }
                report.proposals.push_back(std::move(proposal));
                break;
            }
            case DifferentialVerdict::down_everywhere:
                ++report.down_everywhere;
                break;
            case DifferentialVerdict::works_without_help:
                ++report.works_without_help;
                break;
            case DifferentialVerdict::tunnel_broken:
                ++report.tunnel_broken;
                break;
            case DifferentialVerdict::inconclusive:
                ++report.inconclusive;
                break;
        }

        // Out of the queue whatever the answer. A host that stayed would be
        // probed again every pass and keep the ones behind it waiting; nfqws2
        // will complain again if it is still broken, and then it comes back
        // with fresh evidence rather than stale.
        queue_.forget(candidate.host);
    }

    report.remaining = queue_.size();
    return report;
}

}  // namespace keen_pbr3
