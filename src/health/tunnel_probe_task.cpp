#include "tunnel_probe_task.hpp"

#include <algorithm>
#include <mutex>
#include <sstream>
#include <utility>

namespace keen_pbr3 {

void TunnelProbeTask::Io::use_local_registry(std::shared_ptr<ProbeRegistry> registry) {
    registry_lookup = [registry](const std::string& host) { return registry->lookup(host); };
    registry_status = [registry]() { return registry->status(); };
}

TunnelProbeTask::TunnelProbeTask(Io io) : io_(std::move(io)) {}

TunnelProbeTask::PassOutcome TunnelProbeTask::run(const Config& config) {
    return run(config, resolve_tunnel_probe_setup(config));
}

TunnelProbeTask::PassOutcome TunnelProbeTask::run(
    const Config& config, const TunnelProbeSetupResult& setup_result) {
    PassOutcome outcome;
    if (!setup_result.setup.has_value()) {
        scan_.reset();
        ips_.reset();
        scan_key_.clear();
        outcome.refusal = setup_result.refusal;
        return outcome;
    }
    const auto& setup = *setup_result.setup;
    if (setup.require_registry_confirmation) {
        outcome.registry = io_.registry_status ? io_.registry_status()
            : ProbeRegistry::Status{"unavailable", 0};
    }

    const auto read_limited = [this](const std::string& path) {
        if (io_.read_limited_file) {
            return io_.read_limited_file(path, kListReadBudget);
        }
        auto text = io_.read_file(path);
        return text.size() <= kListReadBudget
                   ? std::optional<std::string>{std::move(text)}
                   : std::nullopt;
    };
    const auto current_setup_matches = [this, &setup]() {
        if (!io_.current_setup) return true;
        const auto current = io_.current_setup();
        return current && current->outbound_tag == setup.outbound_tag &&
               current->interface == setup.interface &&
               current->list_name == setup.list_name &&
               current->list_file == setup.list_file &&
               current->exclude_file == setup.exclude_file &&
               current->ip_enabled == setup.ip_enabled &&
               current->ip_observe_only == setup.ip_observe_only &&
               current->require_registry_confirmation ==
                   setup.require_registry_confirmation;
    };
    if (!current_setup_matches()) {
        outcome.target_changed = true;
        return outcome;
    }

    std::optional<std::string> existing;
    std::optional<std::string> excluded;
    {
        // The same short file mutex is used by explicit panel list edits.
        // Never hold it while following logs or making network requests.
        std::lock_guard<std::mutex> guard(tunnel_probe_list_io_mutex());
        if (io_.ensure_file) io_.ensure_file(setup.list_file);
        existing = read_limited(setup.list_file);
        excluded = read_limited(setup.exclude_file);
    }
    if (!existing || !excluded) {
        outcome.write_failed = true;
        return outcome;
    }

    const auto source_config = read_limited(kNfqwsConfigPath);
    if (!source_config) {
        outcome.source_error = NfqwsScanSourceError::config_unreadable;
        return outcome;
    }
    const auto source_result = read_nfqws_scan_source(
        kNfqwsConfigPath, [this, &source_config](const std::string& path) {
            return path == kNfqwsConfigPath ? *source_config : io_.read_file(path);
        });
    NfqwsScanSource source;
    if (source_result.source) {
        source = *source_result.source;
    } else {
        outcome.source_error = source_result.error;
        // Reviews need the provider device, not nfqws's evidence log. An
        // already routed host deliberately no longer produces that evidence.
        if (source_result.error != NfqwsScanSourceError::no_debug_log) {
            return outcome;
        }
        source.isp_interface = nfqws_flag_value(*source_config, "ISP_INTERFACE");
        if (source.isp_interface.empty()) {
            outcome.source_error = NfqwsScanSourceError::no_isp_interface;
            return outcome;
        }
    }

    const auto target_is_current = [&]() {
        if (!current_setup_matches()) return false;
        const auto text = read_limited(kNfqwsConfigPath);
        return text && nfqws_flag_value(*text, "ISP_INTERFACE") == source.isp_interface;
    };
    const std::string context = tunnel_probe_review_context(
        setup.outbound_tag, setup.interface, source.isp_interface,
        setup.list_name, setup.list_file);
    const std::string key = context + '\n' + source.log_path + '\n' +
                            std::to_string(setup.max_probes_per_pass) + '\n' +
                            (setup.require_registry_confirmation ? "registry" : "all");
    if (scan_key_ != key) {
        scan_.reset();
        scan_key_ = key;
        log_position_ = LogPosition{};
        single_probe_review_turn_ = true;
    }
    const bool ip_active = setup.ip_enabled && io_.clock_unix_ms &&
        ((source_result.source && io_.observe_flow) || io_.video_targets) &&
        !source.isp_interface.empty() && source.isp_interface != setup.interface;
    const auto now_ip = ip_active ? io_.clock_unix_ms() : 0U;
    const auto ip_context = key + (setup.ip_observe_only ? "\nobserve" : "\nstrict");
    if (!ip_active || ip_context_ != ip_context) {
        ips_.reset();
        single_probe_ip_turn_ = false;
    }
    ip_context_ = ip_context;
    ips_.expire(now_ip);
    if (source_result.source) {
        auto coverage = build_scan_coverage(config, source);
        CoverageIndex::RoutingList routed;
        routed.name = setup.list_name;
        routed.domains = parse_host_list_file(*existing);
        coverage.routing_lists.push_back(std::move(routed));

        // Excluded hosts count as covered, so they are never even probed.
        // Refusing them only at the moment of writing would still cost two
        // requests each, every pass, to ask a question already answered.
        CoverageIndex::RoutingList never;
        never.name = setup.list_name + " (excluded)";
        never.domains = parse_host_list_file(*excluded);
        coverage.routing_lists.push_back(std::move(never));

        if (scan_) {
            scan_->update_coverage(std::move(coverage));
        } else {
            TunnelScanConfig scan_config;
            scan_config.max_probes_per_pass = setup.max_probes_per_pass;
            scan_ = std::make_unique<TunnelCandidateScan>(std::move(coverage),
                                                          scan_config);
            if (setup.require_registry_confirmation && io_.registry_lookup) {
                scan_->set_registry_lookup(io_.registry_lookup);
                if (io_.registry_status && io_.clock_unix_ms) {
                    scan_->enable_registry_retry(io_.clock_unix_ms, [status = io_.registry_status]() {
                        const auto state = status().state;
                        return state == "current" || state == "cached";
                    });
                }
            }
        }
    }

    if (scan_) {
        std::uint64_t log_size = 0;
        std::string fingerprint;
        if (!io_.stat_log || !io_.stat_log(source.log_path, log_size, fingerprint) ||
            log_size == 0) {
            outcome.log_empty = true;
        } else {
            const auto decision = decide_follow(log_position_, log_size, fingerprint);
            if (decision == FollowDecision::restart) {
                log_position_ = LogPosition{};
                outcome.log_restarted = true;
            }
            if (decision != FollowDecision::nothing_new) {
                const auto chunk = io_.read_log_from(
                    source.log_path, log_position_.offset, kLogReadBudget);
                auto followed = split_followed_lines(log_position_, chunk, kLogReadBudget);
                log_position_ = std::move(followed.position);
                log_position_.fingerprint = fingerprint;
                outcome.new_log_lines = followed.lines.size();
                scan_->observe(followed.lines);
                if (ip_active && io_.observe_flow && !followed.lines.empty()) {
                    auto found = io_.observe_flow(followed.lines, now_ip);
                    if (found && !local_probe_endpoint(config, found->address))
                        ips_.observe(*found, setup.outbound_tag, now_ip);
                }
            }
        }
    }

    // Dedicated video pools may never enter the autohostlist debug log.
    // Feed the same bounded queue, not the domain list or a second probe loop.
    if (ip_active && io_.video_targets) {
        for (const auto& target : io_.video_targets(now_ip)) {
            if (!local_probe_endpoint(config, target.address))
                ips_.observe(target, setup.outbound_tag, now_ip);
        }
    }

    std::vector<std::string> due_reviews;
    const bool reviews_enabled = io_.clock_unix_ms && io_.load_review && io_.save_review;
    if (reviews_enabled) {
        std::lock_guard<std::mutex> guard(tunnel_probe_list_io_mutex());
        if (!target_is_current()) {
            outcome.target_changed = true;
            return outcome;
        }
        existing = read_limited(setup.list_file);
        excluded = read_limited(setup.exclude_file);
        if (!existing || !excluded) {
            outcome.write_failed = true;
            return outcome;
        }
        std::string error;
        auto state = io_.load_review(setup.list_file, error);
        const auto now = io_.clock_unix_ms();
        if (sync_tunnel_probe_review(state, context, parse_host_list_file(*existing),
                                    parse_host_list_file(*excluded), now)) {
            outcome.review_write_failed = !io_.save_review(setup.list_file, state, error);
        }
        // If the initial history cannot be saved, spending network work on
        // the same new record each minute would produce no durable progress.
        // Candidate discovery keeps its full budget and continues normally.
        if (!outcome.review_write_failed) {
            due_reviews = due_tunnel_probe_reviews(state, now, 1U);
        }
    }

    const auto allowed = [](const auto& routed, const auto& never,
                            const std::string& host, const std::string& ip) {
        return !nfqws::match_hostlist(never, host) &&
               std::find(never.begin(), never.end(), ip) == never.end() &&
               std::find(routed.begin(), routed.end(), ip) == routed.end();
    };
    IpObservation* item = nullptr;
    if (ip_active && !ips_.rows().empty()) {
        const auto routed = parse_host_list_file(*existing);
        const auto never = parse_host_list_file(*excluded);
        item = ips_.next(now_ip, [&](const IpObservation& row) {
            return allowed(routed, never, row.host, row.address) &&
                   !local_probe_endpoint(config, row.address);
        });
    }
    // Reserve at most one slot for a due IP. With a single slot alternate
    // with the domain queue, whose existing review/retry rotation is preserved.
    std::size_t candidate_budget = setup.max_probes_per_pass;
    if (item && candidate_budget) {
        if (candidate_budget > 1 || (due_reviews.empty() && (!scan_ || !scan_->has_runnable_candidate()))) {
            --candidate_budget;
        } else {
            if (single_probe_ip_turn_) --candidate_budget;
            single_probe_ip_turn_ = !single_probe_ip_turn_;
        }
    }
    bool review_this_pass = candidate_budget && !due_reviews.empty();
    if (review_this_pass && candidate_budget == 1U && scan_ && scan_->has_runnable_candidate()) {
        review_this_pass = single_probe_review_turn_;
        single_probe_review_turn_ = !single_probe_review_turn_;
    }
    if (review_this_pass) --candidate_budget;

    const auto probe = [this, &source, &setup, &outcome, &target_is_current,
                        &read_limited](const std::string& host, bool review) {
        if (!target_is_current()) {
            outcome.target_changed = true;
            return DifferentialProbeReport{};
        }
        std::optional<std::string> current_list;
        std::optional<std::string> current_excluded;
        {
            std::lock_guard<std::mutex> guard(tunnel_probe_list_io_mutex());
            current_list = read_limited(setup.list_file);
            current_excluded = read_limited(setup.exclude_file);
        }
        if (!current_list || !current_excluded) return DifferentialProbeReport{};
        const auto routed_hosts = parse_host_list_file(*current_list);
        const auto excluded_hosts = parse_host_list_file(*current_excluded);
        if (nfqws::match_hostlist(excluded_hosts, host)) return DifferentialProbeReport{};
        if (review) {
            if (std::find(routed_hosts.begin(), routed_hosts.end(), host) == routed_hosts.end()) {
                return DifferentialProbeReport{};
            }
        } else if (nfqws::match_hostlist(routed_hosts, host)) {
            return DifferentialProbeReport{};
        }
        DifferentialProbeRequest request;
        request.url = "https://" + host + "/";
        request.direct = DifferentialPath{0U, source.isp_interface};
        request.tunnel = DifferentialPath{0U, setup.interface};
        ++outcome.probed;
        outcome.ran = true;
        const auto answer = io_.run_probe(request);
        if (!target_is_current()) {
            outcome.target_changed = true;
            return DifferentialProbeReport{};
        }
        return answer;
    };

    if (review_this_pass) {
        const auto& host = due_reviews.front();
        const auto before_probe = outcome.probed;
        const auto answer = probe(host, true);
        if (outcome.target_changed) return outcome;
        const bool request_observed = outcome.probed != before_probe;
        if (request_observed) ++outcome.reviewed;
        else ++candidate_budget;
        std::lock_guard<std::mutex> guard(tunnel_probe_list_io_mutex());
        if (!target_is_current()) {
            outcome.target_changed = true;
            return outcome;
        }
        const auto current_list = read_limited(setup.list_file);
        const auto current_excluded = read_limited(setup.exclude_file);
        if (current_list && current_excluded) {
            std::string error;
            auto state = io_.load_review(setup.list_file, error);
            const auto now = io_.clock_unix_ms();
            const bool synced = sync_tunnel_probe_review(
                state, context, parse_host_list_file(*current_list),
                parse_host_list_file(*current_excluded), now);
            const bool observed = request_observed && observe_tunnel_probe_review(
                state, context, host, answer.verdict, now);
            if ((synced || observed) && !io_.save_review(setup.list_file, state, error)) {
                outcome.review_write_failed = true;
            }
        } else {
            outcome.review_write_failed = true;
        }
    }

    TunnelScanReport report;
    if (scan_ && target_is_current()) {
        report = scan_->run_pass(
            [&](const std::string& host) { return probe(host, false); }, candidate_budget);
        outcome.ran = outcome.ran || !outcome.log_empty;
        outcome.remaining = report.remaining;
        outcome.registry_pending = scan_->pending_registry();
        if (setup.require_registry_confirmation && io_.registry_status)
            outcome.registry = io_.registry_status();
    }
    IpObservation* promote = nullptr;
    if (ip_active && !outcome.target_changed && target_is_current()) {
        // Exclusions may have changed during the domain checks.
        if (item && outcome.probed < setup.max_probes_per_pass) {
            std::lock_guard<std::mutex> guard(tunnel_probe_list_io_mutex());
            const auto current = read_limited(setup.list_file);
            const auto never = read_limited(setup.exclude_file);
            if (!current || !never || !allowed(parse_host_list_file(*current),
                    parse_host_list_file(*never), item->host, item->address)) item = nullptr;
        }
        if (item && outcome.probed < setup.max_probes_per_pass) {
            DifferentialProbeRequest req;
            req.url = "https://" + item->host + "/";
            req.direct = {0, source.isp_interface};
            req.tunnel = {0, setup.interface};
            req.pinned_ip = item->address;
            req.timeout_ms = 3000;
            outcome.ran = true;
            ++outcome.probed;
            const auto response = io_.run_probe(req);
            if (!target_is_current()) {
                ips_.reset();
                outcome.target_changed = true;
                return outcome;
            }
            // Budget by pass start, not HTTP completion: a three-second timeout
            // must not skip the next one-minute tick. Proof uses the live clock below.
            if (IpObservations::record(*item, response, setup.ip_observe_only, now_ip))
                promote = item;
        }
        outcome.ip_observations = ips_.rows();
    }
    if (outcome.target_changed || (report.proposals.empty() && !promote)) return outcome;

    {
        std::lock_guard<std::mutex> guard(tunnel_probe_list_io_mutex());
        if (!target_is_current()) {
            outcome.target_changed = true;
            return outcome;
        }
        // Re-read after the network work: keep panel edits, comments and
        // exclusions, and never write the pass's stale pre-probe snapshot.
        const auto current_list = read_limited(setup.list_file);
        const auto current_excluded = read_limited(setup.exclude_file);
        if (!current_list || !current_excluded) {
            outcome.write_failed = true;
            return outcome;
        }
        auto plan = plan_host_append(*current_list, *current_excluded,
                                     report.proposals, setup.require_registry_confirmation);
        outcome.unconfirmed = std::move(plan.unconfirmed);
        for (const auto& entry : report.proposals) {
            if (!entry.registry_blocked.has_value() &&
                std::find(outcome.unconfirmed.begin(), outcome.unconfirmed.end(), entry.host)
                    != outcome.unconfirmed.end()) outcome.registry_unknown.push_back(entry.host);
        }
        outcome.already_present = std::move(plan.already_present);
        // Only a committed entry is terminal. A failed write must leave the
        // observation eligible for the remaining comparison in its budget.
        bool append_ip = false;
        if (promote && setup.ip_enabled && !setup.ip_observe_only &&
            allowed(parse_host_list_file(*current_list), parse_host_list_file(*current_excluded),
                    promote->host, promote->address)) {
            if (io_.confirm_ip && io_.confirm_ip(promote->address, io_.clock_unix_ms())) {
                plan.to_append.push_back(promote->address);
                append_ip = true;
            } else {
                promote->status = "unconfirmed";
                outcome.ip_observations = ips_.rows();
            }
        }
        if (plan.to_append.empty()) return outcome;
        const auto rendered = render_appended_list(*current_list, plan.to_append);
        if (rendered.size() > kListReadBudget || !io_.write_file ||
            !io_.write_file(setup.list_file, rendered)) {
            outcome.write_failed = true;
            return outcome;
        }
        if (append_ip) {
            promote->status = "confirmed";
            outcome.ip_observations = ips_.rows();
        }
        outcome.appended = std::move(plan.to_append);
    }
    if (io_.on_list_changed) io_.on_list_changed(setup);
    return outcome;
}

std::string TunnelProbeTask::describe(const PassOutcome& outcome) {
    if (outcome.refusal != TunnelProbeRefusal::none) {
        return describe_tunnel_probe_refusal(outcome.refusal);
    }
    if (outcome.target_changed) {
        return "the probe target changed during the pass; old results were not applied";
    }
    std::string source_note;
    switch (outcome.source_error) {
        case NfqwsScanSourceError::config_unreadable:
            source_note = "nfqws2's configuration could not be read";
            break;
        case NfqwsScanSourceError::no_debug_log:
            source_note = "nfqws2 is not writing its auto-hostlist decisions anywhere";
            break;
        case NfqwsScanSourceError::no_isp_interface:
            source_note = "nfqws2's configuration does not say which device faces the "
                          "provider";
            break;
        case NfqwsScanSourceError::ok:
            break;
    }
    if (!outcome.ran && !source_note.empty()) return source_note;
    if (outcome.log_empty && !outcome.ran) {
        return "nfqws2 has recorded nothing to look at yet";
    }

    std::ostringstream out;
    out << "read " << outcome.new_log_lines << " new log line(s)";
    if (outcome.log_restarted) out << " (log was rotated, re-read from the start)";
    out << "; probed " << outcome.probed << ", " << outcome.remaining
        << " left for the next pass";
    if (outcome.reviewed > 0U) {
        out << "; reviewed " << outcome.reviewed << " already routed host(s)";
    }
    if (outcome.review_write_failed) out << "; review metadata could not be saved";
    if (!source_note.empty()) out << "; " << source_note;
    if (outcome.log_empty) out << "; no new nfqws log evidence";
    if (!outcome.appended.empty()) {
        out << "; routed " << outcome.appended.size() << " host(s):";
        for (const auto& host : outcome.appended) out << ' ' << host;
    } else if (outcome.write_failed) {
        out << "; the list file could not be written, so nothing was routed";
    } else {
        out << "; nothing to route";
    }
    if (!outcome.unconfirmed.empty()) {
        // Named, not counted. These are the hosts a tunnel would fix and the
        // registry does not name - the ones worth a human deciding about, and
        // "2 held back" tells that human nothing.
        out << "; held back by the registry check:";
        constexpr std::size_t kMaxNamed = 8U;
        std::size_t named = 0;
        for (const auto& host : outcome.unconfirmed) {
            if (named == kMaxNamed) {
                out << " and " << (outcome.unconfirmed.size() - named)
                    << " more";
                break;
            }
            out << ' ' << host;
            ++named;
        }
    }
    if (!outcome.already_present.empty()) {
        out << "; " << outcome.already_present.size() << " already listed";
    }
    if (outcome.registry.state != "disabled") {
        out << "; local registry: " << outcome.registry.state
            << ", no answer: " << outcome.registry_unknown.size()
            << ", waiting: " << outcome.registry_pending;
    }
    return out.str();
}

}  // namespace keen_pbr3
