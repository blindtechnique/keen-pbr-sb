// The daemon's half of the "nfqws2 could not fix it, a tunnel can" automation.
//
// Deliberately its own translation unit. Everything here is two Daemon methods
// and the filesystem and network they need; keeping them out of
// daemon_runtime.cpp keeps this feature from colliding with every other change
// to that file, which is the busiest in the project.

#include "daemon.hpp"

// daemon.hpp only forward-declares the scheduler; arming a repeating task
// needs the definition.
#include "scheduler.hpp"
#include "tunnel_probe_route.hpp"
#include "../config/config_writer.hpp"

#include "../health/differential_probe.hpp"
#include "../health/nfqws_scan_source.hpp"
#include "../health/probe_ip_registry.hpp"
#include "../health/tunnel_probe_report.hpp"
#include "../health/tunnel_probe_review.hpp"
#include "../http/http_transport.hpp"
#include "../log/logger.hpp"
#include "../log/notification_state.hpp"
#ifdef WITH_API
#include "../api/handler_logs.hpp"
#include "../api/handler_nfqws.hpp"
#endif

#include <chrono>
#include <cerrno>
#include <fstream>
#include <memory>
#include <utility>

namespace keen_pbr3 {

TunnelProbeSetupResult RuntimeStateStore::tunnel_probe_setup(const Config& config) const {
    KPBR_SHARED_LOCK(lock, mutex_);
    return resolve_applied_tunnel_probe_setup(config, snapshot_);
}

void Daemon::schedule_tunnel_probe() {
    configure_probe_evidence("/opt/var/lib/keen-pbr/probe-additions.json");
    // The interval belongs to the configuration, so the timer cannot simply be
    // armed with it: both the interval and the switch may change while the
    // daemon runs. Ticking once a minute and letting the pass decide whether
    // it is due costs one resolve per minute and lets either take effect
    // without a restart.
    constexpr auto kTick = std::chrono::minutes(1);

    // The API edits the automation's lists - removing a host, or barring it for
    // good - and a list only takes effect when the firewall reads it. This is
    // how a handler asks for that without being wired into the daemon.
    set_tunnel_probe_refresh_hook([this]() {
        post_control_task(
            [this]() {
                schedule_netfilter_runtime_refresh(
                    NetfilterRefreshReason::full);
            },
            "tunnel-probe-hosts-edited");
    });

    scheduler_->schedule_repeating(
        kTick,
        [this]() {
            const auto& probe = active_config_snapshot_->config.tunnel_probe;
            if (!probe || !probe->enabled.value_or(false)) return;

            const auto now = std::chrono::steady_clock::now();
            const auto interval = probe->interval_ms.value_or(60000);
            const auto due = std::chrono::milliseconds(
                interval >= 60000 && interval <= 86400000 ? interval : 60000);
            if (tunnel_probe_last_pass_.has_value() &&
                now - *tunnel_probe_last_pass_ < due) {
                return;
            }

            // A pass is minutes of real requests and the timer does not wait
            // for it. Without this a slow pass would be joined by the next.
            if (tunnel_probe_running_.exchange(true)) return;
            tunnel_probe_last_pass_ = now;

            const bool posted = blocking_executor_.try_post(
                "tunnel-probe",
                [this, config = active_config_snapshot_->config]() { run_tunnel_probe_pass(config); });
            if (!posted) tunnel_probe_running_.store(false);
        },
        "tunnel-probe");
}

void Daemon::run_tunnel_probe_pass(const Config& config) noexcept {
    auto& log = Logger::instance();
    try {
        const auto cache_dir = config.daemon && config.daemon->cache_dir
            ? *config.daemon->cache_dir : std::string{"/var/cache/keen-pbr"};
        if (!tunnel_probe_task_ || cache_dir != tunnel_probe_cache_dir_) {
            TunnelProbeTask::Io io;
            io.read_file = [](const std::string& path) {
                return read_whole_file(path);
            };
            io.read_limited_file = [](const std::string& path,
                                      std::size_t limit) -> std::optional<std::string> {
                errno = 0;
                std::ifstream file(path, std::ios::binary);
                if (!file.is_open()) {
                    return errno == ENOENT ? std::optional<std::string>{std::string{}}
                                          : std::nullopt;
                }
                std::string text(limit + 1U, '\0');
                file.read(text.data(), static_cast<std::streamsize>(text.size()));
                const auto size = static_cast<std::size_t>(file.gcount());
                if (file.bad() || size > limit) return std::nullopt;
                text.resize(size);
                return text;
            };
            io.clock_unix_ms = []() {
                return static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count());
            };
            io.observe_flow = [](const std::vector<std::string>& lines, std::uint64_t now) {
                std::ifstream flows("/proc/net/nf_conntrack");
                return observed_https_target(lines, flows, now);
            };
#ifdef WITH_API
            io.video_targets = [](std::uint64_t now) {
                return observed_video_targets(current_nfqws_video_history(), now);
            };
#endif
            io.confirm_ip = independently_confirmed_ip;
#ifdef KEEN_PBR_PROBE_IP_PUBLIC_KEY
            auto ip_index = std::make_shared<ProbeIpRegistry>(cache_dir, io.clock_unix_ms);
            if (ip_index->enabled()) {
                io.confirm_ip = [ip_index](const std::string& ip, std::uint64_t now) {
                    return ip_index->confirms(ip, now) || independently_confirmed_ip(ip, now);
                };
            }
#endif
            io.load_review = load_tunnel_probe_review;
            auto registry = std::make_shared<ProbeRegistry>(cache_dir, io.clock_unix_ms);
            io.use_local_registry(registry);
            io.save_review = save_tunnel_probe_review;
            io.current_setup = [this]() {
                const auto active = config_store_.pin_active_snapshot();
                return runtime_state_store_.tunnel_probe_setup(active->config).setup;
            };
            io.stat_log = [](const std::string& path,
                             std::uint64_t& size,
                             std::string& fingerprint) {
                std::ifstream file(path, std::ios::binary);
                if (!file.is_open()) return false;
                file.seekg(0, std::ios::end);
                const auto end = file.tellg();
                if (end < 0) return false;
                size = static_cast<std::uint64_t>(end);
                file.seekg(0, std::ios::beg);
                std::string head(kLogFingerprintBytes, '\0');
                file.read(head.data(),
                          static_cast<std::streamsize>(head.size()));
                head.resize(static_cast<std::size_t>(file.gcount()));
                fingerprint = std::move(head);
                return true;
            };
            io.read_log_from = [](const std::string& path,
                                  std::uint64_t offset,
                                  std::size_t budget) -> std::string {
                std::ifstream file(path, std::ios::binary);
                if (!file.is_open()) return {};
                file.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
                if (!file) return {};
                std::string chunk(budget, '\0');
                file.read(chunk.data(),
                          static_cast<std::streamsize>(chunk.size()));
                chunk.resize(static_cast<std::size_t>(file.gcount()));
                return chunk;
            };
            io.ensure_file = [](const std::string& path) {
                std::ifstream existing(path, std::ios::binary);
                if (existing.is_open()) return;
                // Opened for append rather than truncation, so that if two
                // passes ever raced here neither could empty what the other
                // had just written.
                std::ofstream created(path, std::ios::binary | std::ios::app);
            };
            io.write_file = [](const std::string& path,
                               const std::string& contents) {
                try {
                    write_file_atomically(path, contents);
                    return true;
                } catch (const std::exception&) {
                    return false;
                }
            };
            io.run_probe = [](const DifferentialProbeRequest& request) {
                auto transport = default_http_transport();
                return run_differential_probe(*transport, request);
            };
            io.on_list_changed = [this](const TunnelProbeSetup&) {
                // A list file is read when the firewall is applied, so new
                // hosts do nothing until one happens. This runs on a worker
                // thread, so hop back to the control loop to ask for it.
                post_control_task(
                    [this]() {
                        schedule_netfilter_runtime_refresh(
                            NetfilterRefreshReason::full);
                    },
                    "tunnel-probe-list-refresh");
            };
            tunnel_probe_task_ =
                std::make_unique<TunnelProbeTask>(std::move(io));
            tunnel_probe_registry_ = std::move(registry);
#ifdef KEEN_PBR_PROBE_IP_PUBLIC_KEY
            tunnel_probe_ip_registry_ = std::move(ip_index);
#endif
            tunnel_probe_cache_dir_ = cache_dir;
        }

        const auto resolved = runtime_state_store_.tunnel_probe_setup(config);
#ifdef KEEN_PBR_PROBE_IP_PUBLIC_KEY
        // Independent of the Antifilter setting. Never download for observers.
        if (resolved.setup && resolved.setup->ip_enabled && !resolved.setup->ip_observe_only &&
            tunnel_probe_ip_registry_->enabled()) {
            blocking_executor_.try_post("probe-ip-registry", [index = tunnel_probe_ip_registry_]() {
                if (!index->maintain(*default_http_transport()))
                    Logger::instance().warn("IP registry refresh failed; only fresh evidence is accepted");
            });
        }
#endif
        if (resolved.setup && resolved.setup->require_registry_confirmation) {
            // Never wait on a feed transfer in the control loop or a probe.
            blocking_executor_.try_post("probe-registry", [registry = tunnel_probe_registry_]() {
                registry->maintain(*default_http_transport());
            });
        }
        const auto outcome = tunnel_probe_task_->run(config, resolved);

        // Published before anything is logged, so a panel can show the pass
        // whatever the log level is - and a router's log level is `warn`,
        // where an ordinary pass says nothing at all.
        TunnelProbeReport report;
        report.ever_ran = outcome.ran;
        if (outcome.refusal != TunnelProbeRefusal::none) {
            report.refusal = describe_tunnel_probe_refusal(outcome.refusal);
        }
        report.summary = TunnelProbeTask::describe(outcome);
        report.probed = outcome.probed;
        report.remaining = outcome.remaining;
        report.routed = outcome.appended;
        if (!report.routed.empty() && resolved.setup) {
            report.list_name = resolved.setup->list_name;
            report.list_file = resolved.setup->list_file;
            report.outbound = resolved.setup->outbound_tag;
            report.registry_required = resolved.setup->require_registry_confirmation;
        }
        report.ip_observations = outcome.ip_observations;
        report.held_back = outcome.unconfirmed;
        report.registry_status = outcome.registry.state;
        report.registry_updated_at_unix_ms = outcome.registry.source_ms;
        report.registry_unknown = outcome.registry_unknown;
        report.registry_pending = outcome.registry_pending;
        report.finished_at_unix_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());
        if (!publish_tunnel_probe_report(std::move(report)))
            Logger::instance().warn("Could not save tunnel probe diagnostics; routing is unchanged");

        // Only a successful list write yields appended entries. Never turn
        // evidence, an observation or a held-back address into a notification.
        if (!outcome.appended.empty() && resolved.setup && notification_store_) {
            const auto& setup = *resolved.setup;
            const auto& label = setup.notice_route.empty() ? setup.outbound_tag : setup.notice_route;
            std::string error;
            if (!notification_store_->record_probe(label, outcome.appended, error)) {
                log.warn("Could not save the probe notification; list entries are unchanged");
            } else {
                if (!error.empty()) log.warn("{}", error);
#ifdef WITH_API
                // Use the existing stream. The next GET is also sufficient if
                // there is no control loop or the panel is currently closed.
                post_control_task([this]() {
                    if (status_stream_) publish_notification_snapshot(*status_stream_, *notification_store_);
                }, "tunnel-probe-notification");
#endif
            }
        }

        // A pass that refused because the automation is off is the ordinary
        // case and says nothing worth a line; everything else does.
        if (outcome.refusal == TunnelProbeRefusal::disabled) {
            // nothing to say
        } else if (!outcome.appended.empty()) {
            // The one thing an operator must not miss. Routers run at `warn`,
            // where an info line is invisible - and this feature moved their
            // traffic. It is also not reversible in practice: a routed host
            // stops producing the evidence that put it there.
            log.warn("Tunnel probe routed {} host(s) through '{}': {}",
                     outcome.appended.size(),
                     resolved.setup->outbound_tag,
                     TunnelProbeTask::describe(outcome));
        } else {
            log.info("Tunnel probe: {}", TunnelProbeTask::describe(outcome));
        }
    } catch (const std::exception& error) {
        try {
            log.error("Tunnel probe pass failed: {}", error.what());
        } catch (...) {
        }
    } catch (...) {
    }
    tunnel_probe_running_.store(false);
}

}  // namespace keen_pbr3
