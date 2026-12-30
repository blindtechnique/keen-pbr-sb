#pragma once

#include "../util/nfqws_rotator_state.hpp"
#include "../util/nfqws_config.hpp"
#include <nlohmann/json.hpp>

#include <charconv>
#include <ctime>
#include <string_view>
#include <sstream>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

namespace keen_pbr3::nfqws_status {

inline std::optional<int> queue_from_line(std::string_view line) {
    const auto key = line.find_first_not_of(" \t");
    if (key == line.npos || line.compare(key, 11, "NFQUEUE_NUM") != 0) return {};
    const auto eq = line.find('=', key);
    if (eq == line.npos) return {};
    const auto start = line.find_first_not_of(" \t\"'", eq + 1);
    if (start == line.npos || line[start] < '0' || line[start] > '9') return {};
    int value{};
    const auto parsed = std::from_chars(line.data() + start, line.data() + line.size(), value);
    if (parsed.ec != std::errc{} || value > 65535) return {};
    return value;
}

inline constexpr int default_queue = 300;

// The dashboard reads just the prefix; the editor already owns the full file.
inline int queue_number(std::istream& input) {
    std::string line;
    while (std::getline(input, line)) {
        if (const auto queue = queue_from_line(line)) return *queue;
    }
    return default_queue;
}

inline int queue_number(std::string_view content) {
    while (!content.empty()) {
        const auto end = content.find('\n');
        if (const auto queue = queue_from_line(content.substr(0, end))) return *queue;
        if (end == content.npos) break;
        content.remove_prefix(end + 1);
    }
    return default_queue;
}

inline std::optional<std::uint64_t> nfqws_process_age_seconds(
    const NfqwsProcessGeneration& generation) {
    const long ticks_per_second = ::sysconf(_SC_CLK_TCK);
    if (ticks_per_second <= 0) return std::nullopt;
    struct timespec uptime {};
#ifdef CLOCK_BOOTTIME
    constexpr clockid_t uptime_clock = CLOCK_BOOTTIME;
#else
    constexpr clockid_t uptime_clock = CLOCK_MONOTONIC;
#endif
    if (::clock_gettime(uptime_clock, &uptime) != 0 || uptime.tv_sec < 0) {
        return std::nullopt;
    }
    const auto ticks = static_cast<std::uint64_t>(uptime.tv_sec) *
                           static_cast<std::uint64_t>(ticks_per_second) +
                       static_cast<std::uint64_t>(uptime.tv_nsec) *
                           static_cast<std::uint64_t>(ticks_per_second) /
                           1000000000ULL;
    if (generation.start_ticks > ticks) return std::nullopt;
    return (ticks - generation.start_ticks) /
           static_cast<std::uint64_t>(ticks_per_second);
}

inline nlohmann::json rotator_histogram_json(
    const std::map<std::uint32_t, std::uint64_t>& histogram) {
    nlohmann::json rendered = nlohmann::json::array();
    for (const auto& [value, targets] : histogram) {
        rendered.push_back({{"value", value}, {"targets", targets}});
    }
    return rendered;
}

inline nlohmann::json rotator_events(const NfqwsProcessGeneration& process,
                                     const std::string& activity) {
    auto events = nlohmann::json::array();
    std::istringstream lines(activity);
    std::string line;
    if (!std::getline(lines, line) || line != std::to_string(process.pid) + "-" +
        std::to_string(process.start_ticks)) return events;
    while (events.size() < 32 && std::getline(lines, line)) {
        std::istringstream row(line);
        std::int64_t time{}, bytes{};
        unsigned slot{}, next{};
        std::string pool, server, protocol, reason, extra;
        if (!(row >> time >> pool >> server >> protocol >> slot >> next >> reason >> bytes) ||
            (row >> extra) || time <= 0 || bytes < 0 || !slot || !next || slot > 4096 || next > 4096 ||
            pool.size() > 128 || server.size() > 45 || reason.size() > 32 ||
            server.find_first_not_of("0123456789.:abcdefABCDEF") != std::string::npos ||
            (protocol != "udp" && protocol != "tcp")) continue;
        events.push_back({{"time",time}, {"pool",pool}, {"server",server}, {"protocol",protocol},
                          {"slot",slot}, {"next",next}, {"reason",reason}, {"bytes",bytes}});
    }
    return events;
}

inline nlohmann::json rotator_state(
    const std::string& active_content,
    const std::vector<pid_t>& processes,
    const std::string& directory) {
    NfqwsRotatorStateSelection selection;
    selection.reporter_expected =
        nfqws_config_has_owned_rotator_telemetry(active_content);
    selection.now_unix = static_cast<std::int64_t>(std::time(nullptr));

    if (selection.reporter_expected && processes.size() == 1U) {
        const auto generation = read_nfqws_process_generation(
            static_cast<std::int64_t>(processes.front()));
        if (generation.has_value()) {
            const auto age = nfqws_process_age_seconds(*generation);
            if (age.has_value()) {
                selection.process_generation = generation;
                selection.process_age_seconds = *age;
                selection.snapshot_candidates =
                    read_nfqws_rotator_snapshot_candidates(
                        directory);
            }
        }
    }

    const auto state = select_nfqws_rotator_state(selection);
    nlohmann::json rendered{
        {"schema", 1},
        {"status", nfqws_rotator_state_status_name(state.status)},
        {"observed_at", nullptr},
        {"truncated", false},
        {"pools", nlohmann::json::object()},
        {"events", selection.process_generation ? rotator_events(*selection.process_generation,
                                    read_rotator_activity(directory))
                                                : nlohmann::json::array()},
    };
    if (!state.snapshot.has_value()) return rendered;

    rendered["observed_at"] = state.snapshot->observed_at_unix;
    rendered["truncated"] = state.snapshot->truncated;
    const bool exact = state.status == NfqwsRotatorStateStatus::ready &&
                       !state.snapshot->truncated;
    for (const auto& pool : state.snapshot->pools) {
        nlohmann::json pool_json{
            {"tracked_targets", pool.tracked_targets},
            {"active_slot", nullptr},
            {"slot_count", nullptr},
            {"pending_failures", nullptr},
            {"max_pending_failures", nullptr},
            {"active_slot_histogram",
             rotator_histogram_json(pool.slot_histogram)},
            {"slot_count_histogram",
             rotator_histogram_json(pool.slot_count_histogram)},
            {"pending_failure_histogram",
             rotator_histogram_json(pool.pending_failure_histogram)},
        };
        if (exact) {
            if (const auto value = pool.unanimous_slot()) {
                pool_json["active_slot"] = *value;
            }
            if (const auto value = pool.unanimous_slot_count()) {
                pool_json["slot_count"] = *value;
            }
            if (const auto value = pool.unanimous_pending_failures()) {
                pool_json["pending_failures"] = *value;
            }
            pool_json["max_pending_failures"] =
                pool.max_pending_failures();
        }
        rendered["pools"][pool.key] = std::move(pool_json);
    }
    return rendered;
}

} // namespace keen_pbr3::nfqws_status
