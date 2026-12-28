#include "tunnel_probe_report.hpp"

#include "../config/config_writer.hpp"
#include <nlohmann/json.hpp>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <functional>
#include <mutex>
#include <utility>

namespace keen_pbr3 {

namespace {

std::mutex& report_mutex() {
    static std::mutex mutex;
    return mutex;
}

struct AdditionHistory {
    std::string list_name;
    std::string list_file;
    std::vector<ProbeAddition> entries;
};

AdditionHistory& addition_history() {
    static AdditionHistory history;
    return history;
}

TunnelProbeReport& report_storage() {
    static TunnelProbeReport report;
    return report;
}

}  // namespace

namespace {
std::mutex history_writer;
std::string evidence_file;
constexpr std::size_t kMaxEntries = 4096;
constexpr std::size_t kMaxEvidenceBytes = 2 * 1024 * 1024;

AdditionHistory load_provenance(const std::string& path) {
    if (path.empty()) return {};
    try {
        struct stat st{};
        if (::lstat(path.c_str(), &st) || !S_ISREG(st.st_mode) || (st.st_mode & 0077) ||
            st.st_uid != ::geteuid() || st.st_size <= 0 ||
            static_cast<std::uint64_t>(st.st_size) > kMaxEvidenceBytes) return {};
        std::ifstream input(path, std::ios::binary);
        std::string body(static_cast<std::size_t>(st.st_size), '\0');
        if (!input.read(body.data(), st.st_size) || input.peek() != EOF) return {};
        const auto data = nlohmann::json::parse(body);
        if (data.at("version") != 1) return {};
        AdditionHistory h{data.at("id").get<std::string>(), data.at("file").get<std::string>(), {}};
        const auto& rows = data.at("rows");
        if (!rows.is_array() || rows.size() > kMaxEntries) return {};
        for (const auto& row : rows) {
            if (!row.is_array() || row.size() != 3) return {};
            h.entries.push_back({row.at(0).get<std::string>(), row.at(1).get<std::string>(),
                                 row.at(2).get<bool>()});
        }
        return h;
    } catch (const std::exception&) {
        return {}; // Diagnostic data never authorizes or prevents a route.
    }
}

bool flush_provenance(const AdditionHistory& h) noexcept {
    if (evidence_file.empty()) return true;
    try {
        nlohmann::json rows = nlohmann::json::array();
        for (const auto& entry : h.entries)
            rows.push_back({entry.host, entry.outbound, entry.registry_required});
        nlohmann::json data{{"version", 1}, {"id", h.list_name}, {"file", h.list_file},
                            {"rows", std::move(rows)}};
        const auto body = data.dump();
        if (body.size() > kMaxEvidenceBytes) return false;
        AtomicFileWriteOptions options;
        options.file_mode = 0600;
        options.create_parent_directories = true;
        options.created_directory_mode = 0700;
        write_file_atomically(evidence_file, body, options);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}
} // namespace

void configure_probe_evidence(const std::string& path) {
    std::lock_guard<std::mutex> serial(history_writer);
    auto stored = load_provenance(path);
    evidence_file = path;
    std::lock_guard<std::mutex> lock(report_mutex());
    addition_history() = std::move(stored);
}

bool forget_probe_evidence(const std::string& list, const std::string& file, const std::string& host) {
    std::lock_guard<std::mutex> serial(history_writer);
    auto& h = addition_history();
    if (h.list_name != list || h.list_file != file) return true;
    {
        std::lock_guard<std::mutex> lock(report_mutex());
        const auto before = h.entries.size();
        h.entries.erase(std::remove_if(h.entries.begin(), h.entries.end(),
            [&](const ProbeAddition& entry) { return entry.host == host; }), h.entries.end());
        if (before == h.entries.size()) return true;
    }
    return flush_provenance(h);
}

bool publish_tunnel_probe_report(TunnelProbeReport report) {
    const std::lock_guard<std::mutex> serial(history_writer);
    std::unique_lock<std::mutex> lock(report_mutex());
    bool changed = false;
    if (!report.list_name.empty() && !report.list_file.empty() &&
        !report.outbound.empty() && !report.routed.empty()) {
        changed = true;
        auto& history = addition_history();
        if (history.list_name != report.list_name || history.list_file != report.list_file)
            history = {report.list_name, report.list_file, {}};
        for (const auto& host : report.routed) {
            auto& entries = history.entries;
            const auto prior = std::find_if(entries.begin(), entries.end(),
                [&](const ProbeAddition& entry) { return entry.host == host; });
            if (prior != entries.end()) entries.erase(prior);
            if (entries.size() >= kMaxEntries) entries.erase(entries.begin());
            entries.push_back({host, report.outbound, report.registry_required});
        }
    }
    report_storage() = std::move(report);
    lock.unlock();
    return !changed || flush_provenance(addition_history());
}

std::vector<ProbeAddition> recent_probe_additions(
    const std::string& list_name, const std::string& list_file) {
    const std::lock_guard<std::mutex> lock(report_mutex());
    const auto& history = addition_history();
    if (history.list_name != list_name || history.list_file != list_file) return {};
    return history.entries;
}

TunnelProbeReport last_tunnel_probe_report() {
    const std::lock_guard<std::mutex> lock(report_mutex());
    return report_storage();
}

namespace {

std::function<void()>& refresh_hook_storage() {
    static std::function<void()> hook;
    return hook;
}

}  // namespace

void set_tunnel_probe_refresh_hook(std::function<void()> hook) {
    const std::lock_guard<std::mutex> lock(report_mutex());
    refresh_hook_storage() = std::move(hook);
}

void request_tunnel_probe_refresh() {
    std::function<void()> hook;
    {
        const std::lock_guard<std::mutex> lock(report_mutex());
        hook = refresh_hook_storage();
    }
    // Copied out and called with the lock released: the hook hops onto the
    // control loop, and holding a lock across that is how deadlocks are made.
    if (hook) hook();
}

}  // namespace keen_pbr3
