#ifdef WITH_API

#include "handler_health_service.hpp"

#include "../config/config_writer.hpp"
#include "generated/api_types.hpp"
#include "update_version.hpp"
#include "handler_backup.hpp"
#include "../http/http_client.hpp"
#include "../log/logger.hpp"
#include "../update/rescue_integrity.hpp"
#include "../update/rollback_availability.hpp"
#include "../update/download_transport.hpp"
#include "../update/package_process.hpp"
#include "../util/safe_exec.hpp"

#include <keen-pbr/version.hpp>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

#include <unistd.h>

namespace keen_pbr3 {

namespace {

constexpr const char* kUpdatePidFile = "/opt/var/run/keen-pbr-self-update.pid";
constexpr const char* kUpdateChannelPreference = "/opt/etc/keen-pbr/update-channel";
constexpr const char* kInstalledUpdateChannel = "/opt/usr/lib/keen-pbr/update-channel";
constexpr const char* kUpdateLogFile = "/opt/var/log/keen-pbr-self-update.log";
constexpr const char* kUpdateStateFile = "/opt/var/run/keen-pbr-self-update.json";
constexpr const char* kUpdateLockPid =
    "/opt/var/run/keen-pbr-update.lock/pid";
constexpr const char* kUpdateLockOwner =
    "/opt/var/run/keen-pbr-update.lock/owner";
constexpr const char* kUpdateLockReady =
    "/opt/var/run/keen-pbr-update.lock/ready";
constexpr const char* kUpdateLockStart =
    "/opt/var/run/keen-pbr-update.lock/start";
constexpr const char* kRescueHelper =
    "/opt/var/lib/keen-pbr/rescue/rescue-update.sh";
constexpr const char* kCurrentPackage =
    "/opt/var/lib/keen-pbr/rescue/current.ipk";
constexpr const char* kPreviousPackage =
    "/opt/var/lib/keen-pbr/rescue/previous.ipk";
constexpr const char* kPreviousPackageConfig =
    "/opt/var/lib/keen-pbr/rescue/previous-config";
constexpr const char* kPendingUpdate =
    "/opt/var/lib/keen-pbr/rescue/pending";
constexpr const char* kUnknownUpdate =
    "/opt/var/lib/keen-pbr/rescue/UNKNOWN";
constexpr const char* kReleaseCacheFile =
    "/opt/var/cache/keen-pbr/software-release.json";
constexpr auto kReleaseCacheTtl = std::chrono::hours(1);

std::string read_file_tail(const std::filesystem::path& path,
                           std::streamoff limit) {
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) return {};

    std::ifstream input(path, std::ios::binary);
    if (input && size > static_cast<std::uintmax_t>(limit)) {
        input.seekg(static_cast<std::streamoff>(size) - limit);
    }
    if (!input) return {};
    return {std::istreambuf_iterator<char>(input),
            std::istreambuf_iterator<char>()};
}

std::optional<pid_t> read_pid_file(const std::filesystem::path& path) {
    std::ifstream input(path);
    long value = 0;
    if (!(input >> value) || value <= 1) return std::nullopt;
    return static_cast<pid_t>(value);
}

std::optional<std::string> process_start_time(pid_t pid) {
    std::ifstream input(std::filesystem::path("/proc") /
                        std::to_string(pid) / "stat");
    std::string stat;
    if (!std::getline(input, stat)) return std::nullopt;
    const auto comm_end = stat.rfind(") ");
    if (comm_end == std::string::npos) return std::nullopt;
    std::istringstream fields(stat.substr(comm_end + 2));
    std::string value;
    // The substring begins at field 3; starttime is field 22.
    for (int field = 3; field <= 22; ++field) {
        if (!(fields >> value)) return std::nullopt;
        if (field == 3 && (value == "Z" || value == "X")) return std::nullopt;
    }
    return value;
}

std::optional<std::string> read_single_line(
    const std::filesystem::path& path) {
    std::ifstream input(path);
    std::string value;
    if (!std::getline(input, value) || value.empty()) return std::nullopt;
    return value;
}

bool regular_nonempty_file(const std::filesystem::path& path) {
    return rescue_integrity::regular_nonempty_file(path);
}

bool executable_nonempty_file(const std::filesystem::path& path) {
    return regular_nonempty_file(path) &&
           ::access(path.c_str(), X_OK) == 0;
}

bool recovery_marker_present(const std::filesystem::path& path) {
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    // An unreadable rescue directory must never be interpreted as healthy.
    return exists || static_cast<bool>(ec);
}

bool update_recovery_is_blocked() {
    return recovery_marker_present(kPendingUpdate) ||
           recovery_marker_present(kUnknownUpdate);
}

RescueStoreLayout rescue_store_layout() {
    RescueStoreLayout layout;
    layout.helper = kRescueHelper;
    layout.previous_package = kPreviousPackage;
    layout.previous_config = kPreviousPackageConfig;
    layout.pending_marker = kPendingUpdate;
    layout.unknown_marker = kUnknownUpdate;
    return layout;
}

// One reading of the store, shared by the status report and the refusal.
//
// Two readings would be two answers: a rollback that the panel showed as
// available can be refused with an unrelated reason, and the operator has no
// way to tell which of the two was wrong.
PackageRollbackState package_rollback_state() {
    return classify_package_rollback(
        observe_package_rollback(rescue_store_layout()));
}

bool is_update_process(pid_t pid) {
    if (::kill(pid, 0) != 0 && errno != EPERM) return false;

    const auto cmdline = read_file_tail(
        std::filesystem::path("/proc") / std::to_string(pid) / "cmdline",
        16 * 1024);
    return cmdline.find("keen-pbr/self-update.sh") != std::string::npos ||
           cmdline.find("keen-pbr-self-update") != std::string::npos ||
           cmdline.find("rescue-update.sh") != std::string::npos ||
           cmdline.find("keen-pbr-sb-update.") != std::string::npos ||
           cmdline.find("/install.sh") != std::string::npos;
}

PackageProcess& panel_update() {
    static PackageProcess process(kUpdateStateFile);
    return process;
}

bool update_is_running(
    UpdateObservation observation = UpdateObservation::maintenance_busy,
    pid_t expected = 0) {
    if (!expected && panel_update().active()) return true;
    const auto pid = read_pid_file(kUpdatePidFile);
    if (pid && is_update_process(*pid) && (!expected || expected == *pid)) return true;

    // A stale PID file is not evidence. Never unlink during a GET: another
    // helper can replace the file between the read and an attempted cleanup.

    // The common mkdir lock also covers CLI installs and the small interval
    // before the self-update helper has written its compatibility PID file.
    // Trust a live owner only when the lock was fully published.
    if (regular_nonempty_file(kUpdateLockReady)) {
        std::optional<pid_t> lock_pid;
        std::optional<std::string> expected_start;
        std::string token;
        if (regular_nonempty_file(kUpdateLockOwner)) {
            std::ifstream owner(kUpdateLockOwner);
            long pid_value = 0;
            std::string start;
            std::string extra;
            if ((owner >> pid_value >> start >> token) &&
                !(owner >> extra) && pid_value > 1 && !token.empty()) {
                lock_pid = static_cast<pid_t>(pid_value);
                expected_start = std::move(start);
            }
        } else if (regular_nonempty_file(kUpdateLockPid) &&
                   regular_nonempty_file(kUpdateLockStart)) {
            lock_pid = read_pid_file(kUpdateLockPid);
            expected_start = read_single_line(kUpdateLockStart);
        }
        if (lock_pid && expected_start && (!expected || *lock_pid == expected) &&
            (::kill(*lock_pid, 0) == 0 || errno == EPERM)) {
            const auto actual_start = process_start_time(*lock_pid);
            if (actual_start && *actual_start == *expected_start) {
                return matches_update_observation(
                    observation, token, expected == *lock_pid || is_update_process(*lock_pid));
            }
        }
    }
    return false;
}

void launch_package_process(std::vector<std::string> args,
                            std::optional<std::string> outbound = std::nullopt) {
    const auto ready = [](pid_t child) {
        return update_is_running(UpdateObservation::package_progress, child);
    };
    switch (panel_update().launch(std::move(args), std::move(outbound), ready)) {
        case PackageProcess::Start::ready: return;
        case PackageProcess::Start::busy:
            throw ApiError("keen-pbr-sb update or rollback is already running", 409);
        case PackageProcess::Start::unconfirmed:
            throw ApiError("Update helper is still starting; check status before retrying", 503);
        case PackageProcess::Start::failed:
            throw ApiError("failed to start keen-pbr-sb update or rollback", 500);
    }
}

nlohmann::json local_update_status() {
    nlohmann::json status = nlohmann::json::object();
    try {
        std::ifstream input(kUpdateStateFile, std::ios::binary);
        if (input) status = nlohmann::json::parse(input);
        if (!status.is_object()) status = nlohmann::json::object();
    } catch (const nlohmann::json::exception&) {
        status = nlohmann::json::object();
    }

    const bool running = update_is_running(UpdateObservation::package_progress);
    // A killed helper can leave the terminal report of an earlier request,
    // or an unfinished report of this one. Neither establishes package state.
    if (!running && (panel_update().failed_without_report() ||
                     (status.contains("running") && status.at("running") == true))) {
        status = {{"phase", "unknown"}, {"success", nullptr}};
    }
    status["running"] = running;
    status["log"] = read_file_tail(kUpdateLogFile, 24 * 1024);
    const bool pending = recovery_marker_present(kPendingUpdate);
    const bool unknown = recovery_marker_present(kUnknownUpdate);
    const bool recovery_blocked = pending || unknown;
    status["package_recovery_pending"] = pending;
    status["package_recovery_unknown"] = unknown;
    // A previous terminal file can survive an interrupted new installation.
    // Keep an explicit failure, but never certify success over a live journal.
    if (recovery_blocked && !status.at("running").get<bool>() &&
        ((status.contains("phase") && status.at("phase") == "completed") ||
         (status.contains("success") && status.at("success") == true))) {
        status["phase"] = "unknown";
        status["success"] = nullptr;
        status.erase("message");
        status.erase("percent");
    }
    status["package_rescue_ready"] =
        !recovery_blocked && executable_nonempty_file(kRescueHelper) &&
        rescue_integrity::verified_ipk_file(kCurrentPackage);
    const auto rollback_state = package_rollback_state();
    status["package_rollback_available"] =
        package_rollback_is_available(rollback_state);
    // The reason, not just the verdict. Reported before a rollback is started
    // so an operator learns there is nothing to roll back to while it still
    // changes what they do, instead of at the moment they need it.
    status["package_rollback_state"] =
        package_rollback_state_name(rollback_state);
    return status;
}

nlohmann::json read_release_cache() {
    try {
        std::ifstream input(kReleaseCacheFile, std::ios::binary);
        if (!input) return nlohmann::json::object();
        auto cache = nlohmann::json::parse(input);
        return cache.is_object() ? cache : nlohmann::json::object();
    } catch (const nlohmann::json::exception&) {
        return nlohmann::json::object();
    }
}

void write_release_cache(const nlohmann::json& release,
                         const std::string& channel,
                         const std::string& outbound,
                         const std::string& current,
                         const std::string& installed_channel,
                         const UpdateNotes& notes,
                         std::int64_t cached_at) {
    AtomicFileWriteOptions options;
    options.create_parent_directories = true;
    options.created_directory_mode = 0755;
    options.default_file_mode = 0644;
    options.file_mode = static_cast<mode_t>(0644);
    try {
        write_file_atomically(
            kReleaseCacheFile,
            nlohmann::json{{"cached_at", cached_at}, {"release", release},
                           {"notes_from", current}, {"notes_channel", installed_channel},
                           {"delta_notes", notes.markdown},
                           {"notes_incomplete", notes.incomplete},
                           {"channel", channel}, {"download_outbound", outbound}}
                .dump(),
            options);
    } catch (const std::exception& error) {
        // Release metadata can always be fetched again. Preserve the previous
        // valid cache and keep update checks non-fatal.
        Logger::instance().warn(
            "Cannot persist software release cache atomically: {}",
            error.what());
    }
}

std::int64_t unix_time_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

bool release_cache_is_fresh(const nlohmann::json& cache,
                            const std::string& channel,
                            const std::string& outbound,
                            std::int64_t now) {
    if (!release_cache_matches_channel(cache, channel) ||
        cache.value("download_outbound", std::string{}) != outbound ||
        !cache.contains("cached_at") || !cache["cached_at"].is_number_integer())
        return false;
    const auto cached_at = cache.value("cached_at", std::int64_t{0});
    const auto ttl = std::chrono::duration_cast<std::chrono::seconds>(
                         kReleaseCacheTtl)
                         .count();
    return cached_at > 0 && now >= cached_at && now - cached_at < ttl;
}

std::string installed_update_channel() {
    // Package-owned, not a conffile: an explicit CLI channel switch replaces
    // this marker together with the binary/helper. Missing is not "stable".
    return read_update_channel(kInstalledUpdateChannel).value_or("");
}

std::string selected_update_channel() {
    const auto installed = installed_update_channel();
    if (!valid_update_channel(installed))
        throw std::runtime_error("Installed update channel is missing or invalid");
    return read_update_channel(kUpdateChannelPreference).value_or(installed);
}

// Optional history uses the same selected route and HTTPS policy as the IPK
// check. Never let missing notes invalidate an otherwise installable release.
std::string download_history(const std::string& url, const UpdateDownloadBinding& binding,
                             std::size_t limit) {
    try {
        auto request = make_update_download_request(url, binding, limit);
        request.timeout_ms = 4000;
        auto response = default_http_transport()->perform(request);
        if (response.status_code == 200) return std::move(response.body);
    } catch (const std::exception&) {
        // The panel flags partial history and links to the full journal.
    }
    return {};
}

nlohmann::json download_latest_release(const std::string& channel, const std::string& outbound,
                                       const std::string& current, const std::string& installed_channel,
                                       UpdateNotes& notes) {
    if (channel != "alpha" && channel != "stable")
        throw std::runtime_error("Installed update channel is missing or invalid");
    const std::string releases = "https://api.github.com/repos/blindtechnique/keen-pbr-sb/releases";
    const auto list = releases + "?per_page=100";
    const auto endpoint = channel == "alpha" ? list : releases + "/latest";
    const auto binding = request_update_download_binding(outbound);
    auto request = make_update_download_request(endpoint, binding,
        channel == "alpha" ? 8U * 1024U * 1024U : 512U * 1024U);
    request.timeout_ms = 15000;
    const auto response = default_http_transport()->perform(request);
    if (response.status_code != 200) throw std::runtime_error("Update metadata HTTP status " + std::to_string(response.status_code));
    auto metadata = nlohmann::json::parse(response.body);
    auto release = select_channel_release(metadata, channel);
    const auto latest = published_fork_version(release);
    if (latest.empty())
        throw std::runtime_error("No published package found in the installed update channel");
    std::string journal, installed_journal;
    if (is_newer_fork_version(latest, current)) {
        if (channel == "stable") {
            metadata = nlohmann::json::parse(
                download_history(list, binding, 8U * 1024U * 1024U), nullptr, false);
        }
        journal = download_history(channel_changelog_url(channel, true), binding, 512U * 1024U);
        if (installed_channel != channel)
            installed_journal = download_history(channel_changelog_url(installed_channel, true),
                                                 binding, 512U * 1024U);
    }
    try {
        notes = update_notes(current, channel, release, metadata, journal,
                             installed_channel, installed_journal);
        // Reject malformed UTF-8 from raw Markdown before caching or serving it.
        (void)nlohmann::json(notes.markdown).dump();
    } catch (const nlohmann::json::exception&) {
        notes = {{}, true};
    }
    return release;
}

std::string release_string(const nlohmann::json& release,
                           const char* field) {
    const auto value = release.find(field);
    return value != release.end() && value->is_string()
               ? value->get<std::string>()
               : std::string{};
}

nlohmann::json software_update_status(bool force_remote_check) {
    auto response = local_update_status();
    const std::string current = format_fork_version(
        KEEN_PBR3_VERSION_STRING, KEEN_PBR3_VERSION_RELEASE_STRING);
    const auto now = unix_time_now();
    std::string channel;
    std::string installed_channel;
    std::string outbound;
    const auto cache = read_release_cache();
    nlohmann::json release = nlohmann::json::object();
    UpdateNotes notes;
    bool cached = false;
    std::string check_error;
    try {
        installed_channel = installed_update_channel();
        channel = selected_update_channel();
        outbound = read_update_outbound();
    } catch (const std::exception& error) {
        check_error = error.what();
    }

    // A package upgrade can leave a valid pin but an obsolete range or a
    // pre-delta cache containing the full GitHub description.
    const bool same_range = release_string(cache, "notes_from") == current &&
        release_string(cache, "notes_channel") == installed_channel &&
        cache.contains("delta_notes") && cache["delta_notes"].is_string();
    if (!check_error.empty()) {
        // An invalid preference is not authority to switch channels.
    } else if (!force_remote_check && same_range && release_cache_is_fresh(cache, channel, outbound, now)) {
        release = cache["release"];
        cached = true;
    } else {
        try {
            release = download_latest_release(channel, outbound, current, installed_channel, notes);
            write_release_cache(release, channel, outbound, current, installed_channel, notes, now);
        } catch (const std::exception& error) {
            check_error = error.what();
            if (release_cache_matches_channel(cache, channel) &&
                cache.value("download_outbound", std::string{}) == outbound) {
                release = cache["release"];
                cached = true;
            }
        }
    }

    const auto release_tag = release_string(release, "tag_name");
    const auto latest = published_fork_version(release);
    if (latest.empty() && check_error.empty()) {
        check_error = "Release metadata does not identify a single Keenetic package version";
    }
    if (cached) {
        if (same_range) {
            notes.markdown = release_string(cache, "delta_notes");
            notes.incomplete = !cache.contains("notes_incomplete") ||
                               cache["notes_incomplete"] != false;
        } else {
            notes = {{}, true};
        }
    }
    const auto release_url = release_string(release, "html_url");
    const auto release_name = release_string(release, "name");
    const auto changelog_url = channel_changelog_url(channel);

    response.update(
        nlohmann::json{{"current", current},
                       {"channel", channel},
                       {"installed_channel", installed_channel},
                       {"release_tag", release_tag},
                       {"source", "blindtechnique/keen-pbr-sb"},
                       {"channel_change", valid_update_channel(channel) &&
                           valid_update_channel(installed_channel) && channel != installed_channel},
                       {"installable", check_error.empty() &&
                           channel_release_installable(current, latest, installed_channel, channel)},
                       {"latest", latest},
                       {"available",
                        !latest.empty() &&
                            is_newer_fork_version(latest, current)},
                       {"current_ahead",
                        !latest.empty() &&
                            is_newer_fork_version(current, latest)},
                       {"release_name", release_name},
                       {"release_notes", notes.markdown},
                       {"release_notes_incomplete", notes.incomplete},
                       {"release_url", release_url},
                       {"changelog_url", changelog_url},
                       {"cached", cached},
                       {"check_error", check_error}});
    return response;
}

std::mutex& update_start_mutex() {
    static std::mutex mutex;
    return mutex;
}

} // namespace

void register_health_service_handler(ApiServer& server, ApiContext& ctx) {
    // GET /api/health/service - daemon version/status + resolver/config summary
    server.get("/api/health/service", [&ctx]() -> std::string {
        return nlohmann::json(
                   build_health_response(ctx.get_service_health()))
            .dump();
    });

    server.get("/api/system/update", []() -> std::string {
        return software_update_status(false).dump();
    });

    server.post("/api/system/update/check", []() -> std::string {
        return software_update_status(true).dump();
    });

    // Local-only endpoint for cheap progress polling. Unlike the release check
    // it never contacts GitHub, so a running update does not generate a remote
    // request every three seconds.
    server.get("/api/system/update/status", []() -> std::string {
        return local_update_status().dump();
    });

    server.get("/api/system/update/transport", []() -> std::string {
        return read_update_download_settings().dump();
    });

    server.post("/api/system/update/transport", [](const std::string& body) -> std::string {
        const std::lock_guard lock(update_start_mutex());
        const auto request = nlohmann::json::parse(body, nullptr, false);
        if (!request.is_object() || request.size() != 1 ||
            !request.contains("outbound") || !request["outbound"].is_string() ||
            !valid_update_outbound(request["outbound"].get<std::string>()))
            throw ApiError("Choose an update VPN/group or the ordinary router path", 400);
        if (update_is_running() || update_recovery_is_blocked())
            throw ApiError("Update download path cannot change during an update or recovery", 409);
        const auto outbound = request["outbound"].get<std::string>();
        if (!outbound.empty()) {
            const auto options = request_update_download_options();
            bool found = false;
            for (const auto& option : options) if (option.at("tag") == outbound) found = true;
            if (!found) throw ApiError("VPN/group is not in the applied configuration", 409);
        }
        save_update_outbound(kUpdateOutboundPreference, outbound);
        return request.dump();
    });

    server.post("/api/system/update/channel", [](const std::string& body) -> std::string {
        const std::lock_guard lock(update_start_mutex());
        const auto request = nlohmann::json::parse(body, nullptr, false);
        if (!request.is_object() || request.size() != 1 ||
            !request.contains("channel") || !request["channel"].is_string() ||
            !valid_update_channel(request["channel"].get<std::string>()))
            throw ApiError("Choose stable or alpha", 400);
        if (update_is_running() || update_recovery_is_blocked())
            throw ApiError("Update channel cannot change during an update or recovery", 409);
        const auto channel = request["channel"].get<std::string>();
        save_update_channel(kUpdateChannelPreference, channel);
        // No daemon config apply, remote request, service restart or install.
        return nlohmann::json{{"channel", channel}}.dump();
    });

    server.post("/api/system/update", [&ctx](const std::string& body) -> std::string {
        const std::lock_guard lock(update_start_mutex());
        const std::filesystem::path helper =
            "/opt/usr/lib/keen-pbr/self-update.sh";
        if (!executable_nonempty_file(helper))
            throw ApiError("self-update helper is not installed", 409);
        if (update_is_running())
            throw ApiError(
                "keen-pbr-sb update or rollback is already running", 409);
        // A pending marker is not proof that package bytes changed. The
        // authenticated installer, under the update lock, can verify an intact
        // baseline and retire a failed pre-install attempt without restoring
        // old settings. Truly partial installs remain blocked there.
        const auto request = nlohmann::json::parse(body, nullptr, false);
        if (!request.is_object() || request.size() != 3 ||
            !request.contains("channel") || !request["channel"].is_string() ||
            !request.contains("release_tag") || !request["release_tag"].is_string() ||
            !request.contains("version") || !request["version"].is_string())
            throw ApiError("Check the release and confirm its channel, tag and version", 400);
        const auto channel = selected_update_channel();
        const auto outbound = read_update_outbound();
        const auto cache = read_release_cache();
        if (request["channel"] != channel ||
            !release_cache_is_fresh(cache, channel, outbound, unix_time_now()))
            throw ApiError("Update channel or release changed; check updates again", 409);
        const auto& release = cache["release"];
        const auto tag = release_string(release, "tag_name");
        const auto version = published_fork_version(release);
        const auto current = format_fork_version(
            KEEN_PBR3_VERSION_STRING, KEEN_PBR3_VERSION_RELEASE_STRING);
        if (!safe_github_tag(tag) || !safe_github_tag(version) ||
            request["release_tag"] != tag || request["version"] != version ||
            !channel_release_installable(current, version, installed_update_channel(), channel))
            throw ApiError("Release is no longer installable; downgrades are not supported by the panel", 409);
        (void)request_update_download_binding(outbound);
        create_full_rollback_backup(ctx);
        launch_package_process({helper.string(), "--channel", channel,
                                "--release-tag", tag, "--expected-version", version},
                               outbound);
        return R"({"ok":true,"started":true})";
    });

    server.post("/api/system/update/rollback", [&ctx]() -> std::string {
        const std::lock_guard lock(update_start_mutex());
        if (update_is_running())
            throw ApiError("keen-pbr-sb update or rollback is already running", 409);
        // Same classification the status endpoint reports, so the refusal an
        // operator gets here always names the reason they were already shown.
        const auto rollback_state = package_rollback_state();
        if (!package_rollback_is_available(rollback_state))
            throw ApiError(package_rollback_state_message(rollback_state), 409);
        constexpr const char* rescue = "/opt/var/lib/keen-pbr/rescue/rescue-update.sh";
        const int check = safe_exec_with_timeouts(
            {rescue, "can-rollback-previous"}, true,
            {std::chrono::seconds(30), std::chrono::seconds(1)},
            {}, SafeExecFailureLog::DiagnosticOnly);
        if (check == 2)
            throw ApiError("previous IPK snapshot is incomplete or corrupted", 409);
        if (check == 3)
            throw ApiError("package recovery is pending or unresolved", 409);
        if (check != 0)
            throw ApiError("could not verify the previous IPK snapshot; rollback not started", 503);

        create_full_rollback_backup(ctx);
        launch_package_process({rescue, "rollback-previous"});
        return R"({"ok":true,"started":true})";
    });
}

} // namespace keen_pbr3

#endif // WITH_API
