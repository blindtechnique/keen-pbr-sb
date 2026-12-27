#ifdef WITH_API

#include "handler_test_routing.hpp"
#include "handler_connections.hpp"
#include "routing_policy_evidence_view.hpp"
#include "routing_firewall_evidence_view.hpp"
#include "../cmd/test_routing.hpp"
#include "../cmd/routing_request.hpp"
#include "../health/routing_http_result.hpp"
#include "../nfqws/list_match.hpp"
#include "../update/component_feed_index.hpp"
#include "../util/nfqws_validator.hpp"
#include "generated/api_types.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace keen_pbr3 {

namespace {


api::Evaluation to_api_evaluation(RoutingMatchEvaluation evaluation) {
    switch (evaluation) {
        case RoutingMatchEvaluation::Matched:
            return api::Evaluation::MATCHED;
        case RoutingMatchEvaluation::NotMatched:
            return api::Evaluation::NOT_MATCHED;
        case RoutingMatchEvaluation::InsufficientContext:
            return api::Evaluation::INSUFFICIENT_CONTEXT;
    }
    return api::Evaluation::INSUFFICIENT_CONTEXT;
}

api::RouteStatus to_api_fib_verdict(
    RoutingFibVerdict verdict) {
    switch (verdict) {
        case RoutingFibVerdict::Resolved:
            return api::RouteStatus::RESOLVED;
        case RoutingFibVerdict::Unroutable:
            return api::RouteStatus::UNROUTABLE;
        case RoutingFibVerdict::Unavailable:
            return api::RouteStatus::UNAVAILABLE;
        case RoutingFibVerdict::NotApplicable:
            return api::RouteStatus::NOT_APPLICABLE;
    }
    return api::RouteStatus::UNAVAILABLE;
}

api::KernelRoute to_api_kernel_route(const RoutingFibResult& fib) {
    api::KernelRoute converted;
    converted.route_status = to_api_fib_verdict(fib.verdict);
    if (fib.fwmark.has_value()) {
        converted.fwmark = static_cast<int64_t>(*fib.fwmark);
    }
    if (fib.table.has_value()) {
        converted.table = static_cast<int64_t>(*fib.table);
    }
    converted.interface = fib.interface;
    converted.detail = fib.detail;
    return converted;
}

std::vector<api::RoutingTestUnknownConditionElement>
to_api_unknown_conditions(const std::vector<std::string>& conditions) {
    std::vector<api::RoutingTestUnknownConditionElement> converted;
    converted.reserve(conditions.size());
    for (const auto& condition : conditions) {
        nlohmann::json value = condition;
        converted.push_back(
            value.get<api::RoutingTestUnknownConditionElement>());
    }
    return converted;
}

constexpr const char* kNfqwsConfigPath = "/opt/etc/nfqws2/nfqws2.conf";
constexpr const char* kNfqwsListsRoot = "/opt/etc/nfqws2/lists";
constexpr const char* kNfqwsListsPrefix = "/opt/etc/nfqws2/lists/";
constexpr std::size_t kMaxNfqwsConfigBytes = 256U * 1024U;
constexpr std::size_t kMaxNfqwsListBytes = 4U * 1024U * 1024U;
constexpr std::size_t kMaxParsedListEntries = 32U * 1024U;
constexpr std::size_t kMaxParsedListCharacters = 2U * 1024U * 1024U;
constexpr std::size_t kMaxParsedListBytes = 4U * 1024U * 1024U;
constexpr std::size_t kMaxCachedParsedListBytes = 8U * 1024U * 1024U;
constexpr std::size_t kMaxCachedLists = 16U;
constexpr std::size_t kMaxActiveListReferences = 32U;
constexpr std::size_t kMaxCoverageProfiles = 64U;
constexpr std::size_t kMaxCoverageAddresses = 32U;
constexpr std::size_t kMaxCoverageMatches = 64U;

struct FileIdentity {
    std::uint64_t device{0};
    std::uint64_t inode{0};
    std::uint64_t size{0};
    std::int64_t mtime_seconds{0};
    std::int64_t mtime_nanoseconds{0};
    std::int64_t ctime_seconds{0};
    std::int64_t ctime_nanoseconds{0};

    bool operator==(const FileIdentity& other) const noexcept {
        return device == other.device && inode == other.inode &&
               size == other.size &&
               mtime_seconds == other.mtime_seconds &&
               mtime_nanoseconds == other.mtime_nanoseconds &&
               ctime_seconds == other.ctime_seconds &&
               ctime_nanoseconds == other.ctime_nanoseconds;
    }
};

FileIdentity identity_from_stat(const struct stat& metadata) {
    FileIdentity identity;
    identity.device = static_cast<std::uint64_t>(metadata.st_dev);
    identity.inode = static_cast<std::uint64_t>(metadata.st_ino);
    identity.size = static_cast<std::uint64_t>(metadata.st_size);
#if defined(__APPLE__)
    identity.mtime_seconds = metadata.st_mtimespec.tv_sec;
    identity.mtime_nanoseconds = metadata.st_mtimespec.tv_nsec;
    identity.ctime_seconds = metadata.st_ctimespec.tv_sec;
    identity.ctime_nanoseconds = metadata.st_ctimespec.tv_nsec;
#else
    identity.mtime_seconds = metadata.st_mtim.tv_sec;
    identity.mtime_nanoseconds = metadata.st_mtim.tv_nsec;
    identity.ctime_seconds = metadata.st_ctim.tv_sec;
    identity.ctime_nanoseconds = metadata.st_ctim.tv_nsec;
#endif
    return identity;
}

std::optional<FileIdentity> inspect_regular_file(const std::string& path,
                                                 std::size_t max_bytes) {
    struct stat metadata {};
    if (::lstat(path.c_str(), &metadata) != 0 ||
        !S_ISREG(metadata.st_mode) || metadata.st_size < 0 ||
        static_cast<std::uint64_t>(metadata.st_size) > max_bytes) {
        return std::nullopt;
    }
    return identity_from_stat(metadata);
}

struct BoundedFile {
    FileIdentity identity;
    std::string contents;
};

std::optional<BoundedFile> read_bounded_regular_file(
    const std::string& path,
    std::size_t max_bytes) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return std::nullopt;

    const auto close_fd = [&]() { (void)::close(fd); };
    struct stat before {};
    if (::fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_size < 0 ||
        static_cast<std::uint64_t>(before.st_size) > max_bytes) {
        close_fd();
        return std::nullopt;
    }

    std::string contents;
    contents.reserve(static_cast<std::size_t>(before.st_size));
    char buffer[8192];
    while (true) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) continue;
            close_fd();
            return std::nullopt;
        }
        if (count == 0) break;
        if (contents.size() + static_cast<std::size_t>(count) > max_bytes) {
            close_fd();
            return std::nullopt;
        }
        contents.append(buffer, static_cast<std::size_t>(count));
    }

    struct stat after {};
    if (::fstat(fd, &after) != 0) {
        close_fd();
        return std::nullopt;
    }
    close_fd();
    const auto before_identity = identity_from_stat(before);
    const auto after_identity = identity_from_stat(after);
    if (!(before_identity == after_identity) ||
        after_identity.size != contents.size()) {
        return std::nullopt;
    }
    return BoundedFile{after_identity, std::move(contents)};
}

std::optional<std::string> confined_list_child(const std::string& path) {
    if (path.rfind(kNfqwsListsPrefix, 0) != 0) return std::nullopt;
    auto child = path.substr(std::char_traits<char>::length(kNfqwsListsPrefix));
    // Packaged and operator-managed nfqws lists are direct files in this
    // directory. Rejecting another slash removes every configurable parent
    // component, so an intermediate symlink cannot escape the fixed root.
    if (child.empty() || child == "." || child == ".." ||
        child.find('/') != std::string::npos) {
        return std::nullopt;
    }
    return child;
}

bool is_confined_list_path(const std::string& path) {
    return confined_list_child(path).has_value();
}

int open_lists_root() {
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
    flags |= O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int fd = ::open(kNfqwsListsRoot, flags);
    if (fd < 0) return -1;
    struct stat metadata {};
    if (::fstat(fd, &metadata) != 0 || !S_ISDIR(metadata.st_mode)) {
        (void)::close(fd);
        return -1;
    }
    return fd;
}

std::optional<FileIdentity> inspect_list_file(const std::string& path,
                                              std::size_t max_bytes) {
    const auto child = confined_list_child(path);
    if (!child.has_value()) return std::nullopt;
    const int root_fd = open_lists_root();
    if (root_fd < 0) return std::nullopt;

    struct stat metadata {};
    const int status = ::fstatat(
        root_fd,
        child->c_str(),
        &metadata,
#ifdef AT_SYMLINK_NOFOLLOW
        AT_SYMLINK_NOFOLLOW
#else
        0
#endif
    );
    (void)::close(root_fd);
    if (status != 0 || !S_ISREG(metadata.st_mode) || metadata.st_size < 0 ||
        static_cast<std::uint64_t>(metadata.st_size) > max_bytes) {
        return std::nullopt;
    }
    return identity_from_stat(metadata);
}

std::optional<BoundedFile> read_bounded_list_file(
    const std::string& path,
    std::size_t max_bytes) {
    const auto child = confined_list_child(path);
    if (!child.has_value()) return std::nullopt;
    const int root_fd = open_lists_root();
    if (root_fd < 0) return std::nullopt;
    const int fd = ::openat(
        root_fd, child->c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    (void)::close(root_fd);
    if (fd < 0) return std::nullopt;

    const auto close_fd = [&]() { (void)::close(fd); };
    struct stat before {};
    if (::fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_size < 0 ||
        static_cast<std::uint64_t>(before.st_size) > max_bytes) {
        close_fd();
        return std::nullopt;
    }

    std::string contents;
    contents.reserve(static_cast<std::size_t>(before.st_size));
    char buffer[8192];
    while (true) {
        const auto count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) continue;
            close_fd();
            return std::nullopt;
        }
        if (count == 0) break;
        if (contents.size() + static_cast<std::size_t>(count) > max_bytes) {
            close_fd();
            return std::nullopt;
        }
        contents.append(buffer, static_cast<std::size_t>(count));
    }

    struct stat after {};
    if (::fstat(fd, &after) != 0) {
        close_fd();
        return std::nullopt;
    }
    close_fd();
    const auto before_identity = identity_from_stat(before);
    const auto after_identity = identity_from_stat(after);
    if (!(before_identity == after_identity) ||
        after_identity.size != contents.size()) {
        return std::nullopt;
    }
    return BoundedFile{after_identity, std::move(contents)};
}

std::optional<nfqws::BoundedHostlist> parse_list_for_cache(
    const std::string& contents) {
    // A partial decode must never turn missing coverage into "not matched".
    if (contents.size() >= 2 &&
        static_cast<unsigned char>(contents[0]) == 0x1f &&
        static_cast<unsigned char>(contents[1]) == 0x8b) {
        try {
            const auto plain = gunzip_to_string(contents, kMaxNfqwsListBytes, true);
            if (plain.find('\0') != std::string::npos) return std::nullopt;
            return nfqws::parse_hostlist_bounded(plain, kMaxParsedListEntries,
                                                kMaxParsedListCharacters, kMaxParsedListBytes);
        } catch (const std::runtime_error&) {
            return std::nullopt;
        }
    }
    return nfqws::parse_hostlist_bounded(
        contents,
        kMaxParsedListEntries,
        kMaxParsedListCharacters,
        kMaxParsedListBytes);
}

class NfqwsCoverageCache {
public:
    std::optional<std::vector<nfqws::ProfileReference>> active_profiles() {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto current =
            inspect_regular_file(kNfqwsConfigPath, kMaxNfqwsConfigBytes);
        if (!current.has_value()) return std::nullopt;
        if (config_identity_.has_value() &&
            *config_identity_ == *current) {
            return config_available_
                       ? std::optional<std::vector<nfqws::ProfileReference>>(
                             profiles_)
                       : std::nullopt;
        }

        const auto file = read_bounded_regular_file(
            kNfqwsConfigPath, kMaxNfqwsConfigBytes);
        if (!file.has_value() || file->contents.empty()) {
            return std::nullopt;
        }
        // Cache a stable invalid candidate too. Otherwise an accidentally
        // malformed config would force a complete parse on every API call.
        config_identity_ = file->identity;
        config_available_ = false;
        profiles_.clear();
        if (!validate_nfqws_candidate(file->contents).empty()) {
            return std::nullopt;
        }
        const auto argv = build_nfqws_dry_run_args(file->contents);
        const auto references = nfqws::parse_list_references(argv);
        if (references.size() > kMaxActiveListReferences ||
            std::any_of(references.begin(), references.end(),
                [](const nfqws::ListReference& reference) {
                    return !is_confined_list_path(reference.path);
                })) {
            return std::nullopt;
        }
        profiles_ = nfqws::parse_profile_references(argv);
        if (profiles_.size() > kMaxCoverageProfiles) {
            profiles_.clear();
            return std::nullopt;
        }
        config_available_ = true;
        return profiles_;
    }

    std::optional<std::shared_ptr<const std::vector<std::string>>> list_entries(
        const std::string& path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!is_confined_list_path(path)) return std::nullopt;
        const auto cached = lists_.find(path);
        const auto current = inspect_list_file(path, kMaxNfqwsListBytes);
        if (!current.has_value()) {
            if (cached != lists_.end()) {
                cached_bytes_ -= cached->second.parsed_bytes;
                lists_.erase(cached);
            }
            return std::nullopt;
        }

        if (cached != lists_.end() && cached->second.identity == *current) {
            cached->second.last_used = ++clock_;
            return cached->second.entries;
        }
        if (cached != lists_.end()) {
            cached_bytes_ -= cached->second.parsed_bytes;
            lists_.erase(cached);
        }

        const auto file = read_bounded_list_file(path, kMaxNfqwsListBytes);
        if (!file.has_value()) return std::nullopt;
        auto parsed = parse_list_for_cache(file->contents);
        if (!parsed.has_value()) return std::nullopt;
        const auto parsed_bytes = parsed->conservative_bytes;
        auto entries = std::make_shared<const std::vector<std::string>>(
            std::move(parsed->entries));

        while (!lists_.empty() &&
               (lists_.size() >= kMaxCachedLists ||
                parsed_bytes > kMaxCachedParsedListBytes - cached_bytes_)) {
            const auto oldest = std::min_element(
                lists_.begin(), lists_.end(), [](const auto& left,
                                                 const auto& right) {
                    return left.second.last_used < right.second.last_used;
                });
            cached_bytes_ -= oldest->second.parsed_bytes;
            lists_.erase(oldest);
        }
        if (parsed_bytes > kMaxCachedParsedListBytes) return std::nullopt;
        cached_bytes_ += parsed_bytes;
        lists_.emplace(
            path,
            CachedList{
                file->identity,
                entries,
                parsed_bytes,
                ++clock_,
            });
        return entries;
    }

private:
    struct CachedList {
        FileIdentity identity;
        std::shared_ptr<const std::vector<std::string>> entries;
        std::size_t parsed_bytes{0};
        std::uint64_t last_used{0};
    };

    std::mutex mutex_;
    std::optional<FileIdentity> config_identity_;
    bool config_available_{false};
    std::vector<nfqws::ProfileReference> profiles_;
    std::map<std::string, CachedList> lists_;
    // Source buffers are transient. This budget tracks the conservative heap
    // footprint that remains resident in the parsed-vector cache.
    std::size_t cached_bytes_{0};
    std::uint64_t clock_{0};
};

NfqwsCoverageCache& nfqws_coverage_cache() {
    static NfqwsCoverageCache cache;
    return cache;
}

std::mutex& nfqws_coverage_admission_mutex() {
    static std::mutex mutex;
    return mutex;
}

#ifdef KEEN_PBR3_TESTING
std::mutex& nfqws_coverage_hook_mutex() {
    static std::mutex mutex;
    return mutex;
}

NfqwsCoverageScanHook& nfqws_coverage_hook() {
    static NfqwsCoverageScanHook hook;
    return hook;
}

void invoke_nfqws_coverage_hook() {
    NfqwsCoverageScanHook hook;
    {
        std::lock_guard<std::mutex> lock(nfqws_coverage_hook_mutex());
        hook = nfqws_coverage_hook();
    }
    if (hook) hook();
}
#else
void invoke_nfqws_coverage_hook() {}
#endif

api::RoutingTestNfqwsMatchRole to_api_role(nfqws::ListRole role) {
    switch (role) {
        case nfqws::ListRole::hostlist:
            return api::RoutingTestNfqwsMatchRole::HOSTLIST;
        case nfqws::ListRole::hostlist_auto:
            return api::RoutingTestNfqwsMatchRole::HOSTLIST_AUTO;
        case nfqws::ListRole::hostlist_exclude:
            return api::RoutingTestNfqwsMatchRole::HOSTLIST_EXCLUDE;
        case nfqws::ListRole::ipset:
            return api::RoutingTestNfqwsMatchRole::IPSET;
        case nfqws::ListRole::ipset_exclude:
            return api::RoutingTestNfqwsMatchRole::IPSET_EXCLUDE;
    }
    return api::RoutingTestNfqwsMatchRole::HOSTLIST;
}

// Which nfqws lists cover this target, taken from the lists nfqws2.conf
// actually names rather than from a fixed pair of filenames: an operator may
// add lists of their own, and address lists are matched by prefix while
// hostlists are matched by domain.
//
// Profile boundaries are retained. These are saved list predicates, not a
// prediction of the winning profile without protocol/port/packet context.
api::RoutingTestNfqws evaluate_nfqws_coverage(
    const TestRoutingResult& result,
    const std::vector<nfqws::ProfileReference>& profiles,
    const nfqws::ListLoader& load) {
    api::RoutingTestNfqws coverage;
    coverage.available = true;

    // The target itself when it is an address, plus everything it resolved to:
    // a domain is handled by nfqws through its hostlists, but its addresses can
    // still sit in an ipset.
    std::vector<std::string> addresses;
    if (!result.is_domain) addresses.push_back(result.target);
    addresses.insert(addresses.end(),
                     result.resolved_ips.begin(),
                     result.resolved_ips.end());

    std::sort(addresses.begin(), addresses.end());
    addresses.erase(std::unique(addresses.begin(), addresses.end()), addresses.end());
    if (addresses.size() > kMaxCoverageAddresses) {
        coverage.available = false;
        coverage.reason = "unavailable";
        return coverage;
    }
    coverage.profiles.emplace();
    std::size_t match_count = 0;
    for (const auto& profile : profiles) {
        const auto evaluated = nfqws::evaluate_profile_lists(
            profile, result.is_domain ? result.target : std::string{},
            addresses, load);
        api::RoutingTestNfqwsProfileElement detail;
        detail.index = static_cast<std::int64_t>(profile.index);
        detail.name = profile.name;
        detail.filters = profile.filters;
        detail.has_actions = profile.has_actions;
        detail.hostname_required = evaluated.hostname_required;
        detail.auto_hostlist = evaluated.auto_hostlist;
        detail.list_result = evaluated.result;
        if (evaluated.result == "unknown") {
            // Keep partial profile details for the new UI, but legacy clients
            // must not mistake an unreadable list for proven absence.
            coverage.available = false;
            coverage.reason = "unavailable";
        }
        for (const auto& match : evaluated.matches) {
            api::RoutingTestNfqwsMatchElement element;
            element.list = match.reference.path;
            element.role = to_api_role(match.reference.role);
            element.includes = nfqws::role_includes(match.reference.role);
            element.entry = match.hit.entry;
            element.matched = match.matched;
            element.exact = match.hit.exact;
            detail.matches.push_back(element);
            const bool duplicate = std::any_of(
                coverage.matches.begin(), coverage.matches.end(),
                [&](const api::RoutingTestNfqwsMatchElement& previous) {
                    return previous.list == element.list &&
                           previous.role == element.role &&
                           previous.entry == element.entry &&
                           previous.matched == element.matched;
                });
            if (!duplicate) coverage.matches.push_back(std::move(element));
            if (++match_count > kMaxCoverageMatches) {
                coverage.available = false;
                coverage.reason = "unavailable";
                coverage.matches.clear();
                coverage.profiles.reset();
                return coverage;
            }
        }
        coverage.profiles->push_back(std::move(detail));
    }
    return coverage;
}

api::RoutingTestNfqws nfqws_coverage(const TestRoutingResult& result) {
    api::RoutingTestNfqws coverage;
    std::unique_lock<std::mutex> admission(
        nfqws_coverage_admission_mutex(), std::try_to_lock);
    if (!admission.owns_lock()) {
        coverage.reason = "busy";
        return coverage;
    }
    invoke_nfqws_coverage_hook();
    const auto profiles = nfqws_coverage_cache().active_profiles();
    if (!profiles) {
        coverage.reason = "unavailable";
        return coverage;
    }
    return evaluate_nfqws_coverage(result, *profiles,
        [](const std::string& path) -> nfqws::ListEntries {
            const auto entries = nfqws_coverage_cache().list_entries(path);
            return entries ? *entries : nullptr;
        });
}

api::ListMatch to_api_list_match(const ListMatchInfo& match) {
    api::ListMatch converted;
    converted.list = match.list_name;
    converted.via = match.via;
    return converted;
}

} // namespace

#ifdef KEEN_PBR3_TESTING
void set_nfqws_coverage_scan_hook_for_testing(NfqwsCoverageScanHook hook) {
    std::lock_guard<std::mutex> lock(nfqws_coverage_hook_mutex());
    nfqws_coverage_hook() = std::move(hook);
}

void reset_nfqws_coverage_scan_hook_for_testing() {
    set_nfqws_coverage_scan_hook_for_testing({});
}

bool nfqws_list_path_confined_for_testing(const std::string& path) {
    return is_confined_list_path(path);
}

std::optional<std::size_t> nfqws_cached_list_footprint_for_testing(
    const std::string& contents) {
    const auto parsed = parse_list_for_cache(contents);
    if (!parsed.has_value()) return std::nullopt;
    return parsed->conservative_bytes;
}

api::RoutingTestNfqws nfqws_profile_coverage_for_testing(
    const TestRoutingResult& result,
    const std::vector<nfqws::ProfileReference>& profiles,
    const nfqws::ListLoader& load) {
    return evaluate_nfqws_coverage(result, profiles, load);
}
#endif

void append_cli_runtime_evidence(nlohmann::json& payload, const TestRoutingResult& result,
                                 const Config& config, const std::string& source_ip) {
    // These are optional observations. Neither failure cancels the FIB check.
    try {
        const auto coverage = nfqws_coverage(result);
        if (coverage.available && coverage.profiles) {
            std::map<std::string, unsigned> counts;
            for (const auto& profile : *coverage.profiles)
                if (profile.has_actions) ++counts[profile.list_result];
            payload["nfqws_profiles"] = counts;
        }
    } catch (const std::exception&) {
        payload.erase("nfqws_profiles");
    }
    try {
        std::vector<std::string> ips;
        for (const auto& e : result.entries) ips.push_back(e.ip);
        const auto snapshot = get_routing_connections(config, ips, source_ip);
        if (!snapshot.snapshot_available) return;
        payload["connections_partial"] = snapshot.truncated;
        for (std::size_t i = 0; i < result.entries.size(); ++i) {
            const auto& entry = result.entries[i];
            std::size_t total = 0, same = 0, different = 0;
            for (const auto& row : snapshot.rows) {
                if (!connection_detail::same_routing_address(row.destination, entry.ip)) continue;
                ++total;
                if (!entry.fib.fwmark || !result.fwmark_mask) continue;
                if (((row.mark ^ *entry.fib.fwmark) & result.fwmark_mask) == 0) ++same;
                else ++different;
            }
            payload["entries"][i]["flows"] = {
                {"total", total}, {"matching_mark", same}, {"different_mark", different}};
        }
    } catch (const std::exception&) {
        payload.erase("connections_partial");
    }
}

void register_test_routing_handler(ApiServer& server, ApiContext& ctx) {
    server.post("/api/routing/test", [&ctx](const std::string& body) -> std::string {
        nlohmann::json j;
        try {
            j = nlohmann::json::parse(body);
        } catch (const nlohmann::json::exception&) {
            nlohmann::json payload = {{"error", "Invalid request body"}};
            throw ApiError("Invalid request body", 400, payload.dump());
        }

        api::RoutingTestRequest req;
        try {
            api::from_json(j, req);
        } catch (const std::exception&) {
            nlohmann::json payload = {{"error", "Invalid request body"}};
            throw ApiError("Invalid request body", 400, payload.dump());
        }

        if (req.target.empty()) {
            nlohmann::json payload = {{"error", "Field 'target' must not be empty"}};
            throw ApiError("Field 'target' must not be empty", 400, payload.dump());
        }

        std::optional<RoutingProbeOptions> options;
        if (j.contains("http_probe")) {
            try {
                if (req.http_probe_ip) throw std::invalid_argument("probe");
                options = routing_probe_options(req.target, j.at("http_probe"));
            } catch (const std::exception&) {
                throw ApiError("Invalid http_probe options", 400);
            }
            if (!ctx.compute_test_routing_with_probe_fn) throw ApiError("Comparison probes unavailable", 501);
        }
        if (req.source_ip) {
            if (options || req.http_probe_ip) throw ApiError("Invalid source_ip or incompatible probe", 400);
            try {
                req.source_ip = routing_source(req.target, *req.source_ip);
            } catch (const std::invalid_argument& error) {
                throw ApiError(error.what(), 400);
            }
            if (!ctx.compute_device_route_fn) throw ApiError("Device routing unavailable", 501);
        }
        auto result = req.source_ip ? ctx.compute_device_route_fn(req.target, *req.source_ip)
                              : options ? ctx.compute_test_routing_with_probe_fn(req.target, *options)
                              : ctx.compute_test_routing(req.target, req.http_probe_ip);

        api::RoutingTestResponse resp;
        resp.target       = result.target;
        resp.is_domain    = result.is_domain;
        resp.dns_source   = result.dns_source;
        resp.dns_server   = result.dns_server;
        resp.source_ip = req.source_ip;
        resp.client_dns_scope = result.client_dns_scope;
        if (!result.client_dns_servers.empty()) resp.client_dns_servers = result.client_dns_servers;
        resp.dns_unresolved = result.dns_unresolved;
        resp.probe_list = result.probe_list;
        resp.fwmark_mask  = static_cast<int64_t>(result.fwmark_mask);
        resp.config_scope = api::ConfigScope::ACTIVE;
        resp.unapplied_draft = result.unapplied_draft;
        resp.dns_error    = result.dns_error;
        resp.no_matching_rule = result.no_matching_rule;
        resp.resolved_ips = result.resolved_ips;
        resp.warnings     = result.warnings;
        if (result.http_probe) resp.http_probe = to_api_http_probe(*result.http_probe);
        // A separate question with a separate answer: nfqws can be handling a
        // target the routing rules never touch, and the reverse.
        resp.nfqws        = nfqws_coverage(result);

        const auto policy_evidence = collect_routing_policy_evidence(
            result.entries, system_policy_rule_snapshot);
        for (std::size_t index = 0; index < result.entries.size(); ++index) {
            const auto& entry = result.entries[index];
            api::RoutingTestEntry e;
            e.ip                = entry.ip;
            e.expected_outbound = entry.expected_outbound;
            e.actual_outbound   = entry.actual_outbound;
            if (entry.expected_rule_index) {
                e.expected_rule_index = static_cast<int64_t>(*entry.expected_rule_index);
            }
            if (entry.actual_rule_index) {
                e.actual_rule_index = static_cast<int64_t>(*entry.actual_rule_index);
            }
            e.ok                = entry.ok;
            e.group_member = entry.group_member;
            e.probe_reason = entry.probe_reason;
            e.probe_outbound = entry.probe_outbound;
            e.evaluation = to_api_evaluation(entry.evaluation);
            e.unknown_conditions =
                to_api_unknown_conditions(entry.unknown_conditions);
            e.kernel_route = to_api_kernel_route(entry.fib);
            e.policy_rules = to_api_routing_policy_evidence(policy_evidence[index]);
            if (entry.firewall_counters) {
                e.firewall_counters = to_api_routing_firewall_evidence(*entry.firewall_counters);
            }
            if (entry.list_match) {
                e.list_match = to_api_list_match(*entry.list_match);
            }
            std::vector<api::ListMatch> list_matches;
            for (const auto& match : entry.list_matches)
                list_matches.push_back(to_api_list_match(match));
            e.list_matches = std::move(list_matches);
            resp.results.push_back(std::move(e));
        }

        for (const auto& rule_diag : result.rule_diagnostics) {
            api::RoutingTestRuleDiagnosticElement rd;
            rd.rule_index = rule_diag.rule_index;
            rd.rule = rule_diag.rule;
            rd.outbound = rule_diag.outbound;
            rd.interface_name = rule_diag.interface_name;
            rd.target_in_lists = rule_diag.target_in_lists;
            if (rule_diag.target_match) {
                api::ListMatch lm;
                lm.list = rule_diag.target_match->list_name;
                lm.via  = rule_diag.target_match->via;
                rd.target_match = std::move(lm);
            }
            for (const auto& ip_diag : rule_diag.ip_rows) {
                api::RoutingTestRuleIpDiagnosticElement ipd;
                ipd.ip = ip_diag.ip;
                ipd.in_ipset = ip_diag.in_ipset;
                ipd.in_lists = ip_diag.in_lists;
                ipd.evaluation =
                    to_api_evaluation(ip_diag.evaluation);
                ipd.unknown_conditions =
                    to_api_unknown_conditions(
                        ip_diag.unknown_conditions);
                if (ip_diag.list_match) {
                    ipd.list_match =
                        to_api_list_match(*ip_diag.list_match);
                }
                rd.ip_rows.push_back(std::move(ipd));
            }
            resp.rule_diagnostics.push_back(std::move(rd));
        }

        // Reuse the bounded kernel snapshot, without device discovery, DNS log
        // reads or a new background collector. Visible config supplies only
        // labels to the shared history; route evidence below uses raw tuples
        // and marks, with the mask from the active routing-test snapshot.
        std::vector<std::string> destinations;
        destinations.reserve(result.entries.size());
        for (const auto& entry : result.entries) destinations.push_back(entry.ip);
        api::RoutingTestConnections connections;
        try {
            const auto snapshot = get_routing_connections(ctx.get_visible_config(), destinations,
                                                          req.source_ip.value_or(""));
            connections.snapshot_available = snapshot.snapshot_available;
            connections.snapshot_at = snapshot.snapshot_at;
            connections.total = static_cast<int64_t>(snapshot.total);
            connections.truncated = snapshot.truncated;
            for (const auto& row : snapshot.rows) {
                api::RoutingTestConnection item;
                item.protocol = row.protocol;
                item.state = row.state;
                item.source = row.source;
                item.source_port = row.source_port;
                item.destination = row.destination;
                item.destination_port = row.destination_port;
                item.mark = row.mark;
                item.last_seen = row.last_seen;
                connections.items.push_back(std::move(item));
            }
        } catch (const std::exception&) {
            // Optional observation must not discard a completed DNS/FIB check.
            connections = api::RoutingTestConnections{};
        }
        resp.connections = std::move(connections);

        nlohmann::json out;
        api::to_json(out, resp);
        // These additive fields are optional, not nullable. Keep old-client
        // responses free of invented indices and an unqueried DNS server.
        if (!resp.dns_server) out.erase("dns_server");
        if (!resp.source_ip) out.erase("source_ip");
        if (!resp.client_dns_scope) out.erase("client_dns_scope");
        if (!resp.client_dns_servers) out.erase("client_dns_servers");
        if (!resp.probe_list) out.erase("probe_list");
        if (!resp.http_probe) {
            out.erase("http_probe");
        } else {
            auto& http = out.at("http_probe");
            for (const auto* key : {"fwmark", "table", "http_status", "elapsed_ms",
                                   "connect_ms", "tls_ms", "connected_ip", "timeout_ms"}) {
                if (http.at(key).is_null()) http.erase(key);
            }
        }
        for (auto& entry : out.at("results")) {
            for (const auto* key : {"expected_rule_index", "actual_rule_index", "firewall_counters",
                                    "group_member", "probe_reason", "probe_outbound"}) {
                if (entry.at(key).is_null()) entry.erase(key);
            }
            if (entry.contains("firewall_counters")) {
                for (auto& row : entry.at("firewall_counters").at("rules")) {
                    for (const auto* key : {"fwmark", "fwmask"}) {
                        if (row.at(key).is_null()) row.erase(key);
                    }
                }
            }
        }
        return out.dump();
    });
}

} // namespace keen_pbr3

#endif // WITH_API
