#include "nfqws_rotator_state.hpp"
#include "nfqws_video_sampler.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <ctime>
#include <cstdlib>
#include <fstream>
#include <cstdio>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <fcntl.h>
#include <limits>
#include <set>
#include <sstream>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace keen_pbr3 {
namespace {

constexpr std::uint32_t kMaxSlot = 4096U;
constexpr std::uint32_t kMaxPendingFailures = 65535U;
constexpr std::size_t kMaxPoolKeyBytes = 128U;
constexpr std::int64_t kMaxFutureSkewSeconds = 5;
constexpr std::size_t kMaxProcStatSize = 4096U;

class FileDescriptor {
public:
    explicit FileDescriptor(int descriptor = -1) noexcept
        : descriptor_(descriptor) {}
    ~FileDescriptor() {
        if (descriptor_ >= 0) ::close(descriptor_);
    }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    int get() const noexcept { return descriptor_; }
    explicit operator bool() const noexcept { return descriptor_ >= 0; }

private:
    int descriptor_;
};

std::optional<std::string> read_descriptor_bounded(int descriptor,
                                                   std::size_t limit) {
    std::string content;
    content.reserve(std::min<std::size_t>(limit, 4096U));
    std::array<char, 4096U> buffer{};
    for (;;) {
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count == 0) return content;
        if (count < 0) {
            if (errno == EINTR) continue;
            return std::nullopt;
        }
        const auto added = static_cast<std::size_t>(count);
        if (added > limit - content.size()) return std::nullopt;
        content.append(buffer.data(), added);
    }
}

std::vector<std::string_view> split_exact(std::string_view input,
                                          char delimiter) {
    std::vector<std::string_view> result;
    std::size_t start = 0;
    while (start <= input.size()) {
        const auto end = input.find(delimiter, start);
        result.push_back(input.substr(
            start, end == std::string_view::npos ? input.size() - start
                                                 : end - start));
        if (end == std::string_view::npos) break;
        start = end + 1;
    }
    return result;
}

template <typename Integer>
bool parse_integer(std::string_view value, Integer& output,
                   Integer minimum, Integer maximum) {
    if (value.empty()) return false;
    Integer parsed{};
    const auto converted = std::from_chars(
        value.data(), value.data() + value.size(), parsed);
    if (converted.ec != std::errc{} ||
        converted.ptr != value.data() + value.size() ||
        parsed < minimum || parsed > maximum) {
        return false;
    }
    output = parsed;
    return true;
}

bool checked_add(std::uint64_t& total, std::uint64_t value) {
    if (value > std::numeric_limits<std::uint64_t>::max() - total) {
        return false;
    }
    total += value;
    return true;
}

bool decode_hex_key(std::string_view encoded, std::string& decoded) {
    if (encoded.empty() || encoded.size() > kMaxPoolKeyBytes * 2U ||
        encoded.size() % 2U != 0U) {
        return false;
    }
    decoded.clear();
    decoded.reserve(encoded.size() / 2U);
    for (std::size_t index = 0; index < encoded.size(); index += 2U) {
        unsigned int byte = 0;
        const auto converted = std::from_chars(
            encoded.data() + index, encoded.data() + index + 2U, byte, 16);
        if (converted.ec != std::errc{} ||
            converted.ptr != encoded.data() + index + 2U ||
            byte < 0x21U || byte > 0x7eU) {
            return false;
        }
        decoded.push_back(static_cast<char>(byte));
    }
    return !decoded.empty();
}

bool parse_histogram(std::string_view text,
                     std::uint32_t maximum_value,
                     std::map<std::uint32_t, std::uint64_t>& histogram,
                     std::uint64_t& total) {
    histogram.clear();
    total = 0;
    if (text.empty()) return false;
    const auto entries = split_exact(text, ',');
    if (entries.empty() || entries.size() > kMaxNfqwsRotatorTargets) {
        return false;
    }
    for (const auto entry : entries) {
        const auto equals = entry.find('=');
        if (equals == std::string_view::npos || equals == 0U ||
            equals + 1U >= entry.size() ||
            entry.find('=', equals + 1U) != std::string_view::npos) {
            return false;
        }
        std::uint32_t value = 0;
        std::uint64_t count = 0;
        if (!parse_integer<std::uint32_t>(
                entry.substr(0, equals), value, 0U, maximum_value) ||
            !parse_integer<std::uint64_t>(
                entry.substr(equals + 1U), count, 1U,
                kMaxNfqwsRotatorTargets) ||
            histogram.count(value) != 0U || !checked_add(total, count) ||
            total > kMaxNfqwsRotatorTargets) {
            return false;
        }
        histogram.emplace(value, count);
    }
    return true;
}

std::optional<std::uint32_t> unanimous_value(
    const std::map<std::uint32_t, std::uint64_t>& histogram) noexcept {
    if (histogram.size() != 1U) return std::nullopt;
    return histogram.begin()->first;
}

} // namespace

std::optional<std::uint32_t>
NfqwsRotatorPoolState::unanimous_slot() const noexcept {
    return unanimous_value(slot_histogram);
}

std::optional<std::uint32_t>
NfqwsRotatorPoolState::unanimous_slot_count() const noexcept {
    return unanimous_value(slot_count_histogram);
}

std::optional<std::uint32_t>
NfqwsRotatorPoolState::unanimous_pending_failures() const noexcept {
    return unanimous_value(pending_failure_histogram);
}

std::uint32_t NfqwsRotatorPoolState::max_pending_failures() const noexcept {
    return pending_failure_histogram.empty()
               ? 0U
               : pending_failure_histogram.rbegin()->first;
}

NfqwsRotatorSnapshotParseResult parse_nfqws_rotator_snapshot(
    const std::string& content) {
    const auto reject = [](std::string message) {
        return NfqwsRotatorSnapshotParseResult{
            std::nullopt, std::move(message)};
    };
    if (content.empty() || content.size() > kMaxNfqwsRotatorSnapshotSize) {
        return reject("snapshot is empty or too large");
    }

    std::vector<std::string_view> lines;
    std::size_t start = 0;
    while (start < content.size()) {
        const auto end = content.find('\n', start);
        auto line = std::string_view(content).substr(
            start, end == std::string::npos ? content.size() - start
                                            : end - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1U);
        if (line.empty()) return reject("snapshot contains an empty line");
        lines.push_back(line);
        if (end == std::string::npos) break;
        start = end + 1U;
    }
    if (lines.size() < 2U || lines.size() > kMaxNfqwsRotatorPools + 2U) {
        return reject("snapshot has an invalid line count");
    }

    const auto header = split_exact(lines.front(), '\t');
    if (header.size() != 6U || header[0] != "V1") {
        return reject("snapshot header is invalid");
    }
    NfqwsRotatorSnapshot snapshot;
    std::int64_t pid = 0;
    std::uint32_t truncated = 0;
    if (!parse_integer<std::uint64_t>(
            header[1], snapshot.sequence, 1U,
            std::numeric_limits<std::uint64_t>::max()) ||
        !parse_integer<std::int64_t>(
            header[2], pid, 1,
            static_cast<std::int64_t>(std::numeric_limits<int>::max())) ||
        !parse_integer<std::uint64_t>(
            header[3], snapshot.generation.start_ticks, 1U,
            static_cast<std::uint64_t>(9007199254740991ULL)) ||
        !parse_integer<std::int64_t>(
            header[4], snapshot.observed_at_unix, 1,
            std::numeric_limits<std::int64_t>::max()) ||
        !parse_integer<std::uint32_t>(header[5], truncated, 0U, 1U)) {
        return reject("snapshot header values are invalid");
    }
    snapshot.generation.pid = pid;
    snapshot.truncated = truncated != 0U;

    std::set<std::string> keys;
    std::uint64_t tracked_total = 0;
    for (std::size_t index = 1U; index + 1U < lines.size(); ++index) {
        const auto fields = split_exact(lines[index], '\t');
        if (fields.size() != 6U || fields[0] != "P") {
            return reject("snapshot pool line is invalid");
        }
        NfqwsRotatorPoolState pool;
        if (!decode_hex_key(fields[1], pool.key) ||
            !keys.insert(pool.key).second ||
            !parse_integer<std::uint64_t>(
                fields[2], pool.tracked_targets, 1U,
                kMaxNfqwsRotatorTargets)) {
            return reject("snapshot pool identity is invalid");
        }
        std::uint64_t slot_total = 0;
        std::uint64_t slot_count_total = 0;
        std::uint64_t failure_total = 0;
        if (!parse_histogram(
                fields[3], kMaxSlot, pool.slot_histogram, slot_total) ||
            pool.slot_histogram.begin()->first == 0U ||
            !parse_histogram(
                fields[4], kMaxSlot, pool.slot_count_histogram,
                slot_count_total) ||
            pool.slot_count_histogram.begin()->first == 0U ||
            !parse_histogram(
                fields[5], kMaxPendingFailures,
                pool.pending_failure_histogram, failure_total) ||
            slot_total != pool.tracked_targets ||
            slot_count_total != pool.tracked_targets ||
            failure_total != pool.tracked_targets ||
            !checked_add(tracked_total, pool.tracked_targets) ||
            tracked_total > kMaxNfqwsRotatorTargets) {
            return reject("snapshot pool histograms are invalid");
        }
        snapshot.pools.push_back(std::move(pool));
    }

    const auto footer = split_exact(lines.back(), '\t');
    std::uint64_t footer_sequence = 0;
    std::uint64_t footer_pools = 0;
    std::uint64_t footer_targets = 0;
    if (footer.size() != 4U || footer[0] != "END" ||
        !parse_integer<std::uint64_t>(
            footer[1], footer_sequence, 1U,
            std::numeric_limits<std::uint64_t>::max()) ||
        !parse_integer<std::uint64_t>(
            footer[2], footer_pools, 0U, kMaxNfqwsRotatorPools) ||
        !parse_integer<std::uint64_t>(
            footer[3], footer_targets, 0U,
            kMaxNfqwsRotatorTargets) ||
        footer_sequence != snapshot.sequence ||
        footer_pools != snapshot.pools.size() ||
        footer_targets != tracked_total) {
        return reject("snapshot footer is invalid");
    }
    return {std::move(snapshot), {}};
}

std::optional<NfqwsProcessGeneration> parse_nfqws_process_stat(
    std::string_view content, std::int64_t expected_pid) noexcept {
    if (content.empty() || content.size() > kMaxProcStatSize ||
        expected_pid <= 0) {
        return std::nullopt;
    }
    const auto first_space = content.find(' ');
    if (first_space == std::string_view::npos) return std::nullopt;
    std::int64_t parsed_pid = 0;
    if (!parse_integer<std::int64_t>(
            content.substr(0, first_space), parsed_pid, 1,
            static_cast<std::int64_t>(std::numeric_limits<int>::max())) ||
        parsed_pid != expected_pid) {
        return std::nullopt;
    }

    const auto comm_begin = content.find('(', first_space + 1U);
    const auto comm_end = content.rfind(')');
    if (comm_begin == std::string_view::npos ||
        comm_end == std::string_view::npos || comm_end <= comm_begin) {
        return std::nullopt;
    }

    std::istringstream fields{
        std::string(content.substr(comm_end + 1U))};
    std::string field;
    for (std::size_t index = 0; index < 20U; ++index) {
        if (!(fields >> field)) return std::nullopt;
    }
    std::uint64_t start_ticks = 0;
    if (!parse_integer<std::uint64_t>(
            field, start_ticks, 1U,
            static_cast<std::uint64_t>(9007199254740991ULL))) {
        return std::nullopt;
    }
    return NfqwsProcessGeneration{parsed_pid, start_ticks};
}

std::optional<NfqwsProcessGeneration> read_nfqws_process_generation(
    std::int64_t pid, const std::string& proc_root) {
    if (pid <= 0 || proc_root.empty()) return std::nullopt;
    const auto path = proc_root + "/" + std::to_string(pid) + "/stat";
    FileDescriptor descriptor(::open(
        path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (!descriptor) return std::nullopt;
    struct stat metadata {};
    if (::fstat(descriptor.get(), &metadata) != 0 ||
        !S_ISREG(metadata.st_mode)) {
        return std::nullopt;
    }
    const auto content =
        read_descriptor_bounded(descriptor.get(), kMaxProcStatSize);
    return content.has_value()
               ? parse_nfqws_process_stat(*content, pid)
               : std::nullopt;
}

static std::vector<std::string> read_publications(
    const std::string& directory, std::initializer_list<const char*> names) {
    std::vector<std::string> result;
    FileDescriptor directory_descriptor(::open(
        directory.c_str(),
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_DIRECTORY));
    if (!directory_descriptor) return result;

    struct stat directory_metadata {};
    if (::fstat(directory_descriptor.get(), &directory_metadata) != 0 ||
        !S_ISDIR(directory_metadata.st_mode) ||
        (directory_metadata.st_mode & 0022) != 0) {
        return result;
    }

    for (const auto* name : names) {
        FileDescriptor descriptor(::openat(
            directory_descriptor.get(), name,
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
        if (!descriptor) continue;

        struct stat before {};
        if (::fstat(descriptor.get(), &before) != 0 ||
            !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
            (before.st_mode & 0022) != 0 || before.st_size <= 0 ||
            static_cast<std::uint64_t>(before.st_size) >
                kMaxNfqwsRotatorSnapshotSize) {
            continue;
        }
        auto content = read_descriptor_bounded(
            descriptor.get(), kMaxNfqwsRotatorSnapshotSize);
        if (!content.has_value()) continue;

        struct stat after {};
        if (::fstat(descriptor.get(), &after) != 0 ||
            before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
            before.st_size != after.st_size ||
            before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
            before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
            !S_ISREG(after.st_mode) || after.st_nlink != 1 ||
            (after.st_mode & 0022) != 0 || after.st_size <= 0 ||
            static_cast<std::uint64_t>(after.st_size) >
                kMaxNfqwsRotatorSnapshotSize ||
            content->size() != static_cast<std::size_t>(after.st_size)) {
            continue;
        }
        result.push_back(std::move(*content));
    }
    return result;
}

std::vector<std::string> read_nfqws_rotator_snapshot_candidates(const std::string& directory) {
    return read_publications(directory, {"rotator-state.0", "rotator-state.1"});
}

std::string read_rotator_activity(const std::string& directory) {
    const auto files = read_publications(directory, {"activity"});
    return files.empty() ? std::string{} : files.front();
}

std::string read_cdn_publication(const std::string& directory) {
    const auto files = read_publications(directory, {"cdn-v1"});
    return files.empty() ? std::string{} : files.front();
}

std::string read_video_history(const std::string& directory) {
    const auto files = read_publications(directory, {"video-history-v1"});
    return files.empty() ? std::string{} : files.front();
}

namespace {
std::string canonical_ip(const std::string& ip) {
    unsigned char addr[16]{};
    char value[INET6_ADDRSTRLEN]{};
    const int family = ip.find(':') == std::string::npos ? AF_INET : AF_INET6;
    if (ip.find('\0') != std::string::npos || inet_pton(family, ip.c_str(), addr) != 1 ||
        !inet_ntop(family, addr, value, sizeof value)) return {};
    return value;
}

bool decimal_counter(const std::string& s) {
    return !s.empty() && s.size() <= 15 && s.find_first_not_of("0123456789") == std::string::npos;
}
}

// Original tuple only: the reply destination can be the router after SNAT.
// Never infer progress from missing accounting, duplicated zones or a partial scan.
std::string sample_video_counters(std::istream& requests, std::istream& conntrack,
                                  std::int64_t now, VideoSamples* samples) {
    if (samples) *samples = {};
    std::int64_t stamp = 0;
    std::string generation;
    if (!(requests >> stamp >> generation) || stamp < now - 4 || stamp > now + 1 ||
        generation.empty() || generation.size() > 64 ||
        generation.find_first_not_of("0123456789-") != std::string::npos) return {};
    struct Watch {
        std::string id, counters;
        bool continued;
        unsigned matches{};
        VideoSamples::Counters point{};
        std::string sent_bytes{};
        std::string priority{}, member{};
        bool fastnat{}, tcp{};
    };
    std::map<std::string, Watch> wanted;
    std::set<std::string, std::less<>> ports;
    std::set<std::string> ids;
    std::string id, client, port, server;
    std::string line;
    if (!std::getline(requests, line) || line.find_first_not_of(" \r\t") != std::string::npos) return {};
    while (std::getline(requests, line)) {
        // Older reporters send four fields (UDP). Never join TCP and UDP
        // counters even when both sockets happen to have the same tuple.
        std::istringstream fields(line);
        std::string protocol, priority, extra;
        if (!(fields >> id >> client >> port >> server)) return {};
        const bool explicit_protocol = static_cast<bool>(fields >> protocol);
        if (!explicit_protocol) protocol = "udp";
        if (protocol != "tcp" && protocol != "udp") return {};
        if (fields >> priority) {
            if (fields >> extra) return {};
            if (protocol=="tcp" ? priority!="video" : priority!="live" && priority!="slow") return {};
        }
        client = canonical_ip(client);
        server = canonical_ip(server);
        if (client.empty() || server.empty() || !decimal_counter(id) || !decimal_counter(port) ||
            port.size() > 5 || ids.size() >= 64 || !ids.insert(id).second) return {};
        const auto key = protocol + " " + client + " " + port + " " + server;
        ports.insert(port);
        const auto inserted = wanted.emplace(key, Watch{id, {}, explicit_protocol &&
            (protocol=="udp" || priority=="video")});
        inserted.first->second.priority=priority;
        inserted.first->second.tcp=protocol=="tcp";
        // Reused source port: neither observation can own these counters.
        // Keep sampling unrelated endpoints in this publication.
        if (!inserted.second) inserted.first->second.matches = 2;
    }
    if (wanted.empty() || !requests.eof()) return {};
    unsigned lines = 0;
    while (std::getline(conntrack, line)) {
        if (++lines > 32768 || line.size() > 4096) return {};
        if (line.find(" dport=443 ") == std::string::npos) continue;
        // Most HTTPS flows are unrelated to the few observed sockets.
        // Reject unrelated original ports before allocating a parser and
        // canonicalising three addresses. Still validate the entire tuple
        // for every possible match (including duplicates and IPv6).
        const auto pos = line.find("sport=");
        if (pos == std::string::npos) continue;
        const auto rest = std::string_view(line).substr(pos + 6);
        const auto source_port = rest.substr(0, rest.find_first_of(" \t\r\n"));
        if (!ports.count(source_port)) continue;
        const std::string protocol = line.find(" udp ") != std::string::npos ? "udp" :
            line.find(" tcp ") != std::string::npos ? "tcp" : "";
        if (protocol.empty()) continue;
        std::istringstream row(line);
        std::string word, src, dst, sport, dport, packets, bytes, reply, sent, reply_port;
        int direction = 0;
        while (row >> word) {
            if (word.compare(0, 4, "src=") == 0) {
                ++direction;
                if (direction == 1) src = canonical_ip(word.substr(4));
                else if (direction == 2) reply = canonical_ip(word.substr(4));
            } else if (direction == 1) {
                if (word.compare(0, 4, "dst=") == 0) dst = canonical_ip(word.substr(4));
                if (word.compare(0, 6, "sport=") == 0) sport = word.substr(6);
                if (word.compare(0, 6, "dport=") == 0) dport = word.substr(6);
                if (word.compare(0, 8, "packets=") == 0) packets = word.substr(8);
                if (samples && word.compare(0, 6, "bytes=") == 0)
                    sent = word.substr(6);
            } else if (direction == 2 && word.compare(0, 6, "bytes=") == 0) bytes = word.substr(6);
            else if (direction == 2 && word.compare(0, 6, "sport=") == 0) reply_port = word.substr(6);
        }
        if (direction != 2 || dport != "443" || dst != reply) continue;
        const auto it = wanted.find(protocol + " " + src + " " + sport + " " + dst);
        if (it == wanted.end()) continue;
        auto& watch = it->second;
        ++watch.matches;
        if (decimal_counter(packets) && decimal_counter(bytes)) {
            watch.counters = watch.id + " " + packets + " " + bytes + "\n";
            if (samples && (!watch.tcp || watch.priority=="video")) {
                if (decimal_counter(sent)) watch.sent_bytes = std::move(sent);
                // The validated fields contain at most 15 decimal digits.
                std::from_chars(packets.data(), packets.data()+packets.size(), watch.point.tx);
                std::from_chars(bytes.data(), bytes.data()+bytes.size(), watch.point.rx);
                // Before "udp live", remember only the exact tuple and
                // counters. Only an explicit, ASSURED watch can act.
                if (reply_port=="443" && stamp<=now && now-stamp<=2 && !watch.sent_bytes.empty() &&
                    (!watch.tcp || line.find(" ESTABLISHED ")!=std::string::npos) &&
                    (watch.priority.empty() || line.find("[ASSURED]")!=std::string::npos)) {
                    watch.member=video_priority::member(src,sport,dst,watch.tcp);
                    watch.fastnat=line.find(" [FASTNAT]")!=std::string::npos;
                }
            }
        }
    }
    if (!conntrack.eof() || conntrack.bad()) return {};
    std::string output = generation + " " + std::to_string(now) + "\n";
    if (samples) samples->generation = generation;
    for (const auto& entry : wanted) {
        const auto& w = entry.second;
        if (w.matches != 1 || w.counters.empty()) {
            if (samples && w.matches) samples->ambiguous=true;
            if (samples && !w.matches && !w.tcp && !w.priority.empty() && stamp<=now && now-stamp<=2)
                samples->missing_live.push_back(w.id);
            continue;
        }
        output += w.counters;
        if (samples && w.continued) samples->continued.emplace(w.id, w.point);
        if (samples && !w.member.empty()) {
            std::uint64_t upload{};
            std::from_chars(w.sent_bytes.data(),w.sent_bytes.data()+w.sent_bytes.size(),upload);
            video_priority::Point p{w.member,w.point.tx,upload,w.point.rx,w.priority=="slow",w.fastnat,w.tcp};
            if (!w.priority.empty()) samples->eligible.emplace(w.id,std::move(p));
            else if (video_priority::opening(p)) samples->openings.emplace(w.id,std::move(p));
        }
    }
    // Optional original-direction totals. Never infer a zero from missing
    // accounting. Reserve room in the 8 KiB snapshot for M + 64 P/F rows.
    if (samples) {
        output += "Q 1\n";
        for (const auto& entry : wanted) {
            const auto& w = entry.second;
            if (w.matches != 1 || w.sent_bytes.empty()) continue;
            if (output.size()+w.id.size()+w.sent_bytes.size()+4 > 4608) break;
            output += "U " + w.id + " " + w.sent_bytes + "\n";
        }
    }
    return output;
}

bool VideoSamples::recovers(const VideoSamples& first, const VideoSamples& prior) const {
    if (generation!=first.generation || generation!=prior.generation ||
        first.ambiguous || ambiguous || first.missing_live.empty())
        return false;
    for (const auto& [id,old] : first.continued) {
        const auto it=continued.find(id);
        if (it==continued.end() || it->second.tx<old.tx || it->second.rx<old.rx) return false;
    }
    for (const auto& [id,old] : first.eligible) {
        const auto it=eligible.find(id);
        if (it==eligible.end() || it->second.member!=old.member || it->second.up<old.up) return false;
    }
    bool recovered=false;
    for (const auto& id : first.missing_live) {
        const auto old=prior.continued.find(id);
        const auto cur=eligible.find(id);
        if (old==prior.continued.end() || !old->second.video_upload || cur==eligible.end()) continue;
        if (cur->second.tx<old->second.tx || cur->second.rx<old->second.rx ||
            cur->second.up<old->second.video_upload) return false;
        recovered=true;
    }
    return recovered;
}

bool VideoSampler::retry_missing(const VideoSamples& first, std::int64_t ms, std::int64_t cost_ms) {
    if (lite_ || first.ambiguous || cost_ms<0 || cost_ms>=10 || first.generation!=previous_.generation ||
        ms<=sampled_ || ms-sampled_>1500 || (last_retry_ && ms-last_retry_<4000) ||
        (last_extra_ && ms-last_extra_<1500)) return false;
    for (const auto& id : first.missing_live) {
        const auto it=previous_.continued.find(id);
        if (it!=previous_.continued.end() && it->second.video_upload &&
            (it->second.rx>=1024*1024 || !last_extra_ || ms-last_extra_>=4000)) {
            // A midpoint for a different port 2 s ago must not suppress a
            // missing established stream. Still at most one retry per 4 s.
            last_retry_=last_extra_=ms;
            return true;
        }
    }
    return false;
}

bool VideoSampler::observe(VideoSamples current, std::int64_t ms, std::int64_t cost_ms,
                           std::string& publication) {
    publication += "M " + std::to_string(ms) + "\n";
    if (lite_) return false;
    waiting_.clear();
    baseline_.clear();
    const bool consecutive = current.generation == previous_.generation &&
                             ms > sampled_ && ms - sampled_ <= 1500;
    // Share a single follow-up across all viewers. A distinct request
    // burst gets priority over weak signals. On a moderately busy table
    // allow one extra scan per 4 s only for a proven video upload; never
    // double the regular scan rate or rescan a costly table.
    const bool cheap = cost_ms >= 0 && cost_ms < 10;
    if (consecutive) {
        for (const auto& [id, point] : current.continued) {
            const auto prior = previous_.continued.find(id);
            if (prior == previous_.continued.end() || point.tx < prior->second.tx ||
                point.rx < prior->second.rx) continue;
            const auto detail = midpoint_.find(id);
            if (detail != midpoint_.end() && extra_stamp_ > sampled_ && extra_stamp_ < ms &&
                detail->second.tx <= point.tx && detail->second.rx <= point.rx)
                publication += "P " + id + " " + std::to_string(extra_stamp_) + " " +
                               std::to_string(detail->second.rx) + "\n";
            const auto sent = point.tx - prior->second.tx;
            const auto before=prior->second.video_upload;
            const bool demand=cost_ms>=10 && cost_ms<25 && before && point.video_upload>=before &&
                prior->second.rx>=128*1024 && sent>=3 && point.video_upload-before>=2048+128*sent;
            const auto spacing = cheap && sent >= 3 ? 1500 : 4000;
            if ((cheap || demand) && sent && point.rx - prior->second.rx < 4096 &&
                (!last_extra_ || ms - last_extra_ >= spacing))
                waiting_.emplace(id, point.rx);
        }
    }
    previous_ = std::move(current);
    sampled_ = ms;
    midpoint_.clear();
    if (!waiting_.empty()) {
        last_extra_ = ms;
        baseline_ = publication;
    }
    return !waiting_.empty();
}

bool VideoSampler::due(std::int64_t ms) const noexcept {
    return !waiting_.empty() && ms > sampled_ && ms - sampled_ <= 750;
}

std::string VideoSampler::supplement(const VideoSamples& current, std::int64_t ms) {
    if (!due(ms) || current.generation != previous_.generation) return {};
    std::string points;
    for (const auto& [id, base] : waiting_) {
        const auto it = current.continued.find(id);
        if (it == current.continued.end() || it->second.rx < base ||
            it->second.tx < previous_.continued.at(id).tx) continue;
        // Do not advance the primary stamp or duplicate the regular sample.
        // Old readers ignore F; new ones can see a reply before the next tick.
        points += "F " + id + " " + std::to_string(ms) + " " +
                  std::to_string(it->second.rx) + "\n";
        // Lua's 1 Hz tick may miss F. Carry this exact observation to the
        // next primary, only if both counters are still consistent then.
        midpoint_.emplace(id, it->second);
    }
    waiting_.clear();
    extra_stamp_ = ms;
    if (points.empty() || baseline_.size()+points.size()>8192) return {};
    return baseline_ + points;
}

bool VideoSampler::collect(bool supplemental, video_priority::Modes modes,
                           PriorityWriter writer, video_priority::Live::ReadMarks read_marks,
                           const video_priority::Live::Retry& retry) noexcept {
    try {
        const auto clock_ms = [] {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
        };
        const auto start = clock_ms();
        if (supplemental && !due(start)) return false;
        const auto requests = read_publications("/var/run/keen-pbr-nfqws", {"video-watch"});
        if (requests.empty()) return false;
        std::istringstream watch(requests.front());
        std::ifstream table("/proc/net/nf_conntrack");
        if (!table) return false;
        VideoSamples samples;
        const auto stamp=std::time(nullptr);
        auto result = sample_video_counters(watch, table, stamp, lite_ ? nullptr : &samples);
        if (result.empty()) return false;
        const bool available = video_priority::Modes::ready(modes.quic) && !lite_ && writer;
        const bool tcp = video_priority::Modes::ready(modes.tcp) && !lite_ && writer;
        auto end = clock_ms();
        std::vector<std::string> retried;
        if (!supplemental && available && retry_missing(samples,end,end-start)) {
            retried=samples.missing_live;
            // /proc can miss a tuple during a single walk. Never splice in
            // previous counters or join rows from two different walks.
            std::ifstream again("/proc/net/nf_conntrack");
            if (again) {
                std::istringstream same_watch(requests.front());
                VideoSamples retry;
                auto second=sample_video_counters(same_watch,again,stamp,&retry);
                const auto second_end=clock_ms();
                if (!second.empty() && second_end-start<25 && retry.recovers(samples,previous_)) {
                    end=second_end;
                    samples=std::move(retry);
                    result=std::move(second);
                }
            }
        }
        std::string action;
        // A late optional scan cannot invalidate the normal worker's
        // history, outstanding grants or receipts for unrelated sockets.
        if (supplemental && (!due(end) || end-start>=100 || samples.generation!=previous_.generation))
            return false;
        if ((available || tcp) && end-start<100) {
            // Stale flags from a previous publication cannot arm a
            // transport whose own hooks are missing or disabled.
            if (!available || !tcp) {
                for (auto it=samples.eligible.begin(); it!=samples.eligible.end();) {
                    if (it->second.tcp ? !tcp : !available) it=samples.eligible.erase(it);
                    else ++it;
                }
            }
            if (!supplemental && available) {
                for (const auto& [id,p] : samples.eligible) {
                    if (p.tcp) continue;
                    auto it=samples.continued.find(id);
                    if (it!=samples.continued.end()) it->second.video_upload=p.up;
                }
            }
            action=live_.sample(samples.generation,samples.eligible,end,supplemental,writer,read_marks,
                                modes.quic==video_priority::Mode::with_ppe,samples.openings,
                                modes.tcp==video_priority::Mode::with_ppe,
                                video_priority::read_keenflow_vote(samples.generation),samples.ambiguous,retry);
        } else live_={};
        // Optional capture metadata, not a priority receipt or a verdict.
        // A dropped/slow retry must not shift the first snapshot's clock.
        std::string recovery;
        for (const auto& id : retried)
            recovery+="R "+id+(samples.eligible.count(id) ? " 1\n" : " 0\n");
        samples.eligible.clear();
        samples.openings.clear();
        if (!supplemental) {
            if (modes.quic!=video_priority::Mode::off) result+=available ? "J 1\n" : "J 0\n";
            if (modes.tcp!=video_priority::Mode::off) result+=tcp ? "T 1\n" : "T 0\n";
            result+=action;
        }
        bool extra = false;
        if (supplemental) {
            result = supplement(samples, end);
            if (result.empty()) return false;
        } else {
            extra = observe(std::move(samples), end, end - start, result);
            if (result.size()+recovery.size()<=8192) result+=recovery;
            // Optional, like recovery metadata: do not displace a receipt
            // or trigger an extra rule read when KeenFlow is enabled.
            if (const auto* client=std::getenv("KEEN_PBR_KEENFLOW_CLIENT"); client && *client) {
                const auto marks=live_.take_rule_sample();
                if (result.size()+marks.size()<=8192) result+=marks;
            }
        }
        if (result.size()>8192) return false;
        // Never write as root inside the nfqws-owned directory. Only opaque
        // request ids and counters are published; no LAN or server addresses.
        char path[] = "/var/run/keen-pbr-video.XXXXXX";
        const int fd = ::mkstemp(path);
        if (fd < 0) return false;
        const bool written = ::write(fd, result.data(), result.size()) ==
            static_cast<ssize_t>(result.size()) && ::fchmod(fd, 0644) == 0;
        if (::close(fd) != 0 || !written || ::rename(path, "/var/run/keen-pbr-video") != 0) {
            ::unlink(path);
            return false;
        }
        return extra;
    } catch (...) {
        // Observability must not affect forwarding.
        return false;
    }
}

const char* nfqws_rotator_state_status_name(
    NfqwsRotatorStateStatus status) noexcept {
    switch (status) {
    case NfqwsRotatorStateStatus::ready:
        return "ready";
    case NfqwsRotatorStateStatus::warming_up:
        return "warming";
    case NfqwsRotatorStateStatus::stale:
        return "stale";
    case NfqwsRotatorStateStatus::unsupported:
    default:
        return "unsupported";
    }
}

NfqwsRotatorStateView select_nfqws_rotator_state(
    const NfqwsRotatorStateSelection& selection) {
    if (!selection.reporter_expected) {
        return {NfqwsRotatorStateStatus::unsupported, std::nullopt};
    }
    if (!selection.process_generation.has_value()) {
        return {NfqwsRotatorStateStatus::stale, std::nullopt};
    }

    std::optional<NfqwsRotatorSnapshot> selected;
    for (const auto& content : selection.snapshot_candidates) {
        auto parsed = parse_nfqws_rotator_snapshot(content);
        if (!parsed.snapshot.has_value() ||
            parsed.snapshot->generation != *selection.process_generation ||
            parsed.snapshot->observed_at_unix >
                selection.now_unix + kMaxFutureSkewSeconds) {
            continue;
        }
        if (!selected.has_value() ||
            parsed.snapshot->sequence > selected->sequence) {
            selected = std::move(parsed.snapshot);
        }
    }

    if (!selected.has_value()) {
        return {selection.process_age_seconds <= selection.warming_seconds
                    ? NfqwsRotatorStateStatus::warming_up
                    : NfqwsRotatorStateStatus::stale,
                std::nullopt};
    }
    const auto age = selection.now_unix >= selected->observed_at_unix
                         ? static_cast<std::uint64_t>(
                               selection.now_unix - selected->observed_at_unix)
                         : 0U;
    return {age <= selection.stale_seconds
                ? NfqwsRotatorStateStatus::ready
                : NfqwsRotatorStateStatus::stale,
            std::move(selected)};
}

} // namespace keen_pbr3
