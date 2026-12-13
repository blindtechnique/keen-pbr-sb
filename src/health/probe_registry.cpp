#include "probe_registry.hpp"
#include "../crypto/sha256.hpp"

#include <curl/curl.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <sstream>
#include <utility>

namespace keen_pbr3 {
namespace {
constexpr std::uint64_t hour = 3600000;
constexpr std::uint64_t lifetime = 7 * 24 * hour;
constexpr std::size_t header_size = 192;
constexpr std::size_t max_bytes = 64U * 1024U * 1024U;
constexpr auto feed = "https://antifilter.download/list/domains.lst";

bool current(std::uint64_t stamp, std::uint64_t now) {
    return stamp && stamp <= now && now - stamp < lifetime;
}

// Only canonical ASCII hostnames (including A-labels). Never match an
// address, a URL, a wildcard, or an arbitrary parent of the candidate.
bool domain(const std::string& line) {
    if (line.empty() || line.size() > 253) return false;
    bool dot = false, alpha = false;
    std::size_t n = 0;
    char last = 0;
    for (char c : line) {
        if (c == '.') {
            if (!n || last == '-') return false;
            alpha = false;
            dot = true;
            n = 0;
        } else {
            if (c >= 'a' && c <= 'z') alpha = true;
            else if (!(c >= '0' && c <= '9') && !(c == '-' && n)) return false;
            if (++n > 63) return false;
        }
        last = c;
    }
    return dot && n && alpha && last != '-';
}

std::uint64_t modified(const std::string& date) {
    if (date.size() != 29 || date.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 :,") !=
            std::string::npos) return 0;
    const auto seconds = curl_getdate(date.c_str(), nullptr);
    return seconds > 0 ? static_cast<std::uint64_t>(seconds) * 1000 : 0;
}
} // namespace

struct ProbeRegistry::Index {
    int fd{-1};
    std::size_t end{};
    std::uint64_t stamp{};
    std::string date;
    ~Index() { if (fd >= 0) ::close(fd); }

    // Both endpoints are at record boundaries. Skip the partial record at
    // mid, or, near EOF, read the first complete entry instead.
    std::optional<bool> find(const std::string& key) const {
        std::size_t lo = header_size, hi = end;
        std::array<char, 512> buf{};
        while (lo < hi) {
            const auto pos = hi - lo <= buf.size() ? lo : lo + (hi - lo) / 2;
            const auto size = std::min(hi - pos, buf.size());
            if (::pread(fd, buf.data(), size, pos) != static_cast<ssize_t>(size))
                return std::nullopt;
            const auto first = buf.begin(), limit = first + size;
            auto start = first;
            if (pos != lo) {
                start = std::find(first, limit, '\n');
                if (start == limit) return std::nullopt;
                ++start;
            }
            const auto finish = std::find(start, limit, '\n');
            if (finish == limit || start == finish) return std::nullopt;
            const auto order = key.compare(0, key.size(), &*start, finish - start);
            if (!order) return true;
            if (order < 0) hi = pos + (start - first);
            else lo = pos + (finish - first) + 1;
        }
        return false;
    }
};

ProbeRegistry::ProbeRegistry(std::filesystem::path cache_dir, Clock clock,
                             std::size_t minimum_entries)
    : path_(std::move(cache_dir) / "probe-registry-v1.idx"),
      clock_(std::move(clock)), minimum_entries_(minimum_entries) {}

std::shared_ptr<ProbeRegistry::Index> ProbeRegistry::load() const {
    auto index = std::make_shared<Index>();
    index->fd = ::open(path_.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat st{};
    if (index->fd < 0 || fstat(index->fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_size <= static_cast<off_t>(header_size) ||
        st.st_size > static_cast<off_t>(max_bytes + header_size)) return {};
    std::array<char, header_size> header{};
    if (::read(index->fd, header.data(), header.size()) !=
        static_cast<ssize_t>(header.size())) return {};
    std::istringstream meta(std::string(header.data(), header.size()));
    std::string digest, format;
    std::size_t count{};
    if (!std::getline(meta, index->date) || !(meta >> format >> count >> digest) ||
        format != "KPBR1" || count < minimum_entries_) return {};
    index->stamp = modified(index->date);
    if (!index->stamp) return {};
    index->end = static_cast<std::size_t>(st.st_size);
    Sha256 sha;
    std::array<char, 32768> buf{};
    std::size_t remaining = index->end - header_size;
    while (remaining) {
        const auto n = ::read(index->fd, buf.data(), std::min(remaining, buf.size()));
        if (n <= 0) return {};
        sha.update(buf.data(), n);
        remaining -= n;
    }
    sha.update(index->date + ":" + std::to_string(count));
    return sha.hex_digest() == digest ? index : nullptr;
}

std::shared_ptr<ProbeRegistry::Index> ProbeRegistry::download(
    HttpTransport& transport, const std::shared_ptr<Index>& previous) const {
    // Keep the new file next to the previous one so rename is always atomic.
    struct statvfs space{};
    if (statvfs(path_.parent_path().c_str(), &space) ||
        static_cast<std::uint64_t>(space.f_bavail) * space.f_frsize <
            max_bytes + 8U * 1024U * 1024U) return {};
    auto tmp = path_.string() + ".XXXXXX";
    const int fd = ::mkstemp(tmp.data());
    if (fd < 0) return {};
    struct Cleanup {
        std::string& path;
        ~Cleanup() { if (!path.empty()) ::unlink(path.c_str()); }
    } cleanup{tmp};
    const auto close_file = [](FILE* f) { std::fclose(f); };
    std::unique_ptr<FILE, decltype(close_file)> output(fdopen(fd, "wb"), close_file);
    if (!output) { ::close(fd); return {}; }
    if (fseek(output.get(), header_size, SEEK_SET)) return {};

    HttpTransportRequest request;
    request.url = feed;
    request.https_only = true;
    request.follow_redirects = false;
    request.timeout_ms = 120000;
    request.max_header_size = 16384;
    request.max_response_size = max_bytes;
    if (previous) request.headers.push_back("If-Modified-Since: " + previous->date);
    std::size_t count = 0, rejected = 0, received = 0, end = header_size;
    std::string last, line;
    Sha256 sha;
    request.body_sink = [&](const char* chunk, std::size_t size) {
        if (size > max_bytes - received) throw std::runtime_error("registry too large");
        received += size;
        for (std::size_t i = 0; i < size; ++i) {
            if (chunk[i] != '\n') {
                if (line.size() >= 1024) throw std::runtime_error("registry line too long");
                line.push_back(chunk[i]);
                continue;
            }
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!domain(line)) {
                ++rejected;
            } else {
                if (line <= last) throw std::runtime_error("unsorted registry");
                last = line;
                line.push_back('\n');
                if (fwrite(line.data(), 1, line.size(), output.get()) != line.size())
                    throw std::runtime_error("registry write failed");
                sha.update(line);
                end += line.size();
                ++count;
            }
            line.clear();
        }
    };
    const auto response = transport.perform(request);
    if (response.status_code == 304 && previous) return previous;
    const auto modified_at = response.headers.find("last-modified");
    const auto length = response.headers.find("content-length");
    if (response.status_code != 200 || modified_at == response.headers.end() ||
        length == response.headers.end() || length->second != std::to_string(received) ||
        !line.empty() || count < minimum_entries_ || rejected > count / 50 ||
        (previous && end < previous->end * 3 / 4)) return {};
    auto next = std::make_shared<Index>();
    next->end = end;
    next->date = modified_at->second;
    next->stamp = modified(next->date);
    if (!current(next->stamp, clock_()) ||
        (previous && previous->stamp > next->stamp)) return {};
    const auto entries = std::to_string(count);
    sha.update(next->date + ":" + entries);
    auto header = next->date + "\nKPBR1 " + entries + " " + sha.hex_digest() + "\n";
    header.resize(header_size, ' ');
    if (fseek(output.get(), 0, SEEK_SET) ||
        fwrite(header.data(), 1, header.size(), output.get()) != header.size() ||
        fflush(output.get()) || fsync(fd) || fclose(output.release())) return {};
    next->fd = ::open(tmp.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (next->fd < 0 || ::rename(tmp.c_str(), path_.c_str())) return {};
    tmp.clear();
    return next;
}

void ProbeRegistry::maintain(HttpTransport& transport) {
    std::shared_ptr<Index> snapshot;
    const auto now = clock_();
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if (busy_ || now < next_update_) return;
        busy_ = true;
        snapshot = active_;
    }
    bool ok = false;
    try {
        if (!snapshot) {
            snapshot = load();
            if (snapshot) {
                std::lock_guard<std::mutex> guard(mutex_);
                active_ = snapshot;
            }
        }
        // Avoid another download on daemon restart. Never re-date an old
        // snapshot simply because its server returned Not Modified.
        if (snapshot && current(snapshot->stamp, now) && now - snapshot->stamp < 24 * hour) {
            ok = true;
        } else {
            auto next = download(transport, snapshot);
            if (next) {
                snapshot = std::move(next);
                ok = current(snapshot->stamp, now);
            }
        }
    } catch (const std::exception&) {
        // The panel distinguishes a cached answer from no usable snapshot.
    }
    std::lock_guard<std::mutex> guard(mutex_);
    active_ = std::move(snapshot);
    failed_ = !ok;
    busy_ = false;
    next_update_ = ok && active_->stamp + 24 * hour > now
        ? active_->stamp + 24 * hour : now + (ok ? 24 : 1) * hour;
}

ProbeRegistry::Status ProbeRegistry::status() const {
    std::lock_guard<std::mutex> guard(mutex_);
    if (!active_) return {busy_ ? "updating" : "unavailable", 0};
    if (!current(active_->stamp, clock_())) return {"stale", active_->stamp};
    return {failed_ ? "cached" : "current", active_->stamp};
}

std::optional<bool> ProbeRegistry::lookup(const std::string& host) const {
    std::shared_ptr<Index> snapshot;
    {
        std::lock_guard<std::mutex> guard(mutex_);
        snapshot = active_;
    }
    if (!snapshot || !current(snapshot->stamp, clock_())) return std::nullopt;
    auto key = host;
    if (!key.empty() && key.back() == '.') key.pop_back();
    for (auto& c : key) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return domain(key) ? snapshot->find(key) : std::nullopt;
}

} // namespace keen_pbr3
