#include "probe_ip_registry.hpp"
#include "probe_ip.hpp"
#include "../config/config_writer.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <utility>

namespace keen_pbr3 {
namespace {
constexpr auto url = "https://raw.githubusercontent.com/blindtechnique/keen-pbr-sb/probe-ip-data/exact-v1.bin";
constexpr std::size_t header = 32, signature = 64, limit = 65536;
constexpr std::uint64_t hour = 3600000, day = 24 * hour;

std::uint64_t number(const std::string& bytes, std::size_t start, unsigned width = 4) {
    std::uint64_t result = 0;
    for (unsigned i = 0; i < width; ++i)
        result = (result << 8) | static_cast<unsigned char>(bytes[start + i]);
    return result;
}

std::string read_cache(const std::filesystem::path& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return {};
    struct Guard { int fd; ~Guard() { ::close(fd); } } guard{fd};
    struct stat st{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > static_cast<off_t>(limit)) return {};
    std::string bytes(static_cast<std::size_t>(st.st_size), '\0');
    if (::read(fd, bytes.data(), bytes.size()) != st.st_size) return {};
    return bytes;
}
} // namespace

struct ProbeIpRegistry::Index {
    std::string data;
    std::uint64_t stamp;
    std::size_t v4, v6;
    bool current(std::uint64_t now) const { return stamp <= now && now - stamp < day; }
};

std::string ProbeIpRegistry::pinned_key() {
#ifdef KEEN_PBR_PROBE_IP_PUBLIC_KEY
    // The IPK verifier checks this exact field in the stripped daemon, not
    // an unrelated key in a manifest or in another executable.
    static constexpr char pin[] = "KPBRIP01-KEY:" KEEN_PBR_PROBE_IP_PUBLIC_KEY;
    return pin + sizeof("KPBRIP01-KEY:") - 1;
#else
    return {};
#endif
}

ProbeIpRegistry::ProbeIpRegistry(std::filesystem::path cache, Clock clock, std::string key)
    : path_(std::move(cache) / "probe-ip-v1.bin"), clock_(std::move(clock)),
      key_(std::move(key)) {}

bool ProbeIpRegistry::enabled() const {
    return key_.size() == 64 && key_.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::shared_ptr<const ProbeIpRegistry::Index> ProbeIpRegistry::verify(
        std::string bytes, std::uint64_t now) const {
    // Network byte order: magic, source seconds, v4/v6 counts, IPv4 union,
    // Usher II count, sorted packed v4 then v6, detached Ed25519 signature.
    if (!enabled() || bytes.size() < header + signature || bytes.size() > limit ||
        bytes.compare(0, 8, "KPBRIP01") != 0) return {};
    std::array<unsigned char, 32> raw{};
    const auto hex = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (std::size_t i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<unsigned char>(16 * hex(key_[2*i]) + hex(key_[2*i+1]));
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, raw.data(), raw.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    const auto* start = reinterpret_cast<const unsigned char*>(bytes.data());
    const auto length = bytes.size() - signature;
    if (!key || !ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestVerify(ctx.get(), start + length, signature, start, length) != 1) return {};

    const auto stamp = number(bytes, 8, 8), v4 = number(bytes, 16), v6 = number(bytes, 20);
    const auto total = number(bytes, 24), check = number(bytes, 28);
    // Keep length arithmetic 64-bit even on MIPS.
    if (!stamp || stamp > now / 1000 || v4 < 1000 || v4 > total ||
        header + v4 * 4 + v6 * 16 != length ||
        std::max(total, check) - std::min(total, check) > std::min<std::uint64_t>(64, check / 1000))
        return {};
    const auto sorted = [&](std::size_t base, std::size_t count, std::size_t width) {
        for (std::size_t i = 1; i < count; ++i) {
            const auto* current = start + base + i * width;
            if (std::memcmp(current - width, current, width) >= 0) return false;
        }
        return true;
    };
    if (!sorted(header, v4, 4) || !sorted(header + v4 * 4, v6, 16)) return {};
    return std::make_shared<Index>(Index{std::move(bytes), stamp * 1000,
        static_cast<std::size_t>(v4), static_cast<std::size_t>(v6)});
}

bool ProbeIpRegistry::confirms(const std::string& ip, std::uint64_t now) const {
    if (!public_probe_ip(ip)) return false;
    std::lock_guard<std::mutex> guard(mutex_);
    if (!active_ || !active_->current(now)) return false;
    const bool v6 = ip.find(':') != std::string::npos;
    std::array<unsigned char, 16> key{};
    if (inet_pton(v6 ? AF_INET6 : AF_INET, ip.c_str(), key.data()) != 1) return false;
    const auto* base = active_->data.data() + header + (v6 ? 4 * active_->v4 : 0);
    const auto width = v6 ? 16U : 4U;
    std::size_t lo = 0, hi = v6 ? active_->v6 : active_->v4;
    while (lo < hi) {
        const auto mid = (hi + lo) / 2;
        const int cmp = std::memcmp(base + mid * width, key.data(), width);
        if (!cmp) return true;
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    return false;
}

bool ProbeIpRegistry::maintain(HttpTransport& transport) {
    if (!enabled()) return true;
    const auto now = clock_();
    std::shared_ptr<const Index> index;
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if (busy_ || (now < next_update_ && next_update_ - now <= day)) return true;
        busy_ = true;
        index = active_;
    }
    bool ok = false;
    try {
        if (!index) {
            index = verify(read_cache(path_), now);
            if (index) {
                std::lock_guard<std::mutex> guard(mutex_);
                active_ = index;
            }
        }
        // Never block a probe on network I/O, nor extend validity on retries.
        if (index && index->current(now) && now - index->stamp < 22 * hour) {
            ok = true;
        } else {
            HttpTransportRequest request;
            request.url = url;
            request.https_only = true;
            request.follow_redirects = false;
            request.timeout_ms = 20000;
            request.max_header_size = 16384;
            request.max_response_size = limit;
            auto response = transport.perform(request);
            if (response.status_code == 200) {
                auto next = verify(std::move(response.body), clock_());
                if (next && next->current(clock_())) {
                    if (!index || next->stamp > index->stamp) {
                        AtomicFileWriteOptions options;
                        options.create_parent_directories = true;
                        options.file_mode = 0600;
                        write_file_atomically(path_.string(), next->data, options);
                        index = std::move(next);
                        ok = true;
                    } else {
                        ok = next->data == index->data;
                    }
                }
            }
        }
    } catch (const std::exception&) {
        // A transfer or publication error leaves the previous signed copy intact.
    }
    std::lock_guard<std::mutex> guard(mutex_);
    active_ = std::move(index);
    busy_ = false;
    next_update_ = ok && active_->stamp + 22 * hour > now
        ? active_->stamp + 22 * hour : now + hour / 4;
    return ok;
}

} // namespace keen_pbr3
