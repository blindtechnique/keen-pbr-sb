#pragma once

#include "../http/http_transport.hpp"

#include <filesystem>
#include <mutex>

namespace keen_pbr3 {

// A separate cache for signed exact addresses. No domain evidence, per-host
// network queries or routing side effects belong to this class.
class ProbeIpRegistry {
public:
    using Clock = std::function<std::uint64_t()>;
    static std::string pinned_key();
    ProbeIpRegistry(std::filesystem::path cache_dir, Clock clock,
                    std::string public_hex = pinned_key());
    bool enabled() const;
    bool confirms(const std::string& ip, std::uint64_t now_ms) const;
    // Blocking worker only. Returns false only on a failed refresh, not on
    // suppressed attempts, so callers can log once per retry interval.
    bool maintain(HttpTransport& transport);

private:
    struct Index;
    std::shared_ptr<const Index> verify(std::string bytes, std::uint64_t now) const;
    const std::filesystem::path path_;
    const Clock clock_;
    const std::string key_;
    mutable std::mutex mutex_;
    std::shared_ptr<const Index> active_;
    std::uint64_t next_update_{};
    bool busy_{};
};

} // namespace keen_pbr3
