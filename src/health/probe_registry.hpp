#pragma once

#include "../http/http_transport.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

namespace keen_pbr3 {

// A sorted, disk-backed snapshot, shared across passes. Only the fixed feed
// URL goes over the network. The manual registry API and its consent are
// deliberately not used here.
class ProbeRegistry {
public:
    using Clock = std::function<std::uint64_t()>;
    struct Status {
        std::string state;
        std::uint64_t source_ms{};
    };
    ProbeRegistry(std::filesystem::path cache_dir, Clock clock,
                  std::size_t minimum_entries = 1000000);
    // Run on a blocking worker, independently of rule application. Concurrent
    // queries pin the old descriptor until a complete replacement is ready.
    void maintain(HttpTransport& transport);
    Status status() const;
    std::optional<bool> lookup(const std::string& host) const;
private:
    struct Index;
    std::shared_ptr<Index> load() const;
    std::shared_ptr<Index> download(HttpTransport& transport,
                                    const std::shared_ptr<Index>& previous) const;
    const std::filesystem::path path_;
    const Clock clock_;
    const std::size_t minimum_entries_;
    mutable std::mutex mutex_;
    std::shared_ptr<Index> active_;
    std::uint64_t next_update_{};
    bool busy_{};
    bool failed_{};
};

} // namespace keen_pbr3
