#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>
#include <unistd.h>

namespace keen_pbr3 {

// Limit retention, not inputs. A large diagnostic list is still parsed and
// returned, but it does not evict the entire cache just to be used once.
struct ResourceBudget {
    bool lite;
    std::size_t parsed_list_bytes;
    std::size_t parsed_list_count;
    std::size_t resolver_chunk_bytes;

    constexpr bool retain(std::size_t bytes) const {
        return bytes <= parsed_list_bytes;
    }
    constexpr bool needs_eviction(std::size_t count, std::size_t held,
                                  std::size_t incoming) const {
        return count >= parsed_list_count || held > parsed_list_bytes ||
               incoming > parsed_list_bytes - held;
    }
};

inline constexpr ResourceBudget resource_budget_for(std::uint64_t total_kib,
                                                     std::string_view mode = {}) {
    const bool lite = mode == "lite" ||
        (mode != "normal" && total_kib != 0 && total_kib <= 128U * 1024U);
    return lite ? ResourceBudget{true, 1024U * 1024U, 4, 4096}
                : ResourceBudget{false, 8U * 1024U * 1024U, 16, 16384};
}

inline const ResourceBudget& resource_budget() {
    // Stable for the process lifetime, not a reaction to transient free RAM.
    static const auto budget = [] {
        std::uint64_t kib = 0;
#if defined(_SC_PHYS_PAGES) && defined(_SC_PAGESIZE)
        const long pages = ::sysconf(_SC_PHYS_PAGES);
        const long size = ::sysconf(_SC_PAGESIZE);
        if (pages > 0 && size > 0)
            kib = static_cast<std::uint64_t>(pages) * static_cast<unsigned long>(size) / 1024;
#endif
        const char* mode = std::getenv("KEEN_PBR_RESOURCE_PROFILE");
        return resource_budget_for(kib, mode ? mode : "");
    }();
    return budget;
}

} // namespace keen_pbr3
