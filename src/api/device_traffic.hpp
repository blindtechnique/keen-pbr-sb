#pragma once

#include <charconv>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <nlohmann/json.hpp>

namespace keen_pbr3::connection_detail {

// /proc has a separate "bytes=" after each original/reply tuple. A single
// counter or malformed tuple does not prove a zero in the other direction.
struct FlowBytes {
    std::uint64_t sent{}, received{};
    bool measured{false};
};

class ByteParser {
    unsigned tuple_{0};
    unsigned present_{0};
    bool invalid_{false};
    FlowBytes bytes_;
public:
    void token(std::string_view word) {
        if (word.substr(0, 4) == "src=") ++tuple_;
        if (word.substr(0, 6) != "bytes=") return;
        if (tuple_ < 1 || tuple_ > 2 || (present_ & tuple_)) {
            invalid_ = true;
            return;
        }
        auto& value = tuple_ == 1 ? bytes_.sent : bytes_.received;
        const auto end = word.data() + word.size();
        const auto result = std::from_chars(word.data() + 6, end, value);
        if (result.ec != std::errc{} || result.ptr != end) invalid_ = true;
        present_ |= tuple_;
    }

    FlowBytes finish() const {
        return !invalid_ && tuple_ == 2 && present_ == 3
            ? FlowBytes{bytes_.sent, bytes_.received, true} : FlowBytes{};
    }
};

// One point-in-time view. Never sum successive snapshots or include CLOSED
// history rows that are no longer in the kernel table.
template<class History>
nlohmann::json traffic_sources(const History& history) {
    struct Source {
        unsigned flows{};
        unsigned counted{};
        std::uint64_t sent{}, received{};
        bool overflow{};
    };
    std::map<std::string, Source> sources;
    for (const auto& pair : history) {
        const auto& row = pair.second;
        if (!row.observed_in_snapshot || row.source.empty()) continue;
        auto& src = sources[row.source];
        ++src.flows;
        if (!row.bytes.measured || src.overflow) continue;
        constexpr auto max = std::numeric_limits<std::uint64_t>::max();
        if (src.sent > max - row.bytes.sent || src.received > max - row.bytes.received) {
            src.overflow = true;
            continue;
        }
        src.sent += row.bytes.sent;
        src.received += row.bytes.received;
        ++src.counted;
    }
    auto result = nlohmann::json::array();
    for (const auto& [ip, data] : sources) {
        nlohmann::json item{{"source", ip}, {"flows", data.flows},
                            {"counted", data.overflow ? 0u : data.counted}};
        if (data.counted && !data.overflow) {
            item["tx_bytes"] = std::to_string(data.sent);
            item["rx_bytes"] = std::to_string(data.received);
        }
        result.push_back(std::move(item));
    }
    return result;
}
} // namespace keen_pbr3::connection_detail
