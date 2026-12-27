#pragma once

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>

namespace keen_pbr3 {

// ISO weekdays, fixed offset. Do not rely on the timezone files of Entware.
struct RouteWindow {
    unsigned days;
    int start;
    int end;
    int offset;

    static std::optional<RouteWindow> parse(std::string_view spec) noexcept {
        const auto split = spec.find('@');
        if (split < 1 || split > 7 || spec.size() != split + 18) return std::nullopt;
        unsigned days = 0;
        for (char day : spec.substr(0, split)) {
            if (day < '1' || day > '7') return std::nullopt;
            const auto bit = 1U << (day - '1');
            if (days & bit) return std::nullopt;
            days |= bit;
        }
        const auto times = spec.substr(split + 1);
        auto pair = [&](int pos) {
            const int a = times[pos] - '0', b = times[pos+1] - '0';
            return (a < 0 || a > 9 || b < 0 || b > 9) ? -1 : a * 10 + b;
        };
        auto minutes = [&](int pos) {
            const int h = pair(pos), m = pair(pos+3);
            return times[pos+2] != ':' || h < 0 || h >= 24 || m < 0 || m >= 60
                ? -1 : h * 60 + m;
        };
        const int from = minutes(0), to = minutes(6), zone = minutes(12);
        if (times[5] != '-' || (times[11] != '+' && times[11] != '-') ||
            from < 0 || to < 0 || from == to || zone < 0 ||
            zone > (times[11] == '-' ? 720 : 840)) return std::nullopt;
        return RouteWindow{days, from, to, times[11] == '-' ? -zone : zone};
    }

    bool contains(std::int64_t unix_seconds) const noexcept {
        constexpr int day = 1440, week = day * 7;
        // Unix epoch started on Thursday, three days after Monday.
        const auto local = (unix_seconds / 60 % week + 3 * day + offset + week) % week;
        int weekday = static_cast<int>(local / day);
        const int minute = static_cast<int>(local % day);
        if (start < end) {
            if (minute < start || minute >= end) return false;
        } else if (minute < end) {
            weekday = (weekday + 6) % 7;
        } else if (minute < start) {
            return false;
        }
        return (days & (1U << weekday)) != 0;
    }
};

inline bool in_route_window(const std::optional<std::string>& spec,
                            std::time_t now = std::time(nullptr)) noexcept {
    if (!spec) return true;
    const auto window = RouteWindow::parse(*spec);
    return window && window->contains(now);
}

} // namespace keen_pbr3
