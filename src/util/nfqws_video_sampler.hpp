#pragma once

#include "nfqws_video_live.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace keen_pbr3 {

// Only opaque IDs and counters are published. Live priority tuples stay
// private to the sampler and come from the same uniquely matched rows.
struct VideoSamples {
    // Nonzero only for an eligible live QUIC watch, never an address.
    struct Counters { std::uint64_t tx, rx, video_upload{}; };
    std::string generation;
    std::map<std::string, Counters> continued;
    video_priority::Points eligible{};
    video_priority::Points openings{};
    // Opaque IDs only. Absent is different from duplicate or malformed:
    // only a previously seen, now absent live UDP row warrants a re-read.
    std::vector<std::string> missing_live{};
    bool ambiguous{};
    bool recovers(const VideoSamples& first, const VideoSamples& prior) const;
};

class VideoSampler {
public:
    explicit VideoSampler(bool lite = false) : lite_(lite) {}
    // Called serially by the blocking executor. A supplemental measurement
    // never replaces a regular snapshot and never triggers another one.
    using PriorityWriter = std::function<bool(const video_priority::Args&)>;
    bool collect(bool supplemental, video_priority::Modes modes={},
                 PriorityWriter writer=nullptr, video_priority::Live::ReadMarks read_marks=nullptr,
                 const video_priority::Live::Retry& retry=nullptr) noexcept;
    bool observe(VideoSamples current, std::int64_t ms, std::int64_t cost_ms,
                 std::string& publication);
    // Same primary snapshot plus validated midpoint rows, or no publication.
    std::string supplement(const VideoSamples& current, std::int64_t ms);
    bool due(std::int64_t ms) const noexcept;
    bool retry_missing(const VideoSamples& first, std::int64_t ms, std::int64_t cost_ms);
    std::int64_t sampled_at() const noexcept { return sampled_; }
    // The timer is relative to the counter read, not completion of the
    // firewall writes. A zero delay disarms timerfd, so use 1 ms when late.
    static int followup_delay(std::int64_t sampled, std::int64_t now) noexcept {
        const auto age=now-sampled;
        if (age<0 || age>=750) return -1;
        return age>=500 ? 1 : static_cast<int>(500-age);
    }

private:
    bool lite_;
    video_priority::Live live_;
    VideoSamples previous_;
    std::string baseline_;
    std::int64_t sampled_{}, last_extra_{}, last_retry_{}, extra_stamp_{};
    std::map<std::string, std::uint64_t> waiting_;
    std::map<std::string, VideoSamples::Counters> midpoint_;
};

} // namespace keen_pbr3
