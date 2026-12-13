#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace keen_pbr3 {

// One authenticated /api/config/save, never a global "last apply". Only
// fixed names and durations may reach the HTTP response. Stages are optional:
// an early rejection must not look like a fast successful firewall/DNS run.
enum class ApplyStage {
    admission, validation, snapshot, persist, journal_begin, journal_payload,
    journal_activate, generation, config_recheck, config_write, journal_files,
    runtime, inputs, list_cache, preapply,
    dns_plan, routes, firewall_lock, firewall_reuse, firewall_stage, firewall_commit,
    dns_check, dns_hook, finalize, journal_core, journal_commit, journal_cleanup,
    total, count
};

class ApplyTimings final {
public:
    using Clock = std::chrono::steady_clock;

    static std::shared_ptr<ApplyTimings> create() noexcept {
        try {
            return std::make_shared<ApplyTimings>();
        } catch (...) {
            return {};
        }
    }

    void add(ApplyStage stage, Clock::duration elapsed) noexcept {
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
            elapsed).count();
        auto& counter = stages_[static_cast<std::size_t>(stage)];
        counter.us.fetch_add(us, std::memory_order_relaxed);
        counter.seen.store(true, std::memory_order_release);
    }

    std::string server_timing() const {
        static constexpr const char* names[] = {
            "admission", "validation", "snapshot", "persist", "journal_begin",
            "journal_payload", "journal_activate", "generation", "config_recheck",
            "config_write", "journal_files",
            "runtime", "inputs",
            "list_cache", "preapply", "dns_plan", "routes", "firewall_lock", "firewall_reuse",
            "firewall_stage", "firewall_commit", "dns_check", "dns_hook", "finalize",
            "journal_core", "journal_commit", "journal_cleanup", "total"
        };
        static_assert(sizeof(names) / sizeof(*names) == stage_count);
        std::string result;
        for (std::size_t i = 0; i < stage_count; ++i) {
            if (!stages_[i].seen.load(std::memory_order_acquire)) continue;
            const auto us = stages_[i].us.load(std::memory_order_relaxed);
            if (!result.empty()) result += ", ";
            result += names[i];
            result += ";dur=";
            result += std::to_string(us / 1000);
            result += '.';
            result += std::to_string(1000 + us % 1000).substr(1);
        }
        return result;
    }

private:
    static constexpr auto stage_count = static_cast<std::size_t>(ApplyStage::count);
    struct Counter {
        std::atomic<std::int64_t> us{0};
        std::atomic<bool> seen{false};
    };
    std::array<Counter, stage_count> stages_{};
};

// A synchronous call chain borrows its scope. Async work must capture the
// shared handle explicitly; no pointers to requests, timers or responses.
class ApplyTimingScope final {
public:
    explicit ApplyTimingScope(std::shared_ptr<ApplyTimings> timing) noexcept
        : previous_(std::exchange(current(), std::move(timing))) {}
    ~ApplyTimingScope() { current() = std::move(previous_); }
    ApplyTimingScope(const ApplyTimingScope&) = delete;
    ApplyTimingScope& operator=(const ApplyTimingScope&) = delete;

    static std::shared_ptr<ApplyTimings>& current() noexcept {
        static thread_local std::shared_ptr<ApplyTimings> timing;
        return timing;
    }

private:
    std::shared_ptr<ApplyTimings> previous_;
};

class ApplyTimer final {
public:
    explicit ApplyTimer(ApplyStage stage,
                        const std::shared_ptr<ApplyTimings>& timing =
                            ApplyTimingScope::current()) noexcept
        : timing_(timing), stage_(stage) {
        if (timing_) start_ = ApplyTimings::Clock::now();
    }
    ApplyTimer(const ApplyTimer&) = delete;
    ApplyTimer& operator=(const ApplyTimer&) = delete;
    ~ApplyTimer() { finish(); }

    void finish() noexcept {
        if (timing_) {
            timing_->add(stage_, ApplyTimings::Clock::now() - start_);
            timing_.reset();
        }
    }

private:
    std::shared_ptr<ApplyTimings> timing_;
    ApplyStage stage_;
    ApplyTimings::Clock::time_point start_{};
};

} // namespace keen_pbr3
