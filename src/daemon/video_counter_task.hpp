#pragma once

#include "scheduler.hpp"
#include "../runtime/resource_budget.hpp"
#include "../util/blocking_executor.hpp"
#include "../util/nfqws_video_sampler.hpp"
#include "../util/keenflow_retry.hpp"
#include "../util/safe_exec.hpp"

#include <atomic>
#include <chrono>
#include <ctime>
#include <memory>
#include <sys/stat.h>
#include <utility>

namespace keen_pbr3 {

// Timers are owned by the daemon event loop. Never sleep on a worker, run a
// scan on the loop, or start a second scan while the first is still queued.
class VideoCounterTask : public std::enable_shared_from_this<VideoCounterTask> {
public:
    using Post = std::function<void(TaskCallback)>;
    using Priority = std::function<video_priority::Modes()>;
    VideoCounterTask(Scheduler& scheduler, BlockingExecutor& executor, Post post, Priority priority, TaskCallback repair)
        : scheduler_(scheduler), executor_(executor), post_(std::move(post)), priority_(std::move(priority)),
          repair_(std::move(repair)) {}

    void start() {
        scheduler_.schedule_repeating(std::chrono::seconds{1}, [self=shared_from_this()] {
            struct stat watch{};
            if (self->cleanup_.load() || (::lstat("/var/run/keen-pbr-nfqws/video-watch", &watch) == 0 &&
                S_ISREG(watch.st_mode) && std::time(nullptr) - watch.st_mtime <= 5))
                self->submit(false);
        }, "nfqws-video-sample");
    }

private:
    void submit(bool extra) noexcept {
        if (busy_.exchange(true)) return;
        try {
            const auto mode=priority_();
            if (executor_.try_post("nfqws-video-sample", [self=shared_from_this(),extra,mode] {
                bool recheck=false;
                const auto retry_exec=[](const video_priority::Args& cmd) {
                    return safe_exec_with_timeouts(cmd,true,
                        {std::chrono::milliseconds{150},std::chrono::milliseconds{50}},
                        {},SafeExecFailureLog::Suppressed);
                };
                if (self->cleanup_.load()) {
                    self->retry_.expire(std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count(),retry_exec);
                    self->cleanup_.store(self->retry_.pending());
                }
                const bool again = self->sampler_.collect(extra,mode,[&recheck](const video_priority::Args& args) {
                    return video_priority::grant_with_status([](const video_priority::Args& cmd) {
                        return safe_exec_with_timeouts(cmd,true,
                            {std::chrono::milliseconds{150},std::chrono::milliseconds{50}},
                            {},SafeExecFailureLog::Suppressed);
                    }, args, &recheck);
                }, [&recheck,mode] {
                    const auto rules=safe_exec_capture(
                        {"iptables","-t","mangle","-nvxL","POSTROUTING"},
                        true,16384,false,true,SafeExecFailureLog::Suppressed,
                        SafeExecTimeouts{std::chrono::milliseconds{100},std::chrono::milliseconds{50}});
                    if (video_priority::missing_downlink(rules,mode)) recheck=true;
                    return video_priority::RuleSnapshot{video_priority::marked_packets(rules),
                        video_priority::marked_packets(rules,video_priority::Pair::tcp_priority)};
                },[&](const video_priority::Point& p,std::int64_t ms) {
                    const auto client=std::getenv("KEEN_PBR_KEENFLOW_RETRY_CLIENT");
                    if (!client || !*client) return "retry_disabled";
                    const auto result=self->retry_.arm(p,ms,std::time(nullptr),client,retry_exec);
                    self->cleanup_.store(self->retry_.pending());
                    return result;
                });
                const auto sampled=self->sampler_.sampled_at();
                self->busy_.store(false);
                if (recheck) self->post_(self->repair_);
                if (!again) return;
                self->post_([self,sampled] {
                    try {
                        const auto now=std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now().time_since_epoch()).count();
                        const auto delay=VideoSampler::followup_delay(sampled,now);
                        if (delay<0) return;
                        self->scheduler_.schedule_oneshot(std::chrono::milliseconds{delay},
                            [self] { self->submit(true); }, "nfqws-video-progress");
                    } catch (...) {
                        // Supplementary measurement is optional.
                    }
                });
            })) return;
        } catch (...) {
            // A saturated executor must not break daemon maintenance.
        }
        busy_.store(false);
    }

    Scheduler& scheduler_;
    BlockingExecutor& executor_;
    Post post_;
    Priority priority_;
    TaskCallback repair_;
    std::atomic<bool> busy_{false};
    std::atomic<bool> cleanup_{false};
    video_priority::RetryWindow retry_;
    VideoSampler sampler_{resource_budget().lite};
};

} // namespace keen_pbr3
