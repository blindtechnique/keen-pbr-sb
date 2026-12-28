#pragma once

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <future>
#include <memory>
#include <mutex>
#include <sys/stat.h>
#include <optional>
#include <string>
#include <string_view>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace keen_pbr3 {

enum class UpdateObservation { maintenance_busy, package_progress };

// Call only after checking owner PID and start tick. All maintenance leases
// exclude a concurrent installation. Only the package scripts own progress.
// v2 uses operation.pid.nonce.time; older locks need process evidence.
inline bool matches_update_observation(UpdateObservation observation,
                                       std::string_view token, bool package_process) {
    if (observation == UpdateObservation::maintenance_busy) return true;
    const auto separator = token.find('.');
    if (separator != std::string_view::npos &&
        token.substr(0, separator) == "legacy-update") return true;
    return package_process;
}

// The package transaction stops this daemon. Run in a separate session, never
// inherit the panel's sockets/locks or an old installer's lease environment.
// Only the helper itself publishes readiness and owns recovery after startup.
class PackageProcess {
public:
    using Duration = std::chrono::milliseconds;
    enum class Start { ready, failed, unconfirmed, busy };

    explicit PackageProcess(std::string report_path = {})
        : report_path_(std::move(report_path)) {}

    bool active() const noexcept { return owner_->pid.load() != 0; }

    // Helpers publish each report by rename. Only disown the exact old file
    // left behind by a failed request, never a later CLI or recovery report.
    bool failed_without_report() const {
        std::lock_guard lock(owner_->guard);
        if (active() || !owner_->failed) return false;
        const auto now = revision(report_path_);
        return now.has_value() == owner_->previous.has_value() &&
               (!now || (now->st_dev == owner_->previous->st_dev &&
                         now->st_ino == owner_->previous->st_ino &&
                         now->st_mtim.tv_sec == owner_->previous->st_mtim.tv_sec &&
                         now->st_mtim.tv_nsec == owner_->previous->st_mtim.tv_nsec));
    }

    template<class Ready>
    Start launch(std::vector<std::string> args, std::optional<std::string> outbound,
                 Ready ready, Duration timeout = std::chrono::seconds(5)) {
        if (!valid(args, outbound)) return Start::failed;
        std::promise<pid_t> started;
        auto pid_result = started.get_future();
        pid_t idle = 0;
        if (!owner_->pid.compare_exchange_strong(idle, -1)) return Start::busy;
        {
            std::lock_guard lock(owner_->guard);
            owner_->failed = false;
            owner_->previous = revision(report_path_);
        }
        // Reserve the reaper before forking. No thread borrows request or
        // server state; stopping the daemon must not cancel an opkg install.
        try {
            std::thread([owner = owner_, args = std::move(args),
                         outbound = std::move(outbound), result = std::move(started)]() mutable {
                pid_t child = -1;
                try {
                    child = spawn(args, outbound);
                } catch (...) {
                    // Allocation failed before fork.
                }
                owner->pid.store(child > 0 ? child : 0);
                result.set_value(child);
                if (child <= 0) return;
                int status = 0;
                pid_t reaped;
                do {
                    reaped = ::waitpid(child, &status, 0);
                } while (reaped < 0 && errno == EINTR);
                {
                    std::lock_guard lock(owner->guard);
                    owner->failed = reaped != child || !WIFEXITED(status) ||
                                    WEXITSTATUS(status) != 0;
                }
                owner->pid.store(0);
            }).detach();
        } catch (const std::system_error&) {
            owner_->pid.store(0);
            return Start::failed;
        }
        const pid_t child = pid_result.get();
        if (child <= 0) return Start::failed;
        const auto until = std::chrono::steady_clock::now() + timeout;
        while (owner_->pid.load() == child) {
            if (ready(child) && owner_->pid.load() == child) return Start::ready;
            // Do not kill or let the caller start a second transaction if
            // storage is slow and publication of the lock has not finished.
            if (std::chrono::steady_clock::now() >= until) return Start::unconfirmed;
            std::this_thread::sleep_for(Duration(25));
        }
        return Start::failed;
    }

private:
    struct Owner {
        std::atomic<pid_t> pid{0};
        std::mutex guard;
        bool failed{false};
        std::optional<struct stat> previous;
    };
    static std::optional<struct stat> revision(const std::string& path) {
        struct stat info{};
        if (path.empty() || ::stat(path.c_str(), &info) != 0) return std::nullopt;
        return info;
    }
    std::string report_path_;
    std::shared_ptr<Owner> owner_ = std::make_shared<Owner>();

    static bool valid(const std::vector<std::string>& args,
                      const std::optional<std::string>& outbound) {
        if (args.empty() || args.front().empty() || args.front()[0] != '/') return false;
        for (const auto& arg : args)
            if (arg.find('\0') != std::string::npos) return false;
        return !outbound || outbound->find('\0') == std::string::npos;
    }

    static pid_t spawn(const std::vector<std::string>& args,
                       const std::optional<std::string>& outbound) {
        std::vector<char*> argv;
        for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        char path[] = "PATH=/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin";
        char home[] = "HOME=/opt/root";
        std::string route;
        if (outbound) route = "KEEN_PBR_UPDATE_OUTBOUND=" + *outbound;
        char* env[] = {path, home, outbound ? route.data() : nullptr, nullptr};
        auto* const command = argv.data();
        const long limit = ::sysconf(_SC_OPEN_MAX);
        if (limit < 0) return -1;

        const auto pid = ::fork();
        if (pid != 0) return pid;
        sigset_t empty;
        ::sigemptyset(&empty);
        if (::setsid() < 0 || ::sigprocmask(SIG_SETMASK, &empty, nullptr) != 0 ||
            ::chdir("/") != 0) ::_exit(126);
        const int sink = ::open("/dev/null", O_RDWR);
        if (sink < 0) ::_exit(126);
        for (int fd = 0; fd < 3; ++fd)
            if (::dup2(sink, fd) < 0) ::_exit(126);
#ifdef SYS_close_range
        if (::syscall(SYS_close_range, 3U, ~0U, 0U) != 0)
#endif
        {
            for (long fd = 3; fd < limit; ++fd) ::close(static_cast<int>(fd));
        }
        ::execve(command[0], command, env);
        ::_exit(127);
    }
};

} // namespace keen_pbr3
