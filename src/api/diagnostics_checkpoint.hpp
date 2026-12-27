#pragma once

#include "config_history.hpp"
#include "traffic_day.hpp"
#include "../config/config_writer.hpp"
#include <chrono>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace keen_pbr3 {

// Optional diagnostics only. A damaged checkpoint must never prevent startup
// or restore routing/configuration state.
class DiagnosticsCheckpoint {
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t limit = 512 * 1024;
    const std::string path_;
    std::mutex guard_;
    Clock::time_point next_ = Clock::now() + std::chrono::minutes(30);
    std::string last_;
    bool closed_{};

public:
    explicit DiagnosticsCheckpoint(std::string path) : path_(std::move(path)) {}

    void load(TrafficDay& day, ConfigHistory& history) noexcept {
        try {
            std::string bytes;
            const int fd = ::open(path_.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if (fd < 0) return;
            struct Handle { int fd; ~Handle() { ::close(fd); } } handle{fd};
            struct stat st{};
            if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
                st.st_nlink != 1 || (st.st_mode & 0077) || st.st_size <= 0 ||
                static_cast<std::size_t>(st.st_size) > limit) return;
            bytes.resize(st.st_size);
            if (::read(fd, bytes.data(), bytes.size()) != st.st_size) return;
            const auto doc = nlohmann::json::parse(bytes, [](int depth, auto, auto&) {
                if (depth > 8) throw std::invalid_argument("checkpoint depth");
                return true;
            });
            if (doc.at("version") != 1 || !history.restore(doc.at("history"))) return;
            if (day.restore(doc.at("day"), std::time(nullptr))) last_ = std::move(bytes);
        } catch (...) {}
    }

    bool save(TrafficDay& day, const ConfigHistory& history, bool closing = false,
              Clock::time_point now = Clock::now()) noexcept {
        try {
            std::lock_guard lock(guard_);
            if (closed_ || (!closing && now < next_)) return false;
            closed_ = closing;
            next_ = now + std::chrono::minutes(30);
            const auto rows = history.snapshot();
            auto doc = nlohmann::json{{"version", 1}, {"history", rows},
                                      {"day", day.checkpoint(std::time(nullptr))}};
            auto bytes = doc.dump();
            if (bytes.size() > limit || bytes == last_) return false;
            AtomicFileWriteOptions options;
            options.create_parent_directories = true;
            options.created_directory_mode = 0700;
            options.file_mode = 0600;
            write_file_atomically(path_, bytes, options);
            last_ = std::move(bytes);
            return true;
        } catch (...) { return false; }
    }
};

} // namespace keen_pbr3
