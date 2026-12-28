#pragma once

#include "../config/config_writer.hpp"
#include "../crypto/sha256.hpp"
#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace keen_pbr3::nfqws_edits {

// Keep a regular, restorable .conf. Preserve the 80-byte strategy ID limit.
// The digest covers the label too: a user's file called rev-* is not history.
inline std::string revision_id(std::string name, const std::string& content, std::time_t when) {
    const auto prefix = "rev-" + std::to_string(when) + "-";
    if (prefix.size() + name.size() + 17 > 80)
        name = name.substr(0, 80 - prefix.size() - 26) + "-" + Sha256::hex(name).substr(0, 8);
    const auto label = prefix + name;
    return label + "-" + Sha256::hex(label + '\n' + content).substr(0, 16);
}

inline bool revision(const std::string& id, const std::string& content) {
    if (id.rfind("rev-", 0) != 0 || id.size() < 25 || id[id.size() - 17] != '-') return false;
    const auto label = id.substr(0, id.size() - 17);
    return id.substr(id.size() - 16) == Sha256::hex(label + '\n' + content).substr(0, 16);
}

inline std::string rollback_name(const std::string& content) {
    return "before-edit-" + Sha256::hex(content).substr(0, 16);
}

inline bool snapshot(const std::string& id, const std::string& content) {
    return revision(id, content) ||
           (id.rfind("before-edit-", 0) == 0 && id == rollback_name(content));
}

// /proc field 22 disambiguates a recycled PID. The marker lives in tmpfs,
// independently of the web daemon. It holds no arguments or configuration.
inline std::string identity(pid_t pid) {
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string line, value;
    std::getline(stat, line);
    const auto end = line.rfind(')');
    if (end == std::string::npos) return {};
    std::istringstream fields(line.substr(end + 1));
    for (int i = 3; i <= 22; ++i) if (!(fields >> value)) return {};
    return std::to_string(pid) + ":" + value;
}

class Pending {
    std::mutex mutex_;
    const std::string path_;
    std::string marker_;
public:
    explicit Pending(std::string path) : path_(std::move(path)) {
        std::ifstream input(path_);
        std::getline(input, marker_);
    }
    void mark(const std::vector<pid_t>& processes) {
        std::lock_guard<std::mutex> lock(mutex_);
        marker_ = "-";
        for (auto pid : processes) {
            const auto key = identity(pid);
            if (!key.empty()) marker_ += " " + key + " ";
        }
        try {
            AtomicFileWriteOptions options;
            options.file_mode = 0600;
            write_file_atomically(path_, marker_, options);
        } catch (...) {
            // The configuration is already saved. Keep the in-memory marker.
        }
    }
    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        marker_.clear();
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }
    bool matches(const std::vector<pid_t>& processes) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (marker_.empty()) return false;
        if (processes.empty()) return true;
        for (auto pid : processes) {
            const auto key = identity(pid);
            if (!key.empty() && marker_.find(" " + key + " ") != std::string::npos) return true;
        }
        return false;
    }
};
} // namespace keen_pbr3::nfqws_edits
