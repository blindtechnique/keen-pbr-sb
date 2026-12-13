#pragma once

#include "../crypto/sha256.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <map>
#include <optional>
#include <string>

namespace keen_pbr3 {

// Only small local text lists are eligible for a rules-only change. Record
// content and path identity, including ctime so an edit followed by a revert
// cannot silently validate an intermediate generation.
struct LocalListIdentity {
    std::string path;
    std::string digest;
    struct stat identity{};

    static bool equal_stat(const struct stat& a, const struct stat& b) {
        return a.st_dev == b.st_dev && a.st_ino == b.st_ino &&
            a.st_size == b.st_size && a.st_mtim.tv_sec == b.st_mtim.tv_sec &&
            a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
            a.st_ctim.tv_sec == b.st_ctim.tv_sec &&
            a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
    }

    bool unchanged() const {
        struct stat st{};
        return ::lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
            equal_stat(identity, st);
    }

    static std::optional<LocalListIdentity> read(const std::string& path, std::size_t limit) {
        struct Handle {
            int fd;
            ~Handle() { if (fd >= 0) ::close(fd); }
        } file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
        LocalListIdentity result;
        result.path = path;
        auto& st = result.identity;
        if (file.fd < 0 || fstat(file.fd, &st) || !S_ISREG(st.st_mode) ||
            st.st_size < 0 || static_cast<std::uintmax_t>(st.st_size) > limit)
            return std::nullopt;
        Sha256 hash;
        std::array<char, 8192> block{};
        std::size_t bytes{};
        while (true) {
            const auto n = ::read(file.fd, block.data(), block.size());
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) return std::nullopt;
            if (n == 0) break;
            bytes += static_cast<std::size_t>(n);
            if (bytes > limit) return std::nullopt;
            hash.update(block.data(), n);
        }
        if (bytes != static_cast<std::size_t>(st.st_size) || !result.unchanged())
            return std::nullopt;
        result.digest = hash.hex_digest();
        return result;
    }
};

} // namespace keen_pbr3
