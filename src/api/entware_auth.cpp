#include "entware_auth.hpp"

#include <memory>
#include <cstdlib>
#include <fcntl.h>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <sodium.h>
#if defined(KEEN_PBR_HAS_CRYPT_R)
#include <crypt.h>
#endif

namespace keen_pbr3 {
#if defined(KEEN_PBR_HAS_CRYPT_R)
namespace {
// Never consult the host passwd database, PAM or an external command. Only
// a single, unlocked local Entware root record can enable this method.
std::string shadow_hash() {
    const char* path = "/opt/etc/shadow";
#ifdef KEEN_PBR3_TESTING
    path = std::getenv("KEEN_PBR_TEST_ENTWARE_SHADOW");
    if (!path) return {};
#endif
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return {};
    struct File { int fd; ~File() { ::close(fd); } } file{fd};
    struct stat st{};
    if (::fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() ||
        (st.st_mode & (S_IWGRP | S_IRWXO)) || st.st_size <= 0 || st.st_size > 65536) return {};
    std::string records(static_cast<std::size_t>(st.st_size), '\0');
    struct Clear { std::string& data; ~Clear() { sodium_memzero(data.data(), data.size()); } } clear{records};
    if (::read(fd, records.data(), records.size()) != st.st_size ||
        records.find('\0') != std::string::npos) return {};
    std::string_view remaining(records), hash;
    while (!remaining.empty()) {
        auto end = remaining.find('\n');
        auto row = remaining.substr(0, end);
        remaining.remove_prefix(end == remaining.npos ? remaining.size() : end + 1);
        if (row.substr(0, 5) != "root:") continue;
        row.remove_prefix(5);
        auto sep = row.find(':');
        if (!hash.empty() || !sep || sep == row.npos || sep > 160) return {};
        hash = row.substr(0, sep);
    }
    // Standard SHA-crypt settings only. Do not silently downgrade to DES
    // or allow arbitrary work factors from a malformed record.
    if (hash.substr(0, 3) != "$5$" && hash.substr(0, 3) != "$6$") return {};
    if (hash.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./$") != hash.npos)
        return {};
    const auto salt_end = hash.find('$', 3);
    if (salt_end == hash.npos || salt_end < 4 || salt_end > 19 ||
        hash.size() - salt_end - 1 != (hash[1] == '6' ? 86u : 43u)) return {};
    return std::string(hash);
}
} // namespace

bool entware_login_available() {
    auto hash = shadow_hash();
    if (hash.empty()) return false;
    sodium_memzero(hash.data(), hash.size());
    return true;
}

bool verify_entware_password(const std::string& password) {
    if (password.empty() || password.size() > 256 || password.find('\0') != password.npos ||
        password == "keenetic") return false;
    auto hash = shadow_hash();
    if (hash.empty()) return false;
    // Some libc versions use more than 128 KiB for crypt_data. Keep that
    // off the HTTP worker's limited stack on embedded devices.
    auto state = std::make_unique<crypt_data>();
    const auto* actual = ::crypt_r(password.c_str(), hash.c_str(), state.get());
    const bool ok = actual && std::string_view(actual).size() == hash.size() &&
              sodium_memcmp(actual, hash.data(), hash.size()) == 0;
    sodium_memzero(state.get(), sizeof(*state));
    sodium_memzero(hash.data(), hash.size());
    return ok;
}
#else
bool entware_login_available() { return false; }
bool verify_entware_password(const std::string&) { return false; }
#endif
} // namespace keen_pbr3
