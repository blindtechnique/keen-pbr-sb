#include "nfqws_strategy_assets.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace keen_pbr3 {
namespace {

namespace fs = std::filesystem;
constexpr std::size_t kMaxManifestBytes = 64U * 1024U;
constexpr std::size_t kMaxAssetBytes = 2U * 1024U * 1024U;
constexpr std::size_t kMaxAssets = 64U;

std::string trim(std::string value) {
    const auto first = std::find_if_not(
        value.begin(), value.end(), [](unsigned char ch) { return std::isspace(ch); });
    const auto last = std::find_if_not(
        value.rbegin(), value.rend(), [](unsigned char ch) { return std::isspace(ch); }).base();
    if (first >= last) return {};
    return {first, last};
}

bool valid_asset_name(const std::string& name) {
    if (name.empty() || name.size() > 128 || fs::path(name).filename() != fs::path(name) ||
        fs::path(name).extension() != ".bin") {
        return false;
    }
    return std::all_of(name.begin(), name.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '_' || ch == '-' || ch == '.';
    });
}

std::vector<std::string> read_manifest(const fs::path& path) {
    std::error_code ec;
    if (!fs::exists(path, ec)) return {};
    if (ec || fs::is_symlink(fs::symlink_status(path, ec)) ||
        !fs::is_regular_file(path, ec) || fs::file_size(path, ec) > kMaxManifestBytes) {
        throw std::runtime_error("invalid nfqws strategy asset manifest");
    }

    std::ifstream input(path);
    if (!input) throw std::runtime_error("cannot read nfqws strategy asset manifest");

    std::vector<std::string> result;
    std::set<std::string> unique;
    std::string line;
    while (std::getline(input, line)) {
        line = trim(std::move(line));
        if (line.empty() || line.front() == '#') continue;
        if (!valid_asset_name(line)) {
            throw std::runtime_error("invalid nfqws strategy asset name: " + line);
        }
        if (unique.insert(line).second) result.push_back(line);
        if (result.size() > kMaxAssets) {
            throw std::runtime_error("too many nfqws strategy assets");
        }
    }
    return result;
}

void require_regular_file(const fs::path& path, const char* kind) {
    std::error_code ec;
    const auto status = fs::symlink_status(path, ec);
    if (ec || fs::is_symlink(status) || !fs::is_regular_file(status)) {
        throw std::runtime_error(std::string("invalid nfqws strategy ") + kind +
                                 ": " + path.filename().string());
    }
}

void write_all(int fd, const char* data, std::size_t size) {
    while (size > 0) {
        const auto written = ::write(fd, data, size);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {
            throw std::runtime_error(
                std::string("cannot write nfqws strategy asset: ") + std::strerror(errno));
        }
        data += written;
        size -= static_cast<std::size_t>(written);
    }
}

bool target_is_safe_regular_file(const fs::path& path) {
    std::error_code ec;
    const auto status = fs::symlink_status(path, ec);
    return !ec && !fs::is_symlink(status) && fs::is_regular_file(status);
}

bool install_missing_asset(const fs::path& source, const fs::path& target) {
    if (fs::exists(fs::symlink_status(target))) {
        if (!target_is_safe_regular_file(target)) {
            throw std::runtime_error(
                "nfqws strategy asset target is not a regular file: " +
                target.filename().string());
        }
        return false;
    }

    std::ifstream input(source, std::ios::binary);
    if (!input) {
        throw std::runtime_error("cannot read nfqws strategy asset: " +
                                 source.filename().string());
    }

    auto pattern = (target.parent_path() /
                    (".keen-pbr-sb-" + target.filename().string() + ".XXXXXX")).string();
    std::vector<char> temporary(pattern.begin(), pattern.end());
    temporary.push_back('\0');
    int fd = ::mkstemp(temporary.data());
    if (fd < 0) {
        throw std::runtime_error(
            std::string("cannot create temporary nfqws strategy asset: ") +
            std::strerror(errno));
    }
    const fs::path temporary_path(temporary.data());

    try {
        std::array<char, 16U * 1024U> buffer{};
        while (input) {
            input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            const auto count = input.gcount();
            if (count > 0) {
                write_all(fd, buffer.data(), static_cast<std::size_t>(count));
            }
        }
        if (!input.eof()) throw std::runtime_error("cannot read nfqws strategy asset");
        if (::fchmod(fd, 0644) != 0 || ::fsync(fd) != 0) {
            throw std::runtime_error(
                std::string("cannot sync nfqws strategy asset: ") + std::strerror(errno));
        }
        if (::close(fd) != 0) {
            fd = -1;
            throw std::runtime_error(
                std::string("cannot close nfqws strategy asset: ") + std::strerror(errno));
        }
        fd = -1;

        if (::link(temporary_path.c_str(), target.c_str()) != 0) {
            const int error = errno;
            ::unlink(temporary_path.c_str());
            if (error == EEXIST && target_is_safe_regular_file(target)) return false;
            throw std::runtime_error(
                std::string("cannot install nfqws strategy asset: ") +
                std::strerror(error));
        }
        ::unlink(temporary_path.c_str());

        const int directory_fd =
            ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directory_fd >= 0) {
            (void)::fsync(directory_fd);
            ::close(directory_fd);
        }
        return true;
    } catch (...) {
        if (fd >= 0) (void)::close(fd);
        (void)::unlink(temporary_path.c_str());
        throw;
    }
}

} // namespace

static std::vector<NfqwsStrategyAssetVerificationPath>
inspect_names(
    const std::vector<std::string>& names,
    const fs::path& source_directory,
    const fs::path& destination_directory) {
    std::vector<NfqwsStrategyAssetVerificationPath> result;
    result.reserve(names.size());
    for (const auto& name : names) {
        const auto source = source_directory / name;
        const auto destination = destination_directory / name;
        require_regular_file(source, "asset");
        std::error_code ec;
        const auto size = fs::file_size(source, ec);
        if (ec || size > kMaxAssetBytes) {
            throw std::runtime_error(
                "nfqws strategy asset is too large: " + name);
        }

        fs::path verification = source;
        const auto destination_status = fs::symlink_status(destination, ec);
        if (!ec && fs::exists(destination_status)) {
            if (fs::is_symlink(destination_status) ||
                !fs::is_regular_file(destination_status)) {
                throw std::runtime_error(
                    "nfqws strategy asset target is not a regular file: " +
                    name);
            }
            verification = destination;
        } else if (ec && ec != std::errc::no_such_file_or_directory) {
            throw std::runtime_error(
                "cannot inspect nfqws strategy asset target: " + name);
        }
        result.push_back(
            {name, source, destination, std::move(verification)});
    }
    return result;
}

static NfqwsStrategyAssetSync sync_names(
    const std::vector<std::string>& names,
    const fs::path& source_directory,
    const fs::path& destination_directory) {
    NfqwsStrategyAssetSync result;
    if (names.empty()) return result;

    std::error_code ec;
    const auto destination_status = fs::symlink_status(destination_directory, ec);
    if (!ec && fs::exists(destination_status) &&
        (fs::is_symlink(destination_status) || !fs::is_directory(destination_status))) {
        throw std::runtime_error("nfqws strategy blob directory is unsafe");
    }
    ec.clear();
    fs::create_directories(destination_directory, ec);
    if (ec || ::chmod(destination_directory.c_str(), 0755) != 0) {
        throw std::runtime_error("cannot create nfqws strategy blob directory");
    }

    for (const auto& name : names) {
        const auto source = source_directory / name;
        require_regular_file(source, "asset");
        ec.clear();
        const auto size = fs::file_size(source, ec);
        if (ec || size > kMaxAssetBytes) {
            throw std::runtime_error("nfqws strategy asset is too large: " + name);
        }
        if (install_missing_asset(source, destination_directory / name)) {
            result.installed.push_back(name);
        } else {
            result.preserved.push_back(name);
        }
    }
    return result;
}

std::vector<NfqwsStrategyAssetVerificationPath> inspect_nfqws_strategy_assets(
    const fs::path& manifest, const fs::path& source, const fs::path& dest) {
    return inspect_names(read_manifest(manifest), source, dest);
}

NfqwsStrategyAssetSync sync_nfqws_strategy_assets(
    const fs::path& manifest, const fs::path& source, const fs::path& dest) {
    return sync_names(read_manifest(manifest), source, dest);
}

std::vector<std::string> available_nfqws_blobs(
    const fs::path& packaged, const fs::path& live) {
    std::error_code ec;
    const auto live_status = fs::symlink_status(live, ec);
    if ((ec && ec != std::errc::no_such_file_or_directory) ||
        (fs::exists(live_status) && !fs::is_directory(live_status))) return {};

    std::set<std::string> names;
    for (const auto& directory : {live, packaged}) {
        if (!fs::is_directory(fs::symlink_status(directory, ec))) continue;
        for (fs::directory_iterator it(directory, ec), end; !ec && it != end; it.increment(ec)) {
            const auto name = it->path().filename().string();
            if (!valid_asset_name(name) || name.front() == '.') continue;
            std::error_code error;
            if (directory != live) {
                const auto override_status = fs::symlink_status(live / name, error);
                if (fs::exists(override_status) ||
                    (error && error != std::errc::no_such_file_or_directory)) continue;
            }
            if (!fs::is_regular_file(it->symlink_status(error))) continue;
            const auto size = it->file_size(error);
            if (!error && size > 0 && size <= kMaxAssetBytes) names.insert(name);
            if (names.size() >= 512) break;
        }
    }
    return {names.begin(), names.end()};
}

static std::vector<std::string> referenced_blobs(const std::string& text,
                                                const fs::path& source,
                                                const fs::path& dest) {
    std::vector<std::string> names;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(source, ec)) {
        const auto name = entry.path().filename().string();
        if (entry.path().extension() != ".bin" || !valid_asset_name(name)) continue;
        const auto needle = ":@" + (dest / name).string();
        const auto at = text.find(needle);
        if (at == std::string::npos) continue;
        const auto end = at + needle.size();
        if (end == text.size() || std::string(" \t\r\n\"'").find(text[end]) != std::string::npos)
            names.push_back(name);
    }
    return names;
}

std::vector<NfqwsStrategyAssetVerificationPath> inspect_mixed_nfqws_assets(
    const std::string& text, const fs::path& source, const fs::path& dest) {
    return inspect_names(referenced_blobs(text,source,dest),source,dest);
}
NfqwsStrategyAssetSync sync_mixed_nfqws_assets(
    const std::string& text, const fs::path& source, const fs::path& dest) {
    return sync_names(referenced_blobs(text,source,dest),source,dest);
}

} // namespace keen_pbr3
