#include "../src/util/nfqws_strategy_assets.hpp"

#include <doctest/doctest.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;

struct TemporaryDirectory {
    fs::path path;

    TemporaryDirectory() {
        char pattern[] = "/tmp/keen-pbr-nfqws-assets-XXXXXX";
        const auto created = ::mkdtemp(pattern);
        if (!created) throw std::runtime_error("mkdtemp failed");
        path = created;
    }

    ~TemporaryDirectory() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void write_file(const fs::path& path, const std::string& content) {
    fs::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << content;
}

std::string read_file(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

} // namespace

TEST_CASE("nfqws blob choices are safe, unique and read-only") {
    TemporaryDirectory temporary;
    const auto packaged = temporary.path / "pkg";
    const auto live = temporary.path / "blobs";
    write_file(packaged / "tls.bin", "tls");
    write_file(packaged / "old.bin", "fallback");
    CHECK(keen_pbr3::available_nfqws_blobs(packaged, live).size() == 2);
    CHECK_FALSE(fs::exists(live));
    write_file(live / "tls.bin", "user");
    write_file(live / "custom.bin", "quic");
    write_file(live / "bad name.bin", "bad");
    write_file(live / "empty.bin", "");
    write_file(live / "large.bin", "big");
    fs::resize_file(live / "large.bin", 2 * 1024 * 1024 + 1);
    write_file(live / "extra.lua", "lua");
    fs::create_directories(live / "folder.bin");
    fs::create_symlink(live / "tls.bin", live / "old.bin");
    fs::create_directory_symlink(live, temporary.path / "link");
    const std::vector<std::string> expected{"custom.bin", "tls.bin"};
    CHECK(keen_pbr3::available_nfqws_blobs(packaged, live) == expected);
    CHECK(keen_pbr3::available_nfqws_blobs(packaged, temporary.path / "link").empty());
    CHECK(read_file(live / "tls.bin") == "user");
}

TEST_CASE("nfqws strategy assets install missing files and preserve existing files") {
    TemporaryDirectory temporary;
    const auto manifest = temporary.path / "required-blobs.txt";
    const auto source = temporary.path / "source";
    const auto destination = temporary.path / "destination";
    write_file(manifest, "# strategy dependencies\nnew.bin\nexisting.bin\n");
    write_file(source / "new.bin", "new-data");
    write_file(source / "existing.bin", "package-data");
    write_file(destination / "existing.bin", "user-data");

    const auto first = keen_pbr3::sync_nfqws_strategy_assets(
        manifest, source, destination);
    CHECK(first.installed == std::vector<std::string>{"new.bin"});
    CHECK(first.preserved == std::vector<std::string>{"existing.bin"});
    CHECK(read_file(destination / "new.bin") == "new-data");
    CHECK(read_file(destination / "existing.bin") == "user-data");

    const auto second = keen_pbr3::sync_nfqws_strategy_assets(
        manifest, source, destination);
    CHECK(second.installed.empty());
    CHECK(second.preserved ==
          std::vector<std::string>{"new.bin", "existing.bin"});
}

TEST_CASE("nfqws strategy asset manifests reject traversal") {
    TemporaryDirectory temporary;
    const auto manifest = temporary.path / "required-blobs.txt";
    write_file(manifest, "../escape.bin\n");

    CHECK_THROWS(keen_pbr3::sync_nfqws_strategy_assets(
        manifest, temporary.path / "source", temporary.path / "destination"));
}

TEST_CASE("nfqws strategy asset inspection is read-only and prefers live bytes") {
    TemporaryDirectory temporary;
    const auto manifest = temporary.path / "required-blobs.txt";
    const auto source = temporary.path / "source";
    const auto destination = temporary.path / "destination";
    write_file(manifest, "missing.bin\nexisting.bin\n");
    write_file(source / "missing.bin", "package-missing");
    write_file(source / "existing.bin", "package-existing");
    write_file(destination / "existing.bin", "user-existing");

    const auto plan = keen_pbr3::inspect_nfqws_strategy_assets(
        manifest, source, destination);
    REQUIRE(plan.size() == 2U);
    CHECK(plan[0].destination == destination / "missing.bin");
    CHECK(plan[0].verification_path == source / "missing.bin");
    CHECK(plan[1].verification_path == destination / "existing.bin");
    CHECK_FALSE(fs::exists(destination / "missing.bin"));
    CHECK(read_file(destination / "existing.bin") == "user-existing");
}
