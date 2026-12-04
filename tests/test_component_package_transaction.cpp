#include <doctest/doctest.h>

#include "../src/update/component_package_transaction.hpp"
#include "../src/update/nfqws_releases.hpp"
#include "../src/crypto/sha256.hpp"

#include <zlib.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <unistd.h>

namespace keen_pbr3 {

namespace {

namespace fs = std::filesystem;

struct TempRoot {
    fs::path path;
    TempRoot() {
        std::string pattern =
            (fs::temp_directory_path() / "pkg-txn-XXXXXX").string();
        REQUIRE(::mkdtemp(&pattern[0]) != nullptr);
        path = pattern;
    }
    ~TempRoot() {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

std::string digest_of(const std::string& bytes) {
    Sha256 hasher;
    hasher.update(bytes);
    return hasher.hex_digest();
}

std::string gzip(const std::string& plain) {
    z_stream stream{};
    REQUIRE(deflateInit2(&stream, Z_BEST_SPEED, Z_DEFLATED, 16 + MAX_WBITS,
                         8, Z_DEFAULT_STRATEGY) == Z_OK);
    std::string out(deflateBound(&stream, plain.size()) + 64, '\0');
    stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(plain.data()));
    stream.avail_in = static_cast<uInt>(plain.size());
    stream.next_out = reinterpret_cast<Bytef*>(&out[0]);
    stream.avail_out = static_cast<uInt>(out.size());
    REQUIRE(deflate(&stream, Z_FINISH) == Z_STREAM_END);
    out.resize(stream.total_out);
    deflateEnd(&stream);
    return out;
}

void write_file(const fs::path& path, const std::string& body) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << body;
}

std::string feed_stanza(const std::string& version, const std::string& bytes) {
    return "Package: nfqws2-keenetic\nVersion: " + version +
           "\nArchitecture: all\nFilename: nfqws2-keenetic_" + version +
           "_all_entware.ipk\nSize: " + std::to_string(bytes.size()) +
           "\nSHA256sum: " + digest_of(bytes) + "\nDescription: test\n\n";
}

// A runner that behaves like opkg for the commands the transaction issues.
struct FakeOpkg {
    std::vector<std::vector<std::string>> commands;
    // What `opkg download` writes, and under which name.
    std::string served_bytes;
    std::string served_filename;
    int update_exit{0};
    int download_exit{0};
    int install_exit{0};
    bool install_uncertain{false};

    // Every working directory the runner was handed, one per command, so a
    // test can show the download - and only the download - ran inside the
    // store's staging directory.
    std::vector<fs::path> working_directories;

    ComponentCommandRunner runner() {
        return [this](const std::vector<std::string>& argv,
                      SafeExecTimeouts, const fs::path& cwd) {
            commands.push_back(argv);
            working_directories.push_back(cwd);
            ExecCaptureResult result;
            REQUIRE_FALSE(argv.empty());
            CHECK(argv[0] == "/opt/bin/opkg");
            if (argv.size() == 2 && argv[1] == "update") {
                CHECK(cwd.empty());
                result.exit_code = update_exit;
                result.stdout_output = "Updated list of available packages\n";
                return result;
            }
            if (argv.size() == 3 && argv[1] == "download") {
                // opkg writes into its working directory; the transaction
                // must have pointed it at the staging directory, never at
                // the daemon's own cwd.
                CHECK(argv[2] == "nfqws2-keenetic");
                REQUIRE_FALSE(cwd.empty());
                REQUIRE(fs::is_directory(cwd));
                if (download_exit == 0) {
                    write_file(cwd / served_filename, served_bytes);
                }
                result.exit_code = download_exit;
                return result;
            }
            if (argv.size() >= 3 && argv[1] == "install") {
                CHECK(cwd.empty());
                result.exit_code = install_exit;
                result.termination_uncertain = install_uncertain;
                result.stdout_output = "Installing\n";
                return result;
            }
            FAIL("unexpected command " << argv[0] << " " << argv[1]);
            return result;
        };
    }
};

ComponentPackageOptions options_for(const TempRoot& root) {
    ComponentPackageOptions options;
    options.package = "nfqws2-keenetic";
    options.feed_list = root.path / "feed-list";
    return options;
}

} // namespace

TEST_CASE("nfqws version choices bind uploaded assets to the repository, version and architecture") {
    const std::string filename = "nfqws2-keenetic_1.5.2_aarch64-3.10.ipk";
    nlohmann::json asset{{"name", filename}, {"state", "uploaded"}, {"size", 5},
        {"digest", "sha256:" + digest_of("bytes")},
        {"browser_download_url", "https://github.com/nfqws/nfqws2-keenetic/releases/download/v1.5.2/" + filename}};
    const auto choices = [&](const std::string& arch) {
        return nfqws_release_choices(nlohmann::json::array({{
            {"tag_name", "v1.5.2"}, {"draft", false}, {"assets", nlohmann::json::array({asset})}
        }}), arch);
    };
    REQUIRE(choices("aarch64-3.10").size() == 1);
    CHECK(choices("mips-3.4").empty());
    CHECK_THROWS(choices("unknown"));
    for (const auto& item : std::vector<std::pair<std::string, nlohmann::json>>{
             {"digest", nullptr}, {"digest", "sha256:bad"}, {"size", 0},
             {"state", "open"}, {"browser_download_url", "https://example.org/file.ipk"}}) {
        const auto saved = asset;
        asset[item.first] = item.second;
        CHECK(choices("aarch64-3.10").empty());
        asset = saved;
    }
}

TEST_CASE("selected IPK is verified before install and only a downgrade uses force-downgrade") {
    for (const std::string installed : {"1.5.0", "1.5.2"}) {
        TempRoot root;
        FakeOpkg opkg;
        ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");
        ComponentPackageTransaction txn(options_for(root), store, opkg.runner());
        FeedPackageEntry target{"nfqws2-keenetic", "1.5.1", "nfqws2-keenetic_1.5.1_mips-3.4.ipk",
                                5, digest_of("bytes")};
        CHECK_THROWS(txn.prepare_selected(installed, target, "other"));
        CHECK_FALSE(txn.prepare_selected(target.version, target, "bytes").candidate_verified);
        CHECK(opkg.commands.empty());
        const auto prepared = txn.prepare_selected(installed, target, "bytes");
        REQUIRE(prepared.candidate_verified);
        CHECK(txn.install_candidate().exit_code == 0);
        REQUIRE(opkg.commands.size() == 1);
        auto expected = std::vector<std::string>{"/opt/bin/opkg", "install"};
        if (installed == "1.5.2") expected.push_back("--force-downgrade");
        expected.push_back(store.ipk_path(IpkSlot::candidate).string());
        CHECK(opkg.commands.front() == expected);
    }
}

TEST_CASE("an up-to-date install retains its exact ipk while the feed serves it") {
    TempRoot root;
    const std::string bytes = "ipk 1.2.4";
    write_file(root.path / "feed-list", gzip(feed_stanza("1.2.4", bytes)));
    FakeOpkg opkg;
    opkg.served_bytes = bytes;
    opkg.served_filename = "nfqws2-keenetic_1.2.4_all_entware.ipk";
    ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");
    ComponentPackageTransaction txn(options_for(root), store, opkg.runner());

    const auto prep = txn.prepare("1.2.4");
    CHECK(prep.error.empty());
    CHECK(prep.feed_updated);
    CHECK(prep.feed_read);
    CHECK(prep.up_to_date);
    CHECK_FALSE(prep.target.has_value());
    CHECK(prep.retention == IpkRetentionAction::retain_now);
    CHECK(prep.previous_exact);
    CHECK_FALSE(prep.candidate_verified);
    REQUIRE(opkg.commands.size() == 2U);
    CHECK(opkg.commands[0] ==
          std::vector<std::string>{"/opt/bin/opkg", "update"});
    CHECK(opkg.commands[1] == std::vector<std::string>{
                                  "/opt/bin/opkg", "download",
                                  "nfqws2-keenetic"});
    REQUIRE(opkg.working_directories.size() == 2U);
    CHECK(opkg.working_directories[0].empty());
    CHECK(opkg.working_directories[1] == store.directory() / "staging");
    CHECK(store.inspect(IpkSlot::current).retained->version == "1.2.4");
    CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
    // The staged download was consumed, not left around.
    CHECK_FALSE(fs::exists(store.directory() / "staging" /
                           "nfqws2-keenetic_1.2.4_all_entware.ipk"));
    CHECK(prep.output.find("retained") != std::string::npos);

    // Second run: nothing to fetch.
    const auto again = txn.prepare("1.2.4");
    CHECK(again.retention == IpkRetentionAction::already_retained);
    CHECK(again.previous_exact);
    CHECK(opkg.commands.size() == 3U);
}

TEST_CASE("a newer feed version is verified into candidate and installed from the file") {
    TempRoot root;
    const std::string old_bytes = "ipk 1.2.4";
    const std::string new_bytes = "ipk 1.2.5 with more";
    ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");
    {
        FeedPackageEntry old_entry;
        old_entry.package = "nfqws2-keenetic";
        old_entry.version = "1.2.4";
        old_entry.filename = "nfqws2-keenetic_1.2.4_all_entware.ipk";
        old_entry.size = old_bytes.size();
        old_entry.sha256 = digest_of(old_bytes);
        store.adopt(IpkSlot::current, old_bytes, old_entry);
    }
    write_file(root.path / "feed-list", feed_stanza("1.2.5", new_bytes));
    FakeOpkg opkg;
    opkg.served_bytes = new_bytes;
    opkg.served_filename = "nfqws2-keenetic_1.2.5_all_entware.ipk";
    ComponentPackageTransaction txn(options_for(root), store, opkg.runner());

    const auto prep = txn.prepare("1.2.4");
    CHECK(prep.error.empty());
    REQUIRE(prep.target.has_value());
    CHECK(prep.target->version == "1.2.5");
    CHECK_FALSE(prep.up_to_date);
    CHECK(prep.candidate_verified);
    CHECK(prep.previous_exact);
    CHECK(prep.retention == IpkRetentionAction::already_retained);
    CHECK(store.inspect(IpkSlot::candidate).retained->version == "1.2.5");

    const auto install = txn.install_candidate();
    CHECK(install.exit_code == 0);
    REQUIRE(opkg.commands.size() == 3U);
    CHECK(opkg.commands[2] == std::vector<std::string>{
                                  "/opt/bin/opkg", "install",
                                  (store.directory() / "candidate.ipk").string()});

    SUBCASE("proven installed: candidate becomes current") {
        txn.promote_installed_candidate();
        CHECK(store.inspect(IpkSlot::current).retained->version == "1.2.5");
        CHECK(store.inspect(IpkSlot::previous).retained->version == "1.2.4");
        CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
    }
    SUBCASE("failed: the exact previous ipk is reinstalled") {
        const auto rollback = txn.reinstall_current("1.2.4");
        CHECK(rollback.exit_code == 0);
        REQUIRE(opkg.commands.size() == 4U);
        CHECK(opkg.commands[3] == std::vector<std::string>{
                                      "/opt/bin/opkg", "install",
                                      "--force-downgrade", "--force-reinstall",
                                      (store.directory() / "current.ipk").string()});
        // The wrong expectation is refused without running anything, and
        // the refusal is an exception, not an exit code: a refusal must
        // never read as a package manager that ran and failed.
        CHECK_THROWS_AS(txn.reinstall_current("1.2.3"),
                        ComponentPackageRefused);
        CHECK(opkg.commands.size() == 4U);
    }
}

TEST_CASE("without a retained copy the upgrade still stages but says rollback is inexact") {
    TempRoot root;
    const std::string new_bytes = "ipk 1.2.5";
    write_file(root.path / "feed-list", feed_stanza("1.2.5", new_bytes));
    FakeOpkg opkg;
    opkg.served_bytes = new_bytes;
    opkg.served_filename = "nfqws2-keenetic_1.2.5_all_entware.ipk";
    ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");
    ComponentPackageTransaction txn(options_for(root), store, opkg.runner());

    const auto prep = txn.prepare("1.2.4");
    CHECK(prep.error.empty());
    CHECK(prep.candidate_verified);
    CHECK_FALSE(prep.previous_exact);
    CHECK(prep.retention == IpkRetentionAction::unavailable);
    CHECK(prep.output.find("No exact copy of the installed version 1.2.4") !=
          std::string::npos);
    CHECK_THROWS_WITH_AS(txn.reinstall_current("1.2.4"),
                         doctest::Contains("no exact copy"),
                         ComponentPackageRefused);
    CHECK(opkg.commands.size() == 2U);
}

TEST_CASE("bytes that differ from the feed index never become a candidate") {
    TempRoot root;
    const std::string new_bytes = "ipk 1.2.5";
    write_file(root.path / "feed-list", feed_stanza("1.2.5", new_bytes));
    FakeOpkg opkg;
    // Same length as the feed's bytes, different content: this is the
    // SHA-256 path, which only a same-size tampering reaches.
    opkg.served_bytes = "ipk 1.2.X";
    REQUIRE(opkg.served_bytes.size() == new_bytes.size());
    opkg.served_filename = "nfqws2-keenetic_1.2.5_all_entware.ipk";
    ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");
    ComponentPackageTransaction txn(options_for(root), store, opkg.runner());

    const auto prep = txn.prepare("1.2.4");
    CHECK(prep.error.find("refused") != std::string::npos);
    CHECK(prep.error.find("digest") != std::string::npos);
    CHECK_FALSE(prep.candidate_verified);
    CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
    // And install refuses rather than running opkg against nothing.
    CHECK_THROWS_AS(txn.install_candidate(), ComponentPackageRefused);
    CHECK(opkg.commands.size() == 2U);

    // Wrong size is caught before the digest is even computed: the file is
    // read with the feed's Size as the ceiling.
    opkg.served_bytes = new_bytes + "x";
    const auto larger = txn.prepare("1.2.4");
    CHECK(larger.error.find("not the size the feed promised") !=
          std::string::npos);
    CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
    opkg.served_bytes = new_bytes.substr(0, new_bytes.size() - 1);
    const auto smaller = txn.prepare("1.2.4");
    CHECK(smaller.error.find("refused") != std::string::npos);
    CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
}

TEST_CASE("preparation stops at the first failed step and touches nothing") {
    TempRoot root;
    const std::string bytes = "ipk 1.2.5";
    ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");

    SUBCASE("opkg update fails") {
        write_file(root.path / "feed-list", feed_stanza("1.2.5", bytes));
        FakeOpkg opkg;
        opkg.update_exit = 1;
        ComponentPackageTransaction txn(options_for(root), store,
                                        opkg.runner());
        const auto prep = txn.prepare("1.2.4");
        CHECK_FALSE(prep.error.empty());
        CHECK_FALSE(prep.feed_updated);
        CHECK(opkg.commands.size() == 1U);
    }
    SUBCASE("feed index missing") {
        FakeOpkg opkg;
        ComponentPackageTransaction txn(options_for(root), store,
                                        opkg.runner());
        const auto prep = txn.prepare("1.2.4");
        CHECK(prep.feed_updated);
        CHECK_FALSE(prep.feed_read);
        CHECK(prep.error.find("feed index") != std::string::npos);
        CHECK(opkg.commands.size() == 1U);
    }
    SUBCASE("feed index names another package only") {
        write_file(root.path / "feed-list",
                   "Package: other\nVersion: 1\nFilename: o.ipk\nSize: 3\n"
                   "SHA256sum: " + std::string(64, 'a') + "\n\n");
        FakeOpkg opkg;
        ComponentPackageTransaction txn(options_for(root), store,
                                        opkg.runner());
        const auto prep = txn.prepare("1.2.4");
        CHECK(prep.feed_read);
        CHECK_FALSE(prep.listed.has_value());
        CHECK_FALSE(prep.error.empty());
    }
    SUBCASE("download fails") {
        write_file(root.path / "feed-list", feed_stanza("1.2.5", bytes));
        FakeOpkg opkg;
        opkg.download_exit = 4;
        ComponentPackageTransaction txn(options_for(root), store,
                                        opkg.runner());
        const auto prep = txn.prepare("1.2.4");
        CHECK(prep.error.find("opkg download") != std::string::npos);
        CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
    }
    SUBCASE("feed no longer serves the installed version and nothing is newer") {
        // Feed went backwards (or the operator installed ahead of it).
        write_file(root.path / "feed-list", feed_stanza("1.2.3", bytes));
        FakeOpkg opkg;
        ComponentPackageTransaction txn(options_for(root), store,
                                        opkg.runner());
        const auto prep = txn.prepare("1.2.4");
        CHECK(prep.error.empty());
        CHECK(prep.up_to_date);
        CHECK(prep.retention == IpkRetentionAction::unavailable);
        CHECK_FALSE(prep.previous_exact);
        CHECK(opkg.commands.size() == 1U);
    }
}

TEST_CASE("retain_installed keeps the installed ipk and never fetches a target") {
    TempRoot root;
    ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");

    SUBCASE("the feed still serves the installed version") {
        const std::string bytes = "ipk 1.2.4";
        write_file(root.path / "feed-list", feed_stanza("1.2.4", bytes));
        FakeOpkg opkg;
        opkg.served_bytes = bytes;
        opkg.served_filename = "nfqws2-keenetic_1.2.4_all_entware.ipk";
        ComponentPackageTransaction txn(options_for(root), store,
                                        opkg.runner());
        const auto result = txn.retain_installed("1.2.4");
        CHECK(result.error.empty());
        CHECK(result.previous_exact);
        CHECK(result.retention == IpkRetentionAction::retain_now);
        CHECK(store.inspect(IpkSlot::current).retained->version == "1.2.4");
        CHECK(opkg.commands.size() == 2U);
    }
    SUBCASE("the feed has moved on: reported, not fetched") {
        const std::string bytes = "ipk 1.2.5";
        write_file(root.path / "feed-list", feed_stanza("1.2.5", bytes));
        FakeOpkg opkg;
        opkg.served_bytes = bytes;
        opkg.served_filename = "nfqws2-keenetic_1.2.5_all_entware.ipk";
        ComponentPackageTransaction txn(options_for(root), store,
                                        opkg.runner());
        const auto result = txn.retain_installed("1.2.4");
        CHECK(result.error.empty());
        CHECK_FALSE(result.previous_exact);
        CHECK(result.retention == IpkRetentionAction::unavailable);
        REQUIRE(result.target.has_value());
        CHECK(result.target->version == "1.2.5");
        CHECK_FALSE(result.candidate_verified);
        CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
        // Only opkg update ran; the newer version was not downloaded.
        CHECK(opkg.commands.size() == 1U);
        CHECK(result.output.find("not fetched here") != std::string::npos);
    }
}

TEST_CASE("an interrupted promotion is finished before anything else is decided") {
    // The install of 1.2.5 was verified, then the process died before the
    // candidate became current: 1.2.5 runs, its exact bytes sit in
    // candidate, current still says 1.2.4, and the feed now serves 1.2.6.
    TempRoot root;
    ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");
    const std::string old_bytes = "ipk 1.2.4";
    const std::string run_bytes = "ipk 1.2.5";
    const std::string new_bytes = "ipk 1.2.6";
    const auto entry = [&](const std::string& version, const std::string& b) {
        FeedPackageEntry e;
        e.package = "nfqws2-keenetic";
        e.version = version;
        e.filename = "nfqws2-keenetic_" + version + "_all_entware.ipk";
        e.size = b.size();
        e.sha256 = digest_of(b);
        return e;
    };
    store.adopt(IpkSlot::current, old_bytes, entry("1.2.4", old_bytes));
    store.adopt(IpkSlot::candidate, run_bytes, entry("1.2.5", run_bytes));
    write_file(root.path / "feed-list", feed_stanza("1.2.6", new_bytes));
    FakeOpkg opkg;
    ComponentPackageTransaction txn(options_for(root), store, opkg.runner());

    const auto result = txn.retain_installed("1.2.5");
    CHECK(result.output.find("Finished an interrupted promotion") !=
          std::string::npos);
    CHECK(result.previous_exact);
    CHECK(result.retention == IpkRetentionAction::already_retained);
    CHECK(store.inspect(IpkSlot::current).retained->version == "1.2.5");
    CHECK(store.inspect(IpkSlot::previous).retained->version == "1.2.4");
    CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
    // Nothing was downloaded: the exact copy was already on disk.
    CHECK(opkg.commands.size() == 1U);
}

TEST_CASE("a feed listing several versions is read as its newest") {
    TempRoot root;
    const std::string older = "ipk 1.2.4";
    const std::string newer = "ipk 1.2.5";
    // Installed version listed first and a newer one after it.
    write_file(root.path / "feed-list",
               feed_stanza("1.2.4", older) + feed_stanza("1.2.5", newer));
    FakeOpkg opkg;
    opkg.served_bytes = newer;
    opkg.served_filename = "nfqws2-keenetic_1.2.5_all_entware.ipk";
    ComponentIpkStore store(root.path / "components", "nfqws2-keenetic");
    ComponentPackageTransaction txn(options_for(root), store, opkg.runner());

    const auto prep = txn.prepare("1.2.4");
    REQUIRE(prep.listed.has_value());
    CHECK(prep.listed->version == "1.2.5");
    REQUIRE(prep.target.has_value());
    CHECK(prep.target->version == "1.2.5");
    CHECK(prep.candidate_verified);
    // opkg download fetches only the newest, so the installed version -
    // although listed - cannot be retained through it, and the message
    // says exactly that rather than "no longer serves".
    CHECK(prep.retention == IpkRetentionAction::unavailable);
    const auto retain = txn.retain_installed("1.2.4");
    CHECK(retain.output.find("behind a newer one") != std::string::npos);
}

TEST_CASE("feed versions compare numerically") {
    CHECK(feed_version_newer("1.2.5", "1.2.4"));
    CHECK(feed_version_newer("1.10.0", "1.9.9"));
    CHECK(feed_version_newer("v2.0", "1.99.99"));
    CHECK_FALSE(feed_version_newer("1.2.4", "1.2.4"));
    CHECK_FALSE(feed_version_newer("1.2.3", "1.2.4"));
    CHECK_FALSE(feed_version_newer("garbage", "1.2.4"));
    CHECK_FALSE(feed_version_newer("", "1.2.4"));
}

namespace {

// The world a scripted install runs in: an adopted store slot, an init.d
// directory the test owns, and a runner that plays tar, the shell and opkg.
// The runner snapshots the init-script state at the moment postinst runs,
// because the whole point of the hold is what postinst sees, not what is
// true before or after.
struct ScriptedWorld {
    TempRoot root;
    ComponentIpkStore store{root.path / "components", "nfqws2-keenetic"};
    ComponentPackageOptions options;

    std::vector<std::vector<std::string>> commands;
    std::vector<fs::path> working_directories;
    int outer_tar_exit{0};
    int control_tar_exit{0};
    bool lay_control_archive{true};
    bool with_preinst{true};
    bool with_postinst{true};
    int preinst_exit{0};
    int unpack_exit{0};
    int postinst_exit{0};
    // Set while the fake postinst runs.
    bool init_present_during_postinst{true};
    bool held_present_during_postinst{false};
    // Lay a directory at the init-script path while postinst runs, so the
    // restoring rename has somewhere real to fail.
    bool occupy_init_path_during_postinst{false};
    // What the packaged preinst declares as its CONFIG_VERSION, and whether
    // running it moves the active configuration aside the way the real one
    // does when that version has moved past the file's.
    std::string packaged_config_version;
    bool preinst_migrates{false};

    ScriptedWorld() {
        options = options_for(root);
        options.scripted.init_script = root.path / "init.d" / "S51nfqws2";
        options.scripted.held_init_script =
            root.path / "init.d" / ".S51nfqws2.kpbr-held";
        options.scripted.config_file = root.path / "etc" / "component.conf";
        options.scripted.migrated_config_file =
            root.path / "etc" / "component.conf-old";
        fs::create_directories(root.path / "init.d");
        fs::create_directories(root.path / "etc");
    }

    void lay_config(const std::string& body) {
        write_file(options.scripted.config_file, body);
    }
    void lay_init_script() {
        write_file(options.scripted.init_script, "#!/bin/sh\nexit 0\n");
    }

    void adopt_candidate(const std::string& version,
                         const std::string& bytes) {
        store.adopt(IpkSlot::candidate, bytes, entry(version, bytes));
    }
    void adopt_current(const std::string& version, const std::string& bytes) {
        store.adopt(IpkSlot::current, bytes, entry(version, bytes));
    }

    static FeedPackageEntry entry(const std::string& version,
                                  const std::string& bytes) {
        FeedPackageEntry e;
        e.package = "nfqws2-keenetic";
        e.version = version;
        e.filename = "nfqws2-keenetic_" + version + "_all_entware.ipk";
        e.size = bytes.size();
        e.sha256 = digest_of(bytes);
        return e;
    }

    // The commands the shell was asked to run, as "<script-name> <arg>".
    std::vector<std::string> script_runs;

    ComponentCommandRunner runner() {
        return [this](const std::vector<std::string>& argv,
                      SafeExecTimeouts, const fs::path& cwd) {
            commands.push_back(argv);
            working_directories.push_back(cwd);
            ExecCaptureResult result;
            REQUIRE_FALSE(argv.empty());
            if (argv[0] == "/opt/bin/tar") {
                REQUIRE(argv.size() == 5U);
                CHECK(argv[1] == "-xzf");
                CHECK(argv[3] == "-C");
                const fs::path source = argv[2];
                const fs::path target = argv[4];
                if (source.extension() == ".ipk") {
                    if (outer_tar_exit == 0 && lay_control_archive) {
                        write_file(target / "control.tar.gz", "control");
                    }
                    result.exit_code = outer_tar_exit;
                    return result;
                }
                CHECK(source.filename() == "control.tar.gz");
                if (control_tar_exit == 0) {
                    if (with_preinst) {
                        write_file(target / "preinst",
                                   "#!/bin/sh\n" +
                                       (packaged_config_version.empty()
                                            ? std::string()
                                            : "CURRENT_VERSION=" +
                                                  packaged_config_version +
                                                  "  # set by build\n"));
                    }
                    if (with_postinst) {
                        write_file(target / "postinst", "#!/bin/sh\n");
                    }
                }
                result.exit_code = control_tar_exit;
                return result;
            }
            if (argv[0] == "/opt/bin/sh") {
                REQUIRE(argv.size() == 3U);
                const fs::path script = argv[1];
                script_runs.push_back(script.filename().string() + " " +
                                      argv[2]);
                if (script.filename() == "preinst") {
                    // The real preinst migrates by moving the active
                    // configuration aside; the transaction is supposed to
                    // notice that, not to be told.
                    if (preinst_migrates) {
                        std::error_code move_error;
                        fs::rename(options.scripted.config_file,
                                   options.scripted.migrated_config_file,
                                   move_error);
                    }
                    result.exit_code = preinst_exit;
                    return result;
                }
                CHECK(script.filename() == "postinst");
                std::error_code error;
                init_present_during_postinst = fs::exists(
                    fs::symlink_status(options.scripted.init_script, error));
                held_present_during_postinst = fs::exists(fs::symlink_status(
                    options.scripted.held_init_script, error));
                if (occupy_init_path_during_postinst) {
                    fs::create_directories(options.scripted.init_script /
                                           "occupied");
                }
                result.exit_code = postinst_exit;
                return result;
            }
            REQUIRE(argv[0] == "/opt/bin/opkg");
            REQUIRE(argv.size() >= 6U);
            CHECK(argv[1] == "-o");
            CHECK(argv[2] == "/");
            CHECK(argv[3] == "-f");
            CHECK(argv[4] == "/opt/etc/opkg.conf");
            CHECK(argv[5] == "install");
            result.exit_code = unpack_exit;
            result.stdout_output = "Installing to root...\n";
            return result;
        };
    }

    ComponentPackageTransaction transaction() {
        return ComponentPackageTransaction(options, store, runner());
    }
};

} // namespace

TEST_CASE("a scripted install runs the package's scripts around a script-free unpack") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(/*upgrade=*/true, report);

    CHECK(report.scripts_extracted);
    CHECK(report.preinst_ran);
    CHECK(report.preinst_ok);
    CHECK(report.mutation_started);
    CHECK(report.unpack_ok);
    CHECK(report.init_held);
    CHECK(report.postinst_ran);
    CHECK(report.postinst_ok);
    CHECK(report.init_restored);
    CHECK(scripted_install_succeeded(report));

    // The exact order: extract, extract, preinst, unpack, postinst.
    REQUIRE(world.commands.size() == 5U);
    CHECK(world.commands[0][0] == "/opt/bin/tar");
    CHECK(world.commands[1][0] == "/opt/bin/tar");
    CHECK(world.commands[2][0] == "/opt/bin/sh");
    CHECK(world.commands[3][0] == "/opt/bin/opkg");
    CHECK(world.commands[4][0] == "/opt/bin/sh");
    // The unpack installs the candidate's exact file with no extra flags.
    CHECK(world.commands[3] == std::vector<std::string>{
                                   "/opt/bin/opkg", "-o", "/", "-f",
                                   "/opt/etc/opkg.conf", "install",
                                   world.store.ipk_path(IpkSlot::candidate)
                                       .string()});
    CHECK(world.script_runs == std::vector<std::string>{
                                   "preinst upgrade", "postinst configure"});
    // While postinst ran, the init script was held aside; afterwards it is
    // back and the held name is gone.
    CHECK_FALSE(world.init_present_during_postinst);
    CHECK(world.held_present_during_postinst);
    std::error_code error;
    CHECK(fs::exists(world.options.scripted.init_script, error));
    CHECK_FALSE(fs::exists(world.options.scripted.held_init_script, error));
    // The extraction scratch is cleaned up: data.tar.gz is too large to
    // leave lying around.
    CHECK_FALSE(fs::exists(world.store.directory() / "staging", error));
}

TEST_CASE("a scripted fresh install tells preinst it is an install") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(/*upgrade=*/false, report);

    CHECK(scripted_install_succeeded(report));
    REQUIRE_FALSE(world.script_runs.empty());
    CHECK(world.script_runs.front() == "preinst install");
    // No init script existed (nothing is installed), so nothing was held
    // and there was nothing to restore.
    CHECK_FALSE(report.init_held);
    CHECK(report.init_restored);
}

TEST_CASE("a scripted reinstall keeps the exact-rollback opkg flags") {
    ScriptedWorld world;
    world.adopt_current("1.2.4", "ipk 1.2.4");
    world.lay_init_script();
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_reinstall_current("1.2.4", report);

    CHECK(scripted_install_succeeded(report));
    REQUIRE(world.commands.size() == 5U);
    CHECK(world.commands[3] == std::vector<std::string>{
                                   "/opt/bin/opkg", "-o", "/", "-f",
                                   "/opt/etc/opkg.conf", "install",
                                   "--force-downgrade", "--force-reinstall",
                                   world.store.ipk_path(IpkSlot::current)
                                       .string()});
    // The reinstall is an upgrade to the maintainer scripts: the package is
    // installed and its files are being replaced.
    CHECK(world.script_runs.front() == "preinst upgrade");
}

TEST_CASE("scripted install refusals name the slot and issue no command") {
    ScriptedWorld world;
    auto txn = world.transaction();
    ScriptedInstallReport report;
    CHECK_THROWS_AS(txn.scripted_install_candidate(true, report),
                    ComponentPackageRefused);
    CHECK_THROWS_AS(txn.scripted_reinstall_current("1.2.4", report),
                    ComponentPackageRefused);
    world.adopt_current("1.2.4", "ipk 1.2.4");
    CHECK_THROWS_AS(txn.scripted_reinstall_current("1.2.3", report),
                    ComponentPackageRefused);
    CHECK(world.commands.empty());
}

TEST_CASE("a package whose archive cannot be opened mutates nothing") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    auto txn = world.transaction();
    ScriptedInstallReport report;

    SUBCASE("the outer extraction fails") { world.outer_tar_exit = 1; }
    SUBCASE("the archive has no control.tar.gz") {
        world.lay_control_archive = false;
    }
    SUBCASE("the control archive fails to extract") {
        world.control_tar_exit = 1;
    }

    txn.scripted_install_candidate(true, report);
    CHECK_FALSE(report.scripts_extracted);
    CHECK_FALSE(report.mutation_started);
    CHECK_FALSE(report.preinst_ran);
    CHECK_FALSE(scripted_install_succeeded(report));
    // No opkg command, no shell command: nothing was mutated.
    for (const auto& argv : world.commands) {
        CHECK(argv[0] == "/opt/bin/tar");
    }
}

TEST_CASE("a failed preinst stops the flow before the package manager") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.preinst_exit = 1;
    auto txn = world.transaction();
    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.scripts_extracted);
    CHECK(report.preinst_ran);
    CHECK_FALSE(report.preinst_ok);
    CHECK_FALSE(report.mutation_started);
    CHECK_FALSE(report.postinst_ran);
    CHECK_FALSE(scripted_install_succeeded(report));
    for (const auto& argv : world.commands) {
        CHECK(argv[0] != "/opt/bin/opkg");
    }
}

TEST_CASE("a failed unpack skips postinst and never touches the init script") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    world.unpack_exit = 1;
    auto txn = world.transaction();
    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.mutation_started);
    CHECK_FALSE(report.unpack_ok);
    CHECK_FALSE(report.postinst_ran);
    CHECK_FALSE(report.init_held);
    CHECK_FALSE(scripted_install_succeeded(report));
    std::error_code error;
    CHECK(fs::exists(world.options.scripted.init_script, error));
    CHECK_FALSE(fs::exists(world.options.scripted.held_init_script, error));
}

TEST_CASE("a failed postinst still puts the init script back") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    world.postinst_exit = 1;
    auto txn = world.transaction();
    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.unpack_ok);
    CHECK(report.postinst_ran);
    CHECK_FALSE(report.postinst_ok);
    CHECK(report.init_held);
    CHECK(report.init_restored);
    CHECK_FALSE(scripted_install_succeeded(report));
    std::error_code error;
    CHECK(fs::exists(world.options.scripted.init_script, error));
    CHECK_FALSE(fs::exists(world.options.scripted.held_init_script, error));
}

TEST_CASE("a package without a postinst needs no hold at all") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    world.with_postinst = false;
    auto txn = world.transaction();
    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.unpack_ok);
    CHECK_FALSE(report.postinst_ran);
    CHECK(report.postinst_ok);
    CHECK_FALSE(report.init_held);
    CHECK(scripted_install_succeeded(report));
    CHECK(report.notes.find("no postinst") != std::string::npos);
}

TEST_CASE("an unholdable init script keeps postinst from running") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    // A non-empty directory at the held name: the hold rename has nowhere
    // to go.
    fs::create_directories(world.options.scripted.held_init_script /
                           "occupied");
    auto txn = world.transaction();
    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.unpack_ok);
    CHECK_FALSE(report.init_held);
    CHECK_FALSE(report.postinst_ran);
    CHECK_FALSE(report.postinst_ok);
    CHECK_FALSE(scripted_install_succeeded(report));
    CHECK(report.notes.find("could not be held aside") != std::string::npos);
    // The init script itself was never moved.
    std::error_code error;
    CHECK(fs::exists(world.options.scripted.init_script, error));
}

TEST_CASE("a stale held copy from an interrupted run is replaced by the hold") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    write_file(world.options.scripted.held_init_script, "stale old copy");
    auto txn = world.transaction();
    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(scripted_install_succeeded(report));
    // The restore consumed the held name; what is at the init path is the
    // file the unpack laid, not the stale copy.
    std::error_code error;
    CHECK(fs::exists(world.options.scripted.init_script, error));
    CHECK_FALSE(fs::exists(world.options.scripted.held_init_script, error));
}

TEST_CASE("the caller's service stop runs between preinst and the unpack") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    auto txn = world.transaction();

    ScriptedInstallReport report;
    std::size_t commands_at_stop = 0;
    std::size_t scripts_at_stop = 0;
    int stop_calls = 0;
    txn.scripted_install_candidate(
        /*upgrade=*/true, report, [&](const ScriptedNoteSink& note) {
            ++stop_calls;
            commands_at_stop = world.commands.size();
            scripts_at_stop = world.script_runs.size();
            note("service stopped");
            return true;
        });

    CHECK(scripted_install_succeeded(report));
    CHECK(report.service_stop_ran);
    CHECK(report.service_stop_ok);
    CHECK(stop_calls == 1);
    // After the two extractions and preinst, before opkg: exactly the old
    // prerm's slot.
    CHECK(commands_at_stop == 3U);
    CHECK(scripts_at_stop == 1U);
    CHECK(report.notes.find("service stopped") != std::string::npos);
}

TEST_CASE("a service that cannot be stopped keeps its files") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(
        /*upgrade=*/true, report,
        [&](const ScriptedNoteSink&) { return false; });

    CHECK(report.service_stop_ran);
    CHECK_FALSE(report.service_stop_ok);
    CHECK_FALSE(report.mutation_started);
    CHECK_FALSE(report.postinst_ran);
    CHECK_FALSE(scripted_install_succeeded(report));
    CHECK(report.notes.find("could not be proven stopped") !=
          std::string::npos);
    // preinst ran; the package manager did not.
    for (const auto& argv : world.commands) {
        CHECK(argv[0] != "/opt/bin/opkg");
    }
}

TEST_CASE("the extraction scratch is removed on early exits too") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    auto txn = world.transaction();
    ScriptedInstallReport report;

    SUBCASE("failed preinst") { world.preinst_exit = 1; }
    SUBCASE("failed unpack") { world.unpack_exit = 1; }
    SUBCASE("failed postinst") { world.postinst_exit = 1; }
    SUBCASE("package without postinst") { world.with_postinst = false; }

    txn.scripted_install_candidate(true, report);
    std::error_code error;
    CHECK_FALSE(fs::exists(world.store.directory() / "staging", error));
}

TEST_CASE("a restore that fails leaves the held name for boot recovery") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    world.occupy_init_path_during_postinst = true;
    auto txn = world.transaction();
    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.postinst_ok);
    CHECK(report.init_held);
    CHECK_FALSE(report.init_restored);
    CHECK_FALSE(scripted_install_succeeded(report));
    CHECK(report.notes.find("boot recovery restores it") !=
          std::string::npos);
    std::error_code error;
    CHECK(fs::exists(world.options.scripted.held_init_script, error));
}


TEST_CASE("a config migration is announced before it happens and confirmed after") {
    // The package's preinst moves the operator's tuned configuration aside
    // when its CONFIG_VERSION has moved on, and the fresh default lands in
    // its place. Nothing downstream would ever mention the file again, so
    // the transaction reads the decision out loud before running the script.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    world.lay_config("CONFIG_VERSION=1\nNFQWS_ARGS=\"--tuned-by-hand\"\n");
    world.packaged_config_version = "2";
    world.preinst_migrates = true;
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(/*upgrade=*/true, report);

    CHECK(report.config_migration_expected);
    CHECK(report.config_migrated);
    CHECK(report.config_version_before == "1");
    CHECK(report.config_version_packaged == "2");
    // Announced with both versions and both paths, so the operator can find
    // what was moved and where.
    CHECK(report.notes.find("configuration version 2") != std::string::npos);
    CHECK(report.notes.find("declares 1") != std::string::npos);
    CHECK(report.notes.find(world.options.scripted.migrated_config_file
                                .string()) != std::string::npos);
    // What can be done about it is the caller's to say: this layer cannot
    // see whether a capture was taken, and the fresh-install path takes
    // none. See "the transaction claims nothing about a restore point it
    // cannot see".
    CHECK(report.notes.find("install its own defaults") != std::string::npos);
}

TEST_CASE("no migration means no warning about the operator's configuration") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_init_script();
    world.lay_config("CONFIG_VERSION=2\nNFQWS_ARGS=\"--tuned-by-hand\"\n");
    world.packaged_config_version = "2";
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK_FALSE(report.config_migration_expected);
    CHECK_FALSE(report.config_migrated);
    CHECK(report.config_version_before == "2");
    CHECK(report.notes.find("active configuration") == std::string::npos);
    std::error_code error;
    CHECK(fs::exists(world.options.scripted.config_file, error));
}

TEST_CASE("a configuration without a declared version is treated as migrating") {
    // preinst migrates when it cannot read a version at all, so the
    // prediction has to agree with it rather than stay silent.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("NFQWS_ARGS=\"--tuned-by-hand\"\n");
    world.packaged_config_version = "1";
    world.preinst_migrates = true;
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.config_migration_expected);
    CHECK(report.config_migrated);
    CHECK(report.config_version_before.empty());
    CHECK(report.notes.find("declares none") != std::string::npos);
}

TEST_CASE("an old migrated copy is not mistaken for one this upgrade performed") {
    // The -old name may have been lying there since an upgrade months ago.
    // What proves a migration is the active file being gone afterwards.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=2\n");
    world.packaged_config_version = "2";
    write_file(world.options.scripted.migrated_config_file,
               "CONFIG_VERSION=1\n# from a much earlier upgrade\n");
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK_FALSE(report.config_migration_expected);
    CHECK_FALSE(report.config_migrated);
    CHECK(report.notes.find("active configuration") == std::string::npos);
}

TEST_CASE("a migration nobody predicted is still reported") {
    // The package may migrate for a reason this code does not model - a
    // rule of its own, a version scheme that changed. The confirmation is
    // what the operator is told about, not the prediction.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=2\n");
    world.packaged_config_version = "2";
    world.preinst_migrates = true;
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK_FALSE(report.config_migration_expected);
    CHECK(report.config_migrated);
    CHECK(report.notes.find("moved the active configuration") !=
          std::string::npos);
}

TEST_CASE("a predicted migration that did not happen is corrected") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=1\n");
    world.packaged_config_version = "2";
    world.preinst_migrates = false;
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.config_migration_expected);
    CHECK_FALSE(report.config_migrated);
    CHECK(report.notes.find("was not moved aside after all") !=
          std::string::npos);
    std::error_code error;
    CHECK(fs::exists(world.options.scripted.config_file, error));
}

TEST_CASE("a fresh install has no configuration to lose") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.packaged_config_version = "3";
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(/*upgrade=*/false, report);

    CHECK_FALSE(report.config_migration_expected);
    CHECK_FALSE(report.config_migrated);
    CHECK(report.notes.find("active configuration") == std::string::npos);
}


TEST_CASE("a declared version the preinst's grep cannot use predicts a migration") {
    // `grep -oE '[0-9]+$'` is anchored to the END of the line, so a trailing
    // comment, a trailing space or a CRLF line yields nothing at all - and
    // the preinst migrates unconditionally on nothing. Reading the LEADING
    // digits instead would predict "no migration" precisely when the shell
    // replaces the operator's file, and this panel's own apply_strategy will
    // happily store a line with a trailing comment.
    const std::vector<std::string> unusable{
        "CONFIG_VERSION=1 # tuned by hand\n",
        "CONFIG_VERSION=1 \n",
        "CONFIG_VERSION=1\r\n",
        "CONFIG_VERSION=1\t\n",
    };
    for (const auto& body : unusable) {
        ScriptedWorld world;
        world.adopt_candidate("1.2.5", "ipk 1.2.5");
        world.lay_config(body);
        // Same number on both sides: a leading-digit reader would compare
        // 1 < 1 and stay silent.
        world.packaged_config_version = "1";
        world.preinst_migrates = true;
        auto txn = world.transaction();

        ScriptedInstallReport report;
        txn.scripted_install_candidate(true, report);

        CHECK_MESSAGE(report.config_migration_expected,
                      "expected a predicted migration for: " << body);
        CHECK(report.config_migrated);
        CHECK(report.config_version_before.empty());
        CHECK(report.notes.find("declares none usable") != std::string::npos);
    }
}

TEST_CASE("a declared version the grep can use is read end-anchored") {
    // The value the shell would take is the digit run at the end of the
    // line, which is not always the one right after the '='.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=v12\n");
    world.packaged_config_version = "12";
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.config_version_before == "12");
    CHECK_FALSE(report.config_migration_expected);
}

TEST_CASE("the packaged version is read as the shell assignment it is") {
    // CURRENT_VERSION is evaluated by the preinst itself, so a trailing
    // comment there is harmless and the digits after '=' are the value -
    // the opposite rule from the configuration side, on purpose.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=1\n");
    world.packaged_config_version = "3";
    world.preinst_migrates = true;
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    // The fixture writes `CURRENT_VERSION=3  # set by build`.
    CHECK(report.config_version_packaged == "3");
    CHECK(report.config_migration_expected);
}

TEST_CASE("a package without a declared version predicts nothing and still confirms") {
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=1\n");
    world.packaged_config_version.clear();
    world.preinst_migrates = true;
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK_FALSE(report.config_migration_expected);
    CHECK(report.config_version_packaged.empty());
    // What the operator is told is what happened, not what was foreseen.
    CHECK(report.config_migrated);
    CHECK(report.notes.find("moved the active configuration") !=
          std::string::npos);
}

TEST_CASE("a preinst that fails after moving the configuration says the defaults never landed") {
    // The defaults come from the unpack, and the unpack is not going to run.
    // Saying "and install its own defaults in its place" would be the last
    // word on a file that is simply absent.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=1\n");
    world.packaged_config_version = "2";
    world.preinst_migrates = true;
    world.preinst_exit = 1;
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.config_migrated);
    CHECK_FALSE(report.preinst_ok);
    CHECK_FALSE(report.mutation_started);
    CHECK(report.notes.find("no defaults were installed") !=
          std::string::npos);
    CHECK(report.notes.find("is absent and its contents are at") !=
          std::string::npos);
}

TEST_CASE("the transaction claims nothing about a restore point it cannot see") {
    // The fresh-install path takes no capture at all, so a sentence about
    // one belongs to the caller that knows, not to this layer.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=1\n");
    world.packaged_config_version = "2";
    world.preinst_migrates = true;
    auto txn = world.transaction();

    ScriptedInstallReport report;
    txn.scripted_install_candidate(true, report);

    CHECK(report.config_migrated);
    CHECK(report.notes.find("restore point") == std::string::npos);
}

TEST_CASE("the migration warning reaches the operator log where it happens") {
    // The whole point is that the operator reads it before the package
    // manager output, not appended after it.
    ScriptedWorld world;
    world.adopt_candidate("1.2.5", "ipk 1.2.5");
    world.lay_config("CONFIG_VERSION=1\n");
    world.packaged_config_version = "2";
    world.preinst_migrates = true;
    auto txn = world.transaction();

    std::string live_log;
    ScriptedInstallReport report;
    txn.scripted_install_candidate(
        /*upgrade=*/true, report, {},
        [&live_log](const std::string& line) {
            live_log += line;
            live_log += '\n';
        });

    const auto warning_at = live_log.find("will move the active configuration");
    REQUIRE(warning_at != std::string::npos);
    // The fixture's preinst performs the move, so the confirmation of a
    // predicted migration is silence; what must be there is the warning,
    // and it must arrive through the caller's own channel.
    CHECK(live_log.find("component.conf-old") != std::string::npos);
}

namespace {

struct CandidateInventoryWorld {
    TempRoot root;
    ComponentIpkStore store{root.path / "components", "nfqws2-keenetic"};
    std::vector<std::vector<std::string>> commands;
    std::string listing{"./opt/etc/nfqws2/new-file\n"};
    ExecCaptureResult outer_result;
    ExecCaptureResult list_result;
    bool data_present{true};
    bool data_symlink{false};
    bool throw_listing{false};

    CandidateInventoryWorld() {
        const std::string bytes = "verified candidate archive";
        store.adopt(IpkSlot::candidate, bytes,
                    ScriptedWorld::entry("1.2.5", bytes));
        outer_result.exit_code = 0;
        list_result.exit_code = 0;
    }

    PackagePathList inventory() {
        ComponentPackageTransaction transaction(
            options_for(root), store,
            [this](const std::vector<std::string>& argv, SafeExecTimeouts,
                   const fs::path& cwd) {
                commands.push_back(argv);
                REQUIRE(cwd.empty());
                REQUIRE(argv[0] == "/opt/bin/tar");
                if (argv[1] == "-xzf") {
                    REQUIRE(argv.size() == 5U);
                    CHECK(argv[2] == store.ipk_path(IpkSlot::candidate).string());
                    CHECK(argv[3] == "-C");
                    const fs::path stage = argv[4];
                    CHECK(stage == store.directory() / "staging");
                    if (data_present) {
                        if (data_symlink) {
                            write_file(root.path / "foreign-data", "untouched");
                            fs::create_symlink(root.path / "foreign-data",
                                               stage / "data.tar.gz");
                        } else {
                            write_file(stage / "data.tar.gz", "data");
                        }
                    }
                    return outer_result;
                }
                REQUIRE(argv == std::vector<std::string>{
                                    "/opt/bin/tar", "-tzf",
                                    (store.directory() / "staging" /
                                     "data.tar.gz").string()});
                if (throw_listing) throw std::runtime_error("listing failed");
                auto result = list_result;
                result.stdout_output = listing;
                return result;
            });
        return transaction.candidate_data_paths();
    }
};

} // namespace

TEST_CASE("candidate inventory reads names without running scripts or extracting data") {
    CandidateInventoryWorld world;
    world.listing = "./\nopt/\n./opt/etc/\n./opt/etc/nfqws2/\n"
                    "./opt/etc/nfqws2/z-file\nopt/etc/nfqws2/a file\n"
                    "/opt/etc/nfqws2/z-file\n";
    const auto result = world.inventory();
    REQUIRE(result.complete);
    CHECK(result.error.empty());
    CHECK(result.paths == std::vector<std::string>{
                              "/opt/etc/nfqws2/a file",
                              "/opt/etc/nfqws2/z-file"});
    CHECK(world.commands.size() == 2U);
    CHECK_FALSE(fs::exists(world.store.directory() / "staging"));
    CHECK(world.store.inspect(IpkSlot::candidate).state == IpkSlotState::usable);
}

TEST_CASE("candidate inventory requires a currently verified slot and issues no command otherwise") {
    CandidateInventoryWorld world;
    SUBCASE("missing") { world.store.discard(IpkSlot::candidate); }
    SUBCASE("changed archive") {
        write_file(world.store.ipk_path(IpkSlot::candidate), "corrupted");
    }
    const auto result = world.inventory();
    CHECK_FALSE(result.complete);
    CHECK(result.paths.empty());
    CHECK_FALSE(result.error.empty());
    CHECK(world.commands.empty());
}

TEST_CASE("candidate inventory rejects unsafe member spellings without a partial result") {
    const std::vector<std::string> unsafe{
        "../opt/file", "opt/../file", "/etc/file", "etc/file",
        "opt//file", "opt/./file", "opt/dir/../../file", "opt",
        "opt/file\tname", std::string("opt/file\0name", 13U),
        "opt/file\\nname", "opt/../../etc/", "/etc/", ""};
    for (const auto& member : unsafe) {
        CandidateInventoryWorld world;
        world.listing = "opt/valid\n" + member + "\n";
        const auto result = world.inventory();
        CAPTURE(member);
        CHECK_FALSE(result.complete);
        CHECK(result.paths.empty());
        CHECK_FALSE(result.error.empty());
        CHECK_FALSE(fs::exists(world.store.directory() / "staging"));
    }
}

TEST_CASE("candidate inventory bounds member count length and total output") {
    CandidateInventoryWorld world;
    SUBCASE("too many unique files") {
        world.listing.clear();
        for (std::size_t index = 0; index <= kComponentMaxPathCount; ++index)
            world.listing += "opt/file-" + std::to_string(index) + "\n";
    }
    SUBCASE("too long path") {
        world.listing = "opt/" + std::string(kComponentMaxPathLength, 'x') + "\n";
    }
    SUBCASE("oversized output even with duplicate names") {
        world.listing.clear();
        while (world.listing.size() <=
               kComponentMaxPathCount * (kComponentMaxPathLength + 3U))
            world.listing += "opt/file\n";
    }
    SUBCASE("directory-only output") { world.listing = "./\nopt/\nopt/etc/\n"; }
    SUBCASE("empty output") { world.listing.clear(); }
    const auto result = world.inventory();
    CHECK_FALSE(result.complete);
    CHECK(result.paths.empty());
    CHECK_FALSE(result.error.empty());
    CHECK_FALSE(fs::exists(world.store.directory() / "staging"));
}

TEST_CASE("candidate inventory accepts the exact unique-path limit") {
    CandidateInventoryWorld world;
    world.listing.clear();
    for (std::size_t index = 0; index < kComponentMaxPathCount; ++index)
        world.listing += "opt/file-" + std::to_string(index) + "\n";
    world.listing += "./opt/file-0\n";
    const auto result = world.inventory();
    CHECK(result.complete);
    CHECK(result.paths.size() == kComponentMaxPathCount);
}

TEST_CASE("candidate inventory needs a regular data archive") {
    CandidateInventoryWorld world;
    SUBCASE("missing data") { world.data_present = false; }
    SUBCASE("symlink data") { world.data_symlink = true; }
    const auto result = world.inventory();
    CHECK_FALSE(result.complete);
    CHECK(result.paths.empty());
    CHECK_FALSE(result.error.empty());
    CHECK(world.commands.size() == 1U);
    CHECK_FALSE(fs::exists(world.store.directory() / "staging"));
    if (world.data_symlink) CHECK(fs::is_regular_file(world.root.path / "foreign-data"));
}

TEST_CASE("candidate inventory treats command uncertainty as incomplete and cleans scratch") {
    CandidateInventoryWorld world;
    SUBCASE("outer failure") { world.outer_result.exit_code = 1; }
    SUBCASE("outer timeout") { world.outer_result.timed_out = true; }
    SUBCASE("outer termination uncertain") { world.outer_result.termination_uncertain = true; }
    SUBCASE("outer output truncated") { world.outer_result.truncated = true; }
    SUBCASE("listing failure") { world.list_result.exit_code = 1; }
    SUBCASE("listing timeout") { world.list_result.timed_out = true; }
    SUBCASE("listing termination uncertain") { world.list_result.termination_uncertain = true; }
    SUBCASE("listing output truncated") { world.list_result.truncated = true; }
    SUBCASE("listing throws") { world.throw_listing = true; }
    const auto result = world.inventory();
    CHECK_FALSE(result.complete);
    CHECK(result.paths.empty());
    CHECK_FALSE(result.error.empty());
    CHECK_FALSE(fs::exists(world.store.directory() / "staging"));
    CHECK(world.store.inspect(IpkSlot::candidate).state == IpkSlotState::usable);
}

} // namespace keen_pbr3
