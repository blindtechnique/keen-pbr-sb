#ifdef WITH_API

#include <doctest/doctest.h>
#include <httplib.h>
#include <nlohmann/json.hpp>

#include "api_context_test_support.hpp"
#include "api/handler_nfqws.hpp"
#include "api/sse_broadcaster.hpp"
#include "crypto/sha256.hpp"
#include "update/component_ipk_store.hpp"
#include "util/nfqws_validator.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>
#include <unistd.h>

namespace keen_pbr3 {
namespace {

class NfqwsApiTemporaryFile {
public:
    NfqwsApiTemporaryFile() {
        path = "/tmp/keen-pbr-nfqws-api-" + std::to_string(::getpid()) +
               ".conf";
        std::ofstream output(path, std::ios::trunc);
        REQUIRE(output.good());
        output << "original-live-bytes\n";
    }

    ~NfqwsApiTemporaryFile() {
        std::error_code error;
        std::filesystem::remove(path, error);
    }

    std::string read() const {
        std::ifstream input(path);
        return {std::istreambuf_iterator<char>(input),
                std::istreambuf_iterator<char>()};
    }

    std::string path;
};

} // namespace

TEST_CASE("nfqws removed reload is rejected before service or firewall mutation") {
    test_support::EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", test_support::missing_auth_path());
    NfqwsApiTemporaryFile live;
    SseBroadcaster broadcaster;
    auto context = test_support::make_minimal_api_context(
        broadcaster, "/tmp/keen-pbr-nfqws-api-service-context.json");
    std::size_t refresh_calls = 0;
    context.request_netfilter_runtime_refresh_fn = [&]() {
        ++refresh_calls;
        return true;
    };
    std::size_t restart_calls = 0;
    NfqwsApplyStrategyTestHooks hooks;
    hooks.restart = [&](int& status) {
        ++restart_calls;
        status = 0;
        return std::string{};
    };
    ApiServer server(ApiConfig{});
    register_nfqws_handler_for_test(server, context, std::move(hooks));
    const int port = server.start_on_loopback_for_testing();
    httplib::Client client("127.0.0.1", port);
    for (const auto* command : {"reload", "", "unknown"}) {
        const auto response = client.Post(
            "/api/nfqws",
            nlohmann::json{{"action", "service"}, {"command", command}}.dump(),
            "application/json");
        REQUIRE(response != nullptr);
        CHECK(response->status == 400);
        CHECK(response->body.find("unsupported nfqws service command") !=
              std::string::npos);
    }
    server.stop();
    CHECK(refresh_calls == 0U);
    CHECK(restart_calls == 0U);
    CHECK(live.read() == "original-live-bytes\n");
}

TEST_CASE("nfqws apply rejects an invalid candidate before every mutation") {
    test_support::EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", test_support::missing_auth_path());
    NfqwsApiTemporaryFile live;
    SseBroadcaster broadcaster;
    auto context = test_support::make_minimal_api_context(
        broadcaster, "/tmp/keen-pbr-nfqws-api-context.json");

    std::size_t validation_calls = 0;
    std::size_t provision_calls = 0;
    std::size_t write_calls = 0;
    std::size_t restart_calls = 0;
    NfqwsApplyStrategyTestHooks hooks;
    hooks.installed = [] { return true; };
    hooks.validate = [&](const std::string& name, const std::string& content) {
        ++validation_calls;
        CHECK(name == "candidate");
        CHECK(content.find("--filter-tcp=") != std::string::npos);
        return std::vector<ConfigValidationIssue>{
            {"NFQWS_ARGS/--filter-tcp", "port filter must not be empty"}};
    };
    hooks.provision = [&](const std::string&) {
        ++provision_calls;
        return NfqwsStrategyAssetSync{};
    };
    hooks.write_active = [&](const std::string& content) {
        ++write_calls;
        std::ofstream output(live.path, std::ios::trunc);
        output << content;
        return NfqwsFileWriteResult{};
    };
    hooks.restart = [&](int& status) {
        ++restart_calls;
        status = 0;
        return std::string("restarted\n");
    };

    ApiServer server(ApiConfig{});
    register_nfqws_handler_for_test(server, context, std::move(hooks));
    const int port = server.start_on_loopback_for_testing();
    httplib::Client client("127.0.0.1", port);
    const auto request = nlohmann::json{
        {"action", "apply_strategy"},
        {"name", "candidate"},
        {"content", "NFQWS_ARGS=\"--filter-tcp= --lua-desync=fake\"\n"},
    };
    const auto response =
        client.Post("/api/nfqws", request.dump(), "application/json");
    server.stop();

    REQUIRE(response != nullptr);
    CHECK(response->status == 400);
    const auto payload = nlohmann::json::parse(response->body);
    CHECK(payload.at("saved") == false);
    CHECK(payload.at("applied") == false);
    REQUIRE(payload.at("validation_errors").size() == 1U);
    CHECK(payload.at("validation_errors")[0].at("path") ==
          "NFQWS_ARGS/--filter-tcp");
    CHECK(validation_calls == 1U);
    CHECK(provision_calls == 0U);
    CHECK(write_calls == 0U);
    CHECK(restart_calls == 0U);
    CHECK(live.read() == "original-live-bytes\n");
}

TEST_CASE("nfqws apply rejects unsafe writable before provision write or restart") {
    // The previous case has already stopped its server, so reusing slot 7 is
    // safe and stays within the helper's supported 0..7 range.
    test_support::EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", test_support::missing_auth_path());
    NfqwsApiTemporaryFile live;
    SseBroadcaster broadcaster;
    auto context = test_support::make_minimal_api_context(
        broadcaster, "/tmp/keen-pbr-nfqws-api-writable-context.json");

    std::size_t validation_calls = 0;
    std::size_t provision_calls = 0;
    std::size_t write_calls = 0;
    std::size_t restart_calls = 0;
    NfqwsApplyStrategyTestHooks hooks;
    hooks.installed = [] { return true; };
    hooks.validate = [&](const std::string&, const std::string& content) {
        ++validation_calls;
        return validate_nfqws_candidate(content);
    };
    hooks.provision = [&](const std::string&) {
        ++provision_calls;
        return NfqwsStrategyAssetSync{};
    };
    hooks.write_active = [&](const std::string&) {
        ++write_calls;
        return NfqwsFileWriteResult{};
    };
    hooks.restart = [&](int& status) {
        ++restart_calls;
        status = 0;
        return std::string("restarted\n");
    };

    ApiServer server(ApiConfig{});
    register_nfqws_handler_for_test(server, context, std::move(hooks));
    const int port = server.start_on_loopback_for_testing();
    httplib::Client client("127.0.0.1", port);
    for (const auto& base_args : {
             std::string("--writable=/tmp/attacker"),
             std::string("--writable=/var/run/keen-pbr-nfqws ") +
                 "--writable=/var/run/keen-pbr-nfqws",
         }) {
        const auto request = nlohmann::json{
            {"action", "apply_strategy"},
            {"name", "candidate"},
            {"content",
             "NFQWS_BASE_ARGS=\"" + base_args + "\"\n"
             "NFQWS_ARGS=\"--filter-tcp=443 --lua-desync=fake\"\n"},
        };
        const auto response =
            client.Post("/api/nfqws", request.dump(), "application/json");
        REQUIRE(response != nullptr);
        CHECK(response->status == 400);
    }
    server.stop();

    CHECK(validation_calls == 2U);
    CHECK(provision_calls == 0U);
    CHECK(write_calls == 0U);
    CHECK(restart_calls == 0U);
    CHECK(live.read() == "original-live-bytes\n");
}

TEST_CASE("successful nfqws apply requests the coalesced PPE firewall reconcile") {
    test_support::EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", test_support::missing_auth_path());
    SseBroadcaster broadcaster;
    auto context = test_support::make_minimal_api_context(
        broadcaster, "/tmp/keen-pbr-nfqws-api-ppe-context.json");

    std::size_t refresh_requests = 0;
    context.request_netfilter_runtime_refresh_fn = [&]() {
        ++refresh_requests;
        return true;
    };
    NfqwsApplyStrategyTestHooks hooks;
    hooks.installed = [] { return true; };
    hooks.validate = [](const std::string&, const std::string&) {
        return std::vector<ConfigValidationIssue>{};
    };
    hooks.provision = [](const std::string&) {
        return NfqwsStrategyAssetSync{};
    };
    hooks.write_active = [](const std::string&) {
        return NfqwsFileWriteResult{};
    };
    hooks.restart = [](int& status) {
        status = 0;
        return std::string("restarted\n");
    };

    ApiServer server(ApiConfig{});
    register_nfqws_handler_for_test(server, context, std::move(hooks));
    const int port = server.start_on_loopback_for_testing();
    httplib::Client client("127.0.0.1", port);
    const auto response = client.Post(
        "/api/nfqws",
        nlohmann::json{
            {"action", "apply_strategy"},
            {"name", "candidate"},
            {"content",
             "NFQWS_ARGS=\"--filter-tcp=443 --lua-desync=fake\"\n"},
        }
            .dump(),
        "application/json");
    server.stop();

    REQUIRE(response != nullptr);
    REQUIRE(response->status == 200);
    const auto payload = nlohmann::json::parse(response->body);
    CHECK(payload.at("ok") == true);
    CHECK(payload.at("firewall_reconcile_pending") == true);
    CHECK(refresh_requests == 1U);
}

TEST_CASE("nfqws guarded upgrade acquires the lease before every mutation") {
    test_support::EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", test_support::missing_auth_path());
    SseBroadcaster broadcaster;
    auto context = test_support::make_minimal_api_context(
        broadcaster, "/tmp/keen-pbr-nfqws-api-lease-context.json");

    std::vector<std::string> operations;
    std::size_t refresh_requests = 0;
    context.request_netfilter_runtime_refresh_fn = [&]() {
        ++refresh_requests;
        return true;
    };
    context.maintenance_lease_factory_fn =
        [&operations](std::string operation)
            -> std::unique_ptr<MaintenanceLease> {
        operations.push_back(operation);
        throw MaintenanceLockError(
            MaintenanceLockErrorKind::busy,
            "another keen-pbr update or lifecycle operation is active",
            75);
    };

    ApiServer server(ApiConfig{});
    register_nfqws_handler_for_test(server, context, {});
    const int port = server.start_on_loopback_for_testing();
    httplib::Client client("127.0.0.1", port);
    const auto status_response = client.Get("/api/nfqws");
    const auto service_response = client.Get("/api/nfqws/service");
    const auto response = client.Post(
        "/api/nfqws",
        nlohmann::json{{"action", "upgrade"}}.dump(),
        "application/json");
    server.stop();

    REQUIRE(status_response != nullptr);
    REQUIRE(status_response->status == 200);
    const auto status_payload =
        nlohmann::json::parse(status_response->body);
    REQUIRE(service_response != nullptr);
    REQUIRE(service_response->status == 200);
    const auto service = nlohmann::json::parse(service_response->body);
    REQUIRE(service.size() == 4);
    for (const auto* key : {"installed", "running", "process_running", "queue_active"}) {
        CHECK(service.at(key) == status_payload.at(key));
    }
    CHECK(service.at("running") == (service.at("process_running").get<bool>() &&
                                    service.at("queue_active").get<bool>()));
    const auto& capability = status_payload.at("upgrade_capability");
    CHECK(capability.at("available").get<bool>());
    CHECK(capability.at("mode") == "guarded_opkg");
    CHECK_FALSE(capability.at("exact_previous_ipk").get<bool>());
    // The path verifies every target against the feed index; what it cannot
    // promise without the store is an exact copy of the installed version.
    CHECK(capability.at("verified_target_ipk").get<bool>());
    CHECK_FALSE(capability.at("exact_opkg_metadata_rollback").get<bool>());
    // The daemon acts on an interrupted journal at startup; what it decided
    // last time (if ever) rides along for the page.
    CHECK(capability.at("boot_recovery").get<bool>());
    CHECK(capability.contains("boot_recovery_last"));
    CHECK_FALSE(capability.at("limitation").get<std::string>().empty());
    CHECK_FALSE(status_payload.at("restore_capability")
                    .at("exact_package_state")
                    .get<bool>());

    REQUIRE(response != nullptr);
    CHECK(response->status == 409);
    const auto payload = nlohmann::json::parse(response->body);
    CHECK(payload.at("error").get<std::string>().find("active") !=
          std::string::npos);
    // The held lease refuses before backup, journal, opkg and the mutation-side
    // netfilter guard. The named operation is retained for lock diagnostics.
    REQUIRE(operations.size() == 1U);
    CHECK(operations.front() == "nfqws-upgrade");
    CHECK(refresh_requests == 0U);
}

TEST_CASE("post-opkg footprint faults require captured-file recovery") {
    PackageFootprint before;
    before.files.push_back(PackageFileState{
        "/opt/usr/bin/nfqws2", true, false, std::string(64U, 'a')});
    before.present_count = 1U;

    SUBCASE("the observer throws after package mutation") {
        const auto assessment =
            assess_nfqws_post_upgrade_footprint_for_testing(
                before, []() -> PackageFootprint {
                    throw ApiError(
                        "cannot establish the post-opkg footprint", 409);
                });
        CHECK(assessment.recovery_required);
        CHECK(assessment.binary_outcome ==
              PackageBinaryOutcome::indeterminate);
        CHECK(assessment.error.find("post-opkg footprint") !=
              std::string::npos);
    }

    SUBCASE("the observer returns bounded but incomplete evidence") {
        const auto assessment =
            assess_nfqws_post_upgrade_footprint_for_testing(
                before, [] {
                    PackageFootprint incomplete;
                    incomplete.complete = false;
                    incomplete.errors.emplace_back(
                        "/opt/usr/bin/nfqws2");
                    return incomplete;
                });
        CHECK(assessment.recovery_required);
        CHECK(assessment.binary_outcome ==
              PackageBinaryOutcome::indeterminate);
        CHECK(assessment.error ==
              "post-upgrade package footprint is incomplete");
    }
}

namespace {

// A feed index and a fake opkg for the package sequence, so the seam tests
// drive the same verification path production does without a network or a
// package manager.
struct NfqwsPackageFixture {
    std::filesystem::path root;
    std::string served_bytes;
    std::string served_filename;
    std::vector<std::vector<std::string>> commands;
    std::vector<SafeExecTimeouts> deadlines;

    NfqwsPackageFixture() {
        std::string pattern = "/tmp/keen-pbr-nfqws-pkg-XXXXXX";
        REQUIRE(::mkdtemp(&pattern[0]) != nullptr);
        root = pattern;
    }
    ~NfqwsPackageFixture() {
        std::error_code error;
        std::filesystem::remove_all(root, error);
    }

    static std::string digest(const std::string& bytes) {
        Sha256 hasher;
        hasher.update(bytes);
        return hasher.hex_digest();
    }

    std::string store_root() const { return (root / "components").string(); }
    std::string feed_list() const { return (root / "feed-list").string(); }

    // Scripted-install paths inside the fixture root, so a test can never
    // rename anything outside its own directory. The init script itself is
    // absent unless a test lays it, which mirrors a build machine.
    // Every path the scripted flow may read or rename lives inside the
    // fixture root. Leaving config_file at its production default would
    // point a unit test at the live /opt/etc/nfqws2 of whatever machine ran
    // it, and the migration evidence is read by existence.
    ScriptedInstallPaths scripted_paths() const {
        ScriptedInstallPaths paths;
        paths.init_script = root / "init.d" / "S51nfqws2";
        paths.held_init_script = root / "init.d" / ".S51nfqws2.kpbr-held";
        paths.config_file = root / "etc" / "component.conf";
        paths.migrated_config_file = root / "etc" / "component.conf-old";
        return paths;
    }
    void lay_config(const std::string& body) const {
        std::filesystem::create_directories(root / "etc");
        std::ofstream file(root / "etc" / "component.conf", std::ios::trunc);
        file << body;
    }
    void lay_init_script() {
        std::filesystem::create_directories(root / "init.d");
        std::ofstream file(root / "init.d" / "S51nfqws2", std::ios::trunc);
        file << "#!/bin/sh\nexit 0\n";
    }

    void serve(const std::string& version, const std::string& bytes) {
        served_bytes = bytes;
        served_filename = "nfqws2-keenetic_" + version + "_all_entware.ipk";
        std::ofstream feed(feed_list(), std::ios::trunc);
        feed << "Package: nfqws2-keenetic\nVersion: " << version
             << "\nArchitecture: all\nFilename: " << served_filename
             << "\nSize: " << bytes.size() << "\nSHA256sum: " << digest(bytes)
             << "\nDescription: test\n\n";
    }

    // Retain `version` as the store's current slot, the way a finished
    // earlier transaction would have left it.
    void retain_current(const std::string& version, const std::string& bytes) {
        ComponentIpkStore store(store_root(), "nfqws2-keenetic");
        FeedPackageEntry entry;
        entry.package = "nfqws2-keenetic";
        entry.version = version;
        entry.filename = "nfqws2-keenetic_" + version + "_all_entware.ipk";
        entry.size = bytes.size();
        entry.sha256 = digest(bytes);
        store.adopt(IpkSlot::current, bytes, entry);
    }

    // `install_outcome` shapes the result of the opkg command that mutates
    // the package - the scripted `-o` unpack, or the plain install when a
    // test disables the scripted path; every other command behaves like a
    // healthy opkg, and tar and the shell behave like a package whose
    // archive and scripts cooperate.
    std::vector<std::filesystem::path> working_directories;
    // The commands the shell was asked to run, as "<script-name> <arg>".
    std::vector<std::string> script_runs;
    // Scripted-flow shaping: a package whose archive cannot be opened
    // (scripted_supported = false) forces the plain-install fallback; a
    // tar that times out (tar_times_out) must NOT - a second package
    // manager on an unproven process tree is refused.
    bool scripted_supported{true};
    bool tar_times_out{false};
    bool with_preinst{true};
    bool with_postinst{true};
    int preinst_exit{0};
    int postinst_exit{0};
    std::function<ExecCaptureResult(const std::vector<std::string>&,
                                    SafeExecTimeouts,
                                    const std::filesystem::path&)>
    executor(std::function<ExecCaptureResult()> install_outcome) {
        return [this, install_outcome](const std::vector<std::string>& argv,
                                       SafeExecTimeouts timeout,
                                       const std::filesystem::path& cwd) {
            commands.push_back(argv);
            deadlines.push_back(timeout);
            working_directories.push_back(cwd);
            feed_conf_present_at_command.push_back(
                std::filesystem::exists(root / "feed.conf"));
            ExecCaptureResult execution;
            REQUIRE(argv.size() >= 2U);
            if (argv[0] == "/opt/bin/tar") {
                REQUIRE(argv.size() == 5U);
                const std::filesystem::path source = argv[2];
                const std::filesystem::path target = argv[4];
                if (source.extension() == ".ipk") {
                    if (tar_times_out) {
                        execution.exit_code = -1;
                        execution.timed_out = true;
                        return execution;
                    }
                    if (scripted_supported) {
                        std::ofstream file(target / "control.tar.gz",
                                           std::ios::trunc);
                        file << "control";
                    }
                    execution.exit_code = scripted_supported ? 0 : 1;
                    return execution;
                }
                if (with_preinst) {
                    std::ofstream file(target / "preinst", std::ios::trunc);
                    file << "#!/bin/sh\n";
                }
                if (with_postinst) {
                    std::ofstream file(target / "postinst", std::ios::trunc);
                    file << "#!/bin/sh\n";
                }
                execution.exit_code = 0;
                return execution;
            }
            if (argv[0] == "/opt/bin/sh") {
                REQUIRE(argv.size() == 3U);
                const std::filesystem::path script = argv[1];
                script_runs.push_back(script.filename().string() + " " +
                                      argv[2]);
                execution.exit_code = script.filename() == "preinst"
                                          ? preinst_exit
                                          : postinst_exit;
                return execution;
            }
            if (argv[1] == "update") {
                execution.exit_code = 0;
                execution.stdout_output = "feed updated\n";
                return execution;
            }
            if (argv[1] == "download") {
                // opkg writes into its working directory, which the
                // transaction must have pointed at the store's staging.
                REQUIRE_FALSE(cwd.empty());
                std::ofstream file(cwd / served_filename,
                                   std::ios::binary | std::ios::trunc);
                file << served_bytes;
                execution.exit_code = 0;
                return execution;
            }
            if (argv[1] == "install" && argv.size() >= 3 &&
                argv[2] == "ca-certificates") {
                // The HTTPS prerequisites of a fresh install.
                CHECK(argv == std::vector<std::string>{
                                  "/opt/bin/opkg", "install",
                                  "ca-certificates", "wget-ssl"});
                execution.exit_code = deps_exit;
                execution.stdout_output = "Installing wget-ssl\n";
                return execution;
            }
            if (argv[1] == "remove") {
                // wget-nossl removal is best effort; a router without it
                // answers non-zero and that must not fail the install. The
                // component removal (the install's rollback) also lands
                // here when an action-level test drives it.
                REQUIRE(argv.size() == 3U);
                CHECK((argv[2] == "wget-nossl" ||
                       argv[2] == "nfqws2-keenetic"));
                execution.exit_code = argv[2] == "wget-nossl" ? 1 : 0;
                execution.stdout_output = "Removing " + argv[2] + "\n";
                return execution;
            }
            // The mutating opkg command: the scripted unpack (`opkg -o /
            // -f ... install`) or the plain fallback install.
            if (argv[1] == "install" || (argv.size() >= 6 && argv[1] == "-o"))
                return install_outcome();
            FAIL("unexpected package command " << argv[1]);
            return execution;
        };
    }

    int deps_exit{0};
    // Whether the feed definition existed at the moment of each command -
    // the https-first order is about WHEN the conf exists, not only that it
    // does at the end.
    std::vector<bool> feed_conf_present_at_command;

    std::string feed_conf() const { return (root / "feed.conf").string(); }
    std::string read_feed_conf() const {
        std::ifstream input(root / "feed.conf", std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(input)),
                           std::istreambuf_iterator<char>());
    }
};

constexpr const char* kTestFeedConfContent =
    "src/gz nfqws2-keenetic https://nfqws.github.io/nfqws2-keenetic/all\n";

} // namespace

TEST_CASE("nfqws opkg upgrade uses fixed argv and classifies timeout as unknown") {
    NfqwsPackageFixture fixture;
    fixture.retain_current("1.2.4", "bytes of 1.2.4");
    fixture.serve("1.2.5", "bytes of 1.2.5");
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([] {
            ExecCaptureResult execution;
            execution.exit_code = -1;
            execution.stdout_output = "maintainer script started\n";
            execution.timed_out = true;
            return execution;
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths());

    // update, download, the two script extractions, preinst, and the
    // scripted unpack that timed out; postinst never ran on top of an
    // unpack whose outcome is unknown.
    REQUIRE(fixture.commands.size() == 6U);
    CHECK(fixture.commands[0] ==
          std::vector<std::string>{"/opt/bin/opkg", "update"});
    // opkg writes the download into its working directory, so the child is
    // moved into the store's staging directory with chdir - not with a
    // `sh -c 'cd ...'` wrapper, which on KeeneticOS reaches the NDM shell
    // wrapper and loses every positional parameter.
    CHECK(fixture.commands[1] == std::vector<std::string>{
                                     "/opt/bin/opkg", "download",
                                     "nfqws2-keenetic"});
    REQUIRE(fixture.working_directories.size() == 6U);
    CHECK(fixture.working_directories[0].empty());
    CHECK(fixture.working_directories[1] ==
          std::filesystem::path(fixture.store_root()) / "nfqws2-keenetic" /
              "staging");
    CHECK(fixture.working_directories[5].empty());
    CHECK(fixture.commands[2][0] == "/opt/bin/tar");
    CHECK(fixture.commands[3][0] == "/opt/bin/tar");
    CHECK(fixture.commands[4][0] == "/opt/bin/sh");
    CHECK(fixture.script_runs ==
          std::vector<std::string>{"preinst upgrade"});
    // Installed from the verified file, not from whatever the feed serves
    // by the time opkg looks again - unpacked with the maintainer scripts
    // suppressed and opkg's real configuration named explicitly.
    CHECK(fixture.commands[5] == std::vector<std::string>{
                                     "/opt/bin/opkg", "-o", "/", "-f",
                                     "/opt/etc/opkg.conf", "install",
                                     fixture.store_root() +
                                         "/nfqws2-keenetic/candidate.ipk"});
    REQUIRE(fixture.deadlines.size() == 6U);
    for (const auto& deadline : fixture.deadlines) {
        CHECK(deadline.timeout == std::chrono::minutes{10});
        CHECK(deadline.kill_grace == std::chrono::seconds{5});
    }
    CHECK(result.upgrade_started);
    CHECK(result.scripted);
    CHECK_FALSE(result.scripted_ok);
    CHECK(result.init_restored);
    CHECK(result.previous_exact);
    CHECK(result.target_version == "1.2.5");
    CHECK(result.timed_out);
    CHECK_FALSE(result.termination_uncertain);
    CHECK(result.status != 0);
    CHECK(result.output.find("outcome is unknown") != std::string::npos);

    std::size_t recovery_calls = 0;
    const auto guarded = guard_nfqws_post_mutation_for_testing(
        [&] { return result.status != 0 || result.timed_out; },
        [&] {
            ++recovery_calls;
            return true;
        });
    CHECK(guarded.operation_completed);
    CHECK(guarded.component_broken);
    CHECK(guarded.recovery_attempted);
    CHECK(guarded.rolled_back);
    CHECK(recovery_calls == 1U);
}

TEST_CASE("nfqws opkg upgrade refuses a target the feed index does not vouch for") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.5", "bytes of 1.2.5");
    // Same size as the feed promised, other content: the one tampering the
    // size check cannot catch, so this exercises the SHA-256 refusal.
    fixture.served_bytes = "bytes of 1.2.X";
    REQUIRE(fixture.served_bytes.size() == std::string("bytes of 1.2.5").size());
    bool install_ran = false;
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([&] {
            install_ran = true;
            return ExecCaptureResult{};
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list());

    CHECK_FALSE(install_ran);
    CHECK_FALSE(result.upgrade_started);
    CHECK(result.status != 0);
    CHECK(result.output.find("refused") != std::string::npos);
    CHECK(fixture.commands.size() == 2U);
    // No exact copy of 1.2.4 could be retained either: the feed serves
    // only 1.2.5.
    CHECK_FALSE(result.previous_exact);
}

TEST_CASE("nfqws upgrade prepared-hook refusal preserves process uncertainty") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.5", "bytes of 1.2.5");
    bool install_ran = false;
    bool prepared_ran = false;
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([&] {
            install_ran = true;
            return ExecCaptureResult{};
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths(), {}, [&](bool& termination_uncertain) {
            prepared_ran = true;
            termination_uncertain = true;
            return false;
        });

    CHECK(prepared_ran);
    CHECK(result.termination_uncertain);
    CHECK_FALSE(install_ran);
    CHECK_FALSE(result.upgrade_started);
    CHECK(result.status != 0);
    CHECK(fixture.commands.size() == 2U);
    CHECK(fixture.script_runs.empty());
    CHECK_FALSE(should_clear_nfqws_upgrade_journal_for_testing(
        false, result.upgrade_started, false, result.termination_uncertain));
}

TEST_CASE("nfqws opkg upgrade retains the installed ipk while the feed still serves it") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.4", "bytes of 1.2.4");
    bool install_ran = false;
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([&] {
            install_ran = true;
            return ExecCaptureResult{};
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list());

    CHECK_FALSE(install_ran);
    CHECK_FALSE(result.upgrade_started);
    CHECK(result.up_to_date);
    CHECK(result.status == 0);
    CHECK(result.previous_exact);
    ComponentIpkStore store(fixture.store_root(), "nfqws2-keenetic");
    const auto current = store.inspect(IpkSlot::current);
    REQUIRE(current.state == IpkSlotState::usable);
    CHECK(current.retained->version == "1.2.4");
}

TEST_CASE("exact previous package reinstall is proven by opkg naming the version again") {
    NfqwsPackageFixture fixture;
    fixture.retain_current("1.2.4", "bytes of 1.2.4");
    std::string reported_version = "1.2.4";
    std::string output;
    const auto executor = fixture.executor([] {
        ExecCaptureResult execution;
        execution.exit_code = 0;
        execution.stdout_output = "Installing nfqws2-keenetic (1.2.4)\n";
        return execution;
    });

    SUBCASE("success") {
        CHECK(reinstall_exact_previous_nfqws_package_for_testing(
            executor, "1.2.4", [&] { return reported_version; },
            fixture.store_root(), output, fixture.scripted_paths()));
        // The reinstall runs scripted: extract, extract, preinst, the
        // exact-rollback unpack, postinst.
        REQUIRE(fixture.commands.size() == 5U);
        CHECK(fixture.commands[3] == std::vector<std::string>{
                                         "/opt/bin/opkg", "-o", "/", "-f",
                                         "/opt/etc/opkg.conf", "install",
                                         "--force-downgrade",
                                         "--force-reinstall",
                                         fixture.store_root() +
                                             "/nfqws2-keenetic/current.ipk"});
        CHECK(fixture.script_runs ==
              std::vector<std::string>{"preinst upgrade",
                                       "postinst configure"});
        CHECK(output.find("reported version matches") != std::string::npos);
    }
    SUBCASE("a failed postinst is a failed reinstall") {
        fixture.postinst_exit = 1;
        CHECK_FALSE(reinstall_exact_previous_nfqws_package_for_testing(
            executor, "1.2.4", [&] { return reported_version; },
            fixture.store_root(), output, fixture.scripted_paths()));
        CHECK(output.find("did not succeed") != std::string::npos);
    }
    SUBCASE("a package without usable scripts falls back to the plain reinstall") {
        fixture.scripted_supported = false;
        CHECK(reinstall_exact_previous_nfqws_package_for_testing(
            executor, "1.2.4", [&] { return reported_version; },
            fixture.store_root(), output, fixture.scripted_paths()));
        CHECK(output.find("Falling back to a plain opkg reinstall") !=
              std::string::npos);
        // One failed extraction attempt, then the plain flagged install.
        REQUIRE(fixture.commands.size() == 2U);
        CHECK(fixture.commands[1] == std::vector<std::string>{
                                         "/opt/bin/opkg", "install",
                                         "--force-downgrade",
                                         "--force-reinstall",
                                         fixture.store_root() +
                                             "/nfqws2-keenetic/current.ipk"});
    }
    SUBCASE("opkg success but the database names another version") {
        reported_version = "1.2.5";
        CHECK_FALSE(reinstall_exact_previous_nfqws_package_for_testing(
            executor, "1.2.4", [&] { return reported_version; },
            fixture.store_root(), output, fixture.scripted_paths()));
        CHECK(output.find("not proven restored") != std::string::npos);
    }
    SUBCASE("the store holds a different version than expected") {
        CHECK_FALSE(reinstall_exact_previous_nfqws_package_for_testing(
            executor, "1.2.3", [&] { return reported_version; },
            fixture.store_root(), output, fixture.scripted_paths()));
        CHECK(fixture.commands.empty());
    }
    SUBCASE("the pre-upgrade version was unknown") {
        CHECK_FALSE(reinstall_exact_previous_nfqws_package_for_testing(
            executor, "", [&] { return reported_version; },
            fixture.store_root(), output, fixture.scripted_paths()));
        CHECK(fixture.commands.empty());
    }
}

TEST_CASE("a fresh install prepares https, writes the feed and installs the verified file") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.4", "bytes of 1.2.4");
    bool package_installed = false;
    const auto result = run_nfqws_install_for_testing(
        fixture.executor([&] {
            package_installed = true;
            ExecCaptureResult execution;
            execution.exit_code = 0;
            execution.stdout_output = "Installing nfqws2-keenetic (1.2.4)\n";
            return execution;
        }),
        fixture.store_root(), fixture.feed_list(), fixture.feed_conf(), {},
        fixture.scripted_paths());

    CHECK(result.status == 0);
    CHECK(result.install_started);
    CHECK(package_installed);
    CHECK(result.target_version == "1.2.4");
    CHECK(result.feed_conf_written);
    CHECK(result.scripted);
    CHECK(result.scripted_ok);
    // The feed definition is exactly what the shell installer writes.
    CHECK(fixture.read_feed_conf() == kTestFeedConfContent);
    // Sequence: entware update, https deps, wget-nossl removal (best
    // effort), the transaction's own update, the download in staging, then
    // the scripted install of the verified file: the two script
    // extractions, preinst told this is an install, the script-free unpack,
    // postinst.
    REQUIRE(fixture.commands.size() == 10U);
    CHECK(fixture.commands[0] ==
          std::vector<std::string>{"/opt/bin/opkg", "update"});
    CHECK(fixture.commands[1][2] == "ca-certificates");
    CHECK(fixture.commands[2][1] == "remove");
    CHECK(fixture.commands[3] ==
          std::vector<std::string>{"/opt/bin/opkg", "update"});
    CHECK(fixture.commands[4][1] == "download");
    CHECK(fixture.commands[5][0] == "/opt/bin/tar");
    CHECK(fixture.commands[6][0] == "/opt/bin/tar");
    CHECK(fixture.commands[7][0] == "/opt/bin/sh");
    CHECK(fixture.commands[8] == std::vector<std::string>{
                                     "/opt/bin/opkg", "-o", "/", "-f",
                                     "/opt/etc/opkg.conf", "install",
                                     fixture.store_root() +
                                         "/nfqws2-keenetic/candidate.ipk"});
    CHECK(fixture.commands[9][0] == "/opt/bin/sh");
    CHECK(fixture.script_runs ==
          std::vector<std::string>{"preinst install",
                                   "postinst configure"});
    // The verified bytes are staged as the candidate; promotion to the
    // exact retained copy is the handler's step after verification.
    ComponentIpkStore store(fixture.store_root(), "nfqws2-keenetic");
    CHECK(store.inspect(IpkSlot::candidate).retained->version == "1.2.4");
}

TEST_CASE("an existing feed definition with custom content is left alone") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.4", "bytes of 1.2.4");
    const std::string mirror =
        "src/gz nfqws2-keenetic https://mirror.example/nfqws\n";
    {
        std::ofstream conf(fixture.feed_conf(), std::ios::binary);
        conf << mirror;
    }
    const auto result = run_nfqws_install_for_testing(
        fixture.executor([] {
            ExecCaptureResult execution;
            execution.exit_code = 0;
            return execution;
        }),
        fixture.store_root(), fixture.feed_list(), fixture.feed_conf(), {},
        fixture.scripted_paths());

    CHECK(result.install_started);
    CHECK_FALSE(result.feed_conf_written);
    CHECK(fixture.read_feed_conf() == mirror);
    CHECK(result.output.find("custom content") != std::string::npos);
}

TEST_CASE("a canonical feed definition is rewritten through the https-first order") {
    // An interrupted earlier install leaves the canonical conf with the
    // plain wget still installed, and a present https feed makes the whole
    // `opkg update` fail. The order must therefore be: remove ours, update,
    // deps, write ours back, update.
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.4", "bytes of 1.2.4");
    {
        std::ofstream conf(fixture.feed_conf(), std::ios::binary);
        conf << kTestFeedConfContent;
    }
    const auto result = run_nfqws_install_for_testing(
        fixture.executor([] {
            ExecCaptureResult execution;
            execution.exit_code = 0;
            return execution;
        }),
        fixture.store_root(), fixture.feed_list(), fixture.feed_conf(), {},
        fixture.scripted_paths());

    CHECK(result.install_started);
    CHECK(result.feed_conf_written);
    CHECK(fixture.read_feed_conf() == kTestFeedConfContent);
    // The order is the claim: our conf must be ABSENT while the stock
    // update, the https prerequisites and the wget-nossl removal run, and
    // present again from the second update on. A refactor that writes the
    // conf before the prerequisites would break exactly the interrupted-
    // install retry this order exists for.
    REQUIRE(fixture.feed_conf_present_at_command.size() == 10U);
    CHECK_FALSE(fixture.feed_conf_present_at_command[0]);
    CHECK_FALSE(fixture.feed_conf_present_at_command[1]);
    CHECK_FALSE(fixture.feed_conf_present_at_command[2]);
    for (std::size_t index = 3; index < 10U; ++index) {
        CHECK(fixture.feed_conf_present_at_command[index]);
    }
}

TEST_CASE("a prepared-hook refusal stops the install before opkg runs it") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.4", "bytes of 1.2.4");
    bool package_installed = false;
    std::string hook_target;
    const auto result = run_nfqws_install_for_testing(
        fixture.executor([&] {
            package_installed = true;
            return ExecCaptureResult{};
        }),
        fixture.store_root(), fixture.feed_list(), fixture.feed_conf(),
        [&](const std::string& target) {
            hook_target = target;
            return false;
        });
    CHECK(hook_target == "1.2.4");
    CHECK_FALSE(result.install_started);
    CHECK_FALSE(package_installed);
    CHECK(result.status != 0);
    CHECK(result.output.find("journal could not record") != std::string::npos);
}

TEST_CASE("failed https bootstrap restores the existing canonical feed") {
    NfqwsPackageFixture fixture;
    // The pre-existing no-LF form and its permissions must survive a failed
    // attempt, not merely be replaced with a new default feed definition.
    std::string original = kTestFeedConfContent;
    original.pop_back();
    {
        std::ofstream conf(fixture.feed_conf(), std::ios::binary);
        conf << original;
    }
    const auto original_permissions = std::filesystem::perms::owner_read |
                                      std::filesystem::perms::owner_write |
                                      std::filesystem::perms::group_read;
    std::filesystem::permissions(fixture.feed_conf(), original_permissions);

    std::string failed_command;
    std::size_t expected_commands = 0;
    SUBCASE("Entware update fails") {
        failed_command = "update";
        expected_commands = 1;
    }
    SUBCASE("HTTPS dependency installation fails") {
        failed_command = "install";
        expected_commands = 2;
    }
    SUBCASE("wget removal termination is uncertain") {
        failed_command = "remove";
        expected_commands = 3;
    }
    bool package_installed = false;
    const auto execute = fixture.executor([&] {
        package_installed = true;
        return ExecCaptureResult{};
    });
    const auto result = run_nfqws_install_for_testing(
        [&](const std::vector<std::string>& argv, SafeExecTimeouts timeouts,
            const std::filesystem::path& cwd) {
            auto execution = execute(argv, timeouts, cwd);
            if (argv[1] == failed_command) {
                execution.exit_code = 2;
                if (failed_command == "remove") {
                    execution.timed_out = true;
                    execution.termination_uncertain = true;
                }
            }
            return execution;
        },
        fixture.store_root(), fixture.feed_list(), fixture.feed_conf());

    CHECK(result.status != 0);
    CHECK_FALSE(result.install_started);
    CHECK_FALSE(package_installed);
    CHECK_FALSE(result.feed_conf_written);
    CHECK(fixture.commands.size() == expected_commands);
    for (bool present : fixture.feed_conf_present_at_command) {
        CHECK_FALSE(present);
    }
    CHECK(fixture.read_feed_conf() == original);
    CHECK(std::filesystem::status(fixture.feed_conf()).permissions() ==
          original_permissions);
}

TEST_CASE("failed https prerequisites stop the install before the component is touched") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.4", "bytes of 1.2.4");
    fixture.deps_exit = 2;
    bool package_installed = false;
    const auto result = run_nfqws_install_for_testing(
        fixture.executor([&] {
            package_installed = true;
            return ExecCaptureResult{};
        }),
        fixture.store_root(), fixture.feed_list(), fixture.feed_conf());

    CHECK(result.status != 0);
    CHECK_FALSE(result.install_started);
    CHECK_FALSE(package_installed);
    CHECK_FALSE(result.feed_conf_written);
    // Only entware update and the deps attempt ran.
    CHECK(fixture.commands.size() == 2U);
    CHECK(result.output.find("HTTPS prerequisites") != std::string::npos);
}

TEST_CASE("an install target the feed index does not vouch for is refused") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.4", "bytes of 1.2.4");
    fixture.served_bytes = "bytes of 1.2.X";
    REQUIRE(fixture.served_bytes.size() ==
            std::string("bytes of 1.2.4").size());
    bool package_installed = false;
    const auto result = run_nfqws_install_for_testing(
        fixture.executor([&] {
            package_installed = true;
            return ExecCaptureResult{};
        }),
        fixture.store_root(), fixture.feed_list(), fixture.feed_conf());

    CHECK(result.status != 0);
    CHECK_FALSE(result.install_started);
    CHECK_FALSE(package_installed);
    CHECK(result.output.find("refused") != std::string::npos);
    ComponentIpkStore store(fixture.store_root(), "nfqws2-keenetic");
    CHECK(store.inspect(IpkSlot::candidate).state == IpkSlotState::absent);
}

TEST_CASE("uncertain opkg termination forbids observation and recovery") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.5", "bytes of 1.2.5");
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([] {
            ExecCaptureResult execution;
            execution.exit_code = -1;
            execution.timed_out = true;
            execution.termination_uncertain = true;
            return execution;
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths());

    REQUIRE(result.upgrade_started);
    CHECK(result.timed_out);
    CHECK(result.termination_uncertain);
    CHECK(result.status != 0);
    CHECK(result.output.find("could not be proven fully terminated") !=
          std::string::npos);

    std::size_t recovery_calls = 0;
    const auto guarded = guard_nfqws_post_mutation_for_testing(
        [&] { return true; },
        [&] {
            ++recovery_calls;
            return true;
        },
        /*recovery_allowed=*/false);
    CHECK(guarded.operation_completed);
    CHECK(guarded.component_broken);
    CHECK_FALSE(guarded.recovery_attempted);
    CHECK_FALSE(guarded.rolled_back);
    CHECK(recovery_calls == 0U);
}

TEST_CASE("a scripted upgrade runs the package's scripts and reports who owns the start") {
    NfqwsPackageFixture fixture;
    fixture.retain_current("1.2.4", "bytes of 1.2.4");
    fixture.serve("1.2.5", "bytes of 1.2.5");
    fixture.lay_init_script();
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([] {
            ExecCaptureResult execution;
            execution.exit_code = 0;
            execution.stdout_output = "Installing to root...\n";
            return execution;
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths());

    CHECK(result.status == 0);
    CHECK(result.upgrade_started);
    CHECK(result.scripted);
    CHECK(result.scripted_ok);
    CHECK(result.init_restored);
    CHECK(fixture.script_runs ==
          std::vector<std::string>{"preinst upgrade", "postinst configure"});
    // The init script survived the held window.
    CHECK(std::filesystem::exists(fixture.root / "init.d" / "S51nfqws2"));
    CHECK_FALSE(std::filesystem::exists(fixture.root / "init.d" /
                                        ".S51nfqws2.kpbr-held"));
}

TEST_CASE("a package whose archive cannot be opened falls back to the plain install") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.5", "bytes of 1.2.5");
    fixture.scripted_supported = false;
    bool plain_install_ran = false;
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([&] {
            plain_install_ran = true;
            ExecCaptureResult execution;
            execution.exit_code = 0;
            return execution;
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths());

    CHECK(result.status == 0);
    CHECK(result.upgrade_started);
    CHECK_FALSE(result.scripted);
    CHECK(plain_install_ran);
    CHECK(result.output.find("Falling back to a plain opkg install") !=
          std::string::npos);
    // The fallback is the plain flagless install of the verified file.
    REQUIRE_FALSE(fixture.commands.empty());
    CHECK(fixture.commands.back() ==
          std::vector<std::string>{"/opt/bin/opkg", "install",
                                   fixture.store_root() +
                                       "/nfqws2-keenetic/candidate.ipk"});
    CHECK(fixture.script_runs.empty());
}

TEST_CASE("the upgrade's service stop runs in the old prerm's slot") {
    NfqwsPackageFixture fixture;
    fixture.retain_current("1.2.4", "bytes of 1.2.4");
    fixture.serve("1.2.5", "bytes of 1.2.5");
    fixture.lay_init_script();
    int stop_calls = 0;
    std::size_t commands_at_stop = 0;
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([] {
            ExecCaptureResult execution;
            execution.exit_code = 0;
            return execution;
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths(), [&](const ScriptedNoteSink& note) {
            ++stop_calls;
            commands_at_stop = fixture.commands.size();
            note("service stopped for the upgrade");
            return true;
        });

    CHECK(result.status == 0);
    CHECK(result.scripted);
    CHECK(result.scripted_ok);
    CHECK(stop_calls == 1);
    // update, download, two extractions, preinst - and only then the stop,
    // immediately before the unpack.
    CHECK(commands_at_stop == 5U);
    CHECK(result.output.find("service stopped for the upgrade") !=
          std::string::npos);
}

TEST_CASE("the transaction's own steps are logged where they happened") {
    // The operator log is read as a sequence. Collecting the transaction's
    // notes and appending them after every command the package manager
    // printed showed the stop below the unpack it ran before, which is the
    // one thing this log is supposed to make unambiguous.
    NfqwsPackageFixture fixture;
    fixture.retain_current("1.2.4", "bytes of 1.2.4");
    fixture.serve("1.2.5", "bytes of 1.2.5");
    fixture.lay_init_script();
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([] {
            ExecCaptureResult execution;
            execution.exit_code = 0;
            execution.stdout_output = "UNPACK-MARKER\n";
            return execution;
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths(), [](const ScriptedNoteSink& note) {
            note("STOP-MARKER");
            return true;
        });

    CHECK(result.scripted_ok);
    const auto stop_at = result.output.find("STOP-MARKER");
    const auto unpack_at = result.output.find("UNPACK-MARKER");
    REQUIRE(stop_at != std::string::npos);
    REQUIRE(unpack_at != std::string::npos);
    CHECK(stop_at < unpack_at);
}

TEST_CASE("a stop that fails refuses the unpack") {
    NfqwsPackageFixture fixture;
    fixture.retain_current("1.2.4", "bytes of 1.2.4");
    fixture.serve("1.2.5", "bytes of 1.2.5");
    fixture.lay_init_script();
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([]() -> ExecCaptureResult {
            FAIL("the unpack must not run after a failed stop");
            return {};
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths(),
        [&](const ScriptedNoteSink&) { return false; });

    CHECK(result.status != 0);
    CHECK(result.scripted);
    CHECK_FALSE(result.scripted_ok);
    CHECK(result.output.find("could not be proven stopped") !=
          std::string::npos);
}

TEST_CASE("an extraction that does not finish cleanly refuses the plain fallback") {
    NfqwsPackageFixture fixture;
    fixture.serve("1.2.5", "bytes of 1.2.5");
    fixture.tar_times_out = true;
    bool plain_install_ran = false;
    const auto result = run_nfqws_bounded_opkg_for_testing(
        fixture.executor([&] {
            plain_install_ran = true;
            return ExecCaptureResult{};
        }),
        "1.2.4", fixture.store_root(), fixture.feed_list(),
        fixture.scripted_paths());

    CHECK_FALSE(plain_install_ran);
    CHECK_FALSE(result.upgrade_started);
    CHECK(result.status != 0);
    CHECK(result.timed_out);
    CHECK(result.output.find("not falling back") != std::string::npos);
    // The last command issued is the tar that did not finish.
    REQUIRE_FALSE(fixture.commands.empty());
    CHECK(fixture.commands.back()[0] == "/opt/bin/tar");
}

TEST_CASE("an unclean extraction refuses the plain reinstall fallback too") {
    NfqwsPackageFixture fixture;
    fixture.retain_current("1.2.4", "bytes of 1.2.4");
    fixture.tar_times_out = true;
    std::string output;
    bool version_read = false;
    CHECK_FALSE(reinstall_exact_previous_nfqws_package_for_testing(
        fixture.executor([]() -> ExecCaptureResult {
            FAIL("no plain reinstall may run after an unclean extraction");
            return {};
        }),
        "1.2.4",
        [&] {
            version_read = true;
            return std::string("1.2.4");
        },
        fixture.store_root(), output, fixture.scripted_paths()));
    CHECK_FALSE(version_read);
    CHECK(output.find("not falling back") != std::string::npos);
}

TEST_CASE("nfqws journal remains degraded after file-only package recovery") {
    SUBCASE("a normal verified upgrade may clear its transaction") {
        CHECK(should_clear_nfqws_upgrade_journal_for_testing(
            /*component_broken=*/false,
            /*package_mutation_started=*/true,
            /*rolled_back=*/false,
            /*termination_uncertain=*/false));
    }

    SUBCASE("a quiesced feed update failure did not mutate the package") {
        CHECK(should_clear_nfqws_upgrade_journal_for_testing(
            /*component_broken=*/false,
            /*package_mutation_started=*/false,
            /*rolled_back=*/false,
            /*termination_uncertain=*/false));
    }

    SUBCASE("captured files do not roll back opkg metadata") {
        CHECK_FALSE(should_clear_nfqws_upgrade_journal_for_testing(
            /*component_broken=*/true,
            /*package_mutation_started=*/true,
            /*rolled_back=*/true,
            /*termination_uncertain=*/false));
    }

    SUBCASE("an exact reinstall of the previous ipk does") {
        CHECK(should_clear_nfqws_upgrade_journal_for_testing(
            /*component_broken=*/true,
            /*package_mutation_started=*/true,
            /*rolled_back=*/true,
            /*termination_uncertain=*/false,
            /*exact_rollback_verified=*/true));
        // But only when the captured files and runtime came back too; the
        // reinstall alone proves the package database, not the component.
        CHECK_FALSE(should_clear_nfqws_upgrade_journal_for_testing(
            /*component_broken=*/true,
            /*package_mutation_started=*/true,
            /*rolled_back=*/false,
            /*termination_uncertain=*/false,
            /*exact_rollback_verified=*/true));
        // And never over an uncertain mutator.
        CHECK_FALSE(should_clear_nfqws_upgrade_journal_for_testing(
            /*component_broken=*/true,
            /*package_mutation_started=*/true,
            /*rolled_back=*/true,
            /*termination_uncertain=*/true,
            /*exact_rollback_verified=*/true));
    }

    SUBCASE("an uncertain live mutator can never authorize finalization") {
        CHECK_FALSE(should_clear_nfqws_upgrade_journal_for_testing(
            /*component_broken=*/true,
            /*package_mutation_started=*/true,
            /*rolled_back=*/false,
            /*termination_uncertain=*/true));
    }

    CHECK(nfqws_package_metadata_verified_for_testing(
        /*transaction_present=*/false));
    CHECK_FALSE(nfqws_package_metadata_verified_for_testing(
        /*transaction_present=*/true));
}

TEST_CASE("explicit captured-file restore never claims exact package state") {
    for (const bool files_restored : {false, true}) {
        CAPTURE(files_restored);
        const auto finalization =
            finalize_nfqws_captured_file_restore_for_testing(files_restored);
        CHECK_FALSE(finalization.ok);
        CHECK_FALSE(finalization.clear_journal);
        CHECK_FALSE(finalization.package_metadata_verified);
        CHECK(finalization.terminal_state ==
              (files_restored ? "metadata_unverified" : "incomplete"));
    }
}

TEST_CASE("nfqws optimistic status is invalidated by a none-to-none mutation") {
    CHECK(nfqws_optimistic_publish_survives_mutation_for_testing(
        /*mutation_between_reads=*/false));
    CHECK_FALSE(nfqws_optimistic_publish_survives_mutation_for_testing(
        /*mutation_between_reads=*/true));
}

TEST_CASE("every post-opkg exception enters the captured-file recovery funnel") {
    for (const auto& stage : {
             std::string("footprint observation"),
             std::string("config observation"),
             std::string("runtime observation"),
             std::string("outcome description"),
         }) {
        CAPTURE(stage);
        bool opkg_completed = false;
        std::size_t recovery_calls = 0;
        const auto guarded = guard_nfqws_post_mutation_for_testing(
            [&]() -> bool {
                opkg_completed = true;
                throw std::runtime_error("fault at " + stage);
            },
            [&] {
                ++recovery_calls;
                return true;
            });

        CHECK(opkg_completed);
        CHECK_FALSE(guarded.operation_completed);
        CHECK(guarded.component_broken);
        CHECK(guarded.recovery_attempted);
        CHECK(guarded.rolled_back);
        CHECK(guarded.operation_error.find(stage) != std::string::npos);
        CHECK(guarded.recovery_error.empty());
        CHECK(recovery_calls == 1U);
    }
}

TEST_CASE("uncertain post-opkg recovery retains a broken result") {
    const auto guarded = guard_nfqws_post_mutation_for_testing(
        []() -> bool {
            throw std::runtime_error("verification failed");
        },
        []() -> bool {
            throw std::runtime_error("restore verification failed");
        });

    CHECK(guarded.component_broken);
    CHECK(guarded.recovery_attempted);
    CHECK_FALSE(guarded.rolled_back);
    CHECK(guarded.operation_error == "verification failed");
    CHECK(guarded.recovery_error == "restore verification failed");
}

namespace {

class BootRecoveryFakeLease final : public MaintenanceLease {
public:
    std::uint32_t base_generation() const noexcept override { return 1U; }
    std::uint32_t reserve(std::uint32_t expected) override {
        return expected + 1U;
    }
    void verify_held() override {}
};

// Every input and effect of the boot-recovery orchestration, scripted.
struct BootRecoveryFixture {
    ComponentTransactionStatus journal;
    // When set, the journal the orchestration re-reads under the lease -
    // pinning that decisions come from the leased read, not the free glance.
    std::optional<ComponentTransactionStatus> journal_under_lease;
    std::optional<NfqwsBootRecoveryLastAnswer> last_answer;
    bool execute_throws{false};
    bool lease_busy{false};
    bool lease_unsafe{false};
    int journal_reads{0};
    int lease_acquisitions{0};
    IpkSlotInspection current_ipk;
    ComponentCaptureState capture{ComponentCaptureState::usable};
    std::string version{"1.2.5"};
    std::string binary_sha{std::string(64, 'b')};
    NfqwsBootRecoveryStepResult step;
    int execute_calls{0};
    int clear_calls{0};
    int discard_calls{0};
    int heal_calls{0};
    std::string heal_note;
    bool init_held_evidence{false};
    bool clear_ok{true};
    ComponentBootRecoveryPlan executed_plan;
    std::vector<NfqwsBootRecoveryResult> recorded;

    void abandoned_journal(ComponentTransactionPhase phase,
                           bool exact_previous = true) {
        journal.state = ComponentTransactionState::abandoned;
        ComponentTransactionRecord record;
        record.component = "nfqws2-keenetic";
        record.operation = "upgrade";
        record.phase = phase;
        record.binary_sha256 = std::string(64, 'a');
        record.previous_version = "1.2.4";
        record.target_version = "1.2.5";
        record.exact_previous_ipk = exact_previous;
        journal.record = record;
    }

    void exact_copy_retained() {
        current_ipk.state = IpkSlotState::usable;
        RetainedIpk retained;
        retained.version = "1.2.4";
        retained.sha256 = std::string(64, 'c');
        retained.size = 10;
        retained.filename = "x.ipk";
        current_ipk.retained = retained;
    }

    NfqwsBootRecoveryHooks hooks() {
        NfqwsBootRecoveryHooks wired;
        wired.read_journal = [this] {
            ++journal_reads;
            if (journal_reads > 1 && journal_under_lease) {
                return *journal_under_lease;
            }
            return journal;
        };
        wired.read_last_answer = [this] { return last_answer; };
        wired.acquire_lease =
            [this]() -> std::unique_ptr<MaintenanceLease> {
            ++lease_acquisitions;
            if (lease_busy) {
                throw MaintenanceLockError(MaintenanceLockErrorKind::busy,
                                           "held by S80");
            }
            if (lease_unsafe) {
                throw MaintenanceLockError(
                    MaintenanceLockErrorKind::unsafe_state,
                    "helper left an unrecognized record");
            }
            return std::make_unique<BootRecoveryFakeLease>();
        };
        wired.init_script_held = [this] { return init_held_evidence; };
        wired.heal_init_script = [this]() -> std::string {
            ++heal_calls;
            // Healing precedes every decision and every plan step, and
            // never runs without the lease.
            CHECK(execute_calls == 0);
            CHECK(clear_calls == 0);
            CHECK(lease_acquisitions > 0);
            return heal_note;
        };
        wired.inspect_current_ipk = [this] { return current_ipk; };
        wired.capture_state = [this] { return capture; };
        wired.installed_version = [this] { return version; };
        wired.installed_binary_sha256 = [this] { return binary_sha; };
        wired.execute_restore = [this](const ComponentBootRecoveryPlan& plan,
                                       const ComponentTransactionRecord&,
                                       std::string& output) {
            ++execute_calls;
            executed_plan = plan;
            if (execute_throws) {
                throw std::runtime_error("service refused to stop");
            }
            output += "restore ran\n";
            return step;
        };
        wired.clear_journal = [this] {
            ++clear_calls;
            return clear_ok;
        };
        wired.discard_candidate = [this] { ++discard_calls; };
        wired.record_result = [this](const NfqwsBootRecoveryResult& result) {
            recorded.push_back(result);
        };
        return wired;
    }
};

} // namespace

TEST_CASE("boot recovery does nothing, and takes no lease, without a journal") {
    BootRecoveryFixture fixture;
    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::nothing_to_do);
    CHECK(fixture.lease_acquisitions == 0);
    CHECK(fixture.execute_calls == 0);
    CHECK(fixture.clear_calls == 0);
    // No lease, no healing: the init-script repair also renames files and
    // must never run outside the lease.
    CHECK(fixture.heal_calls == 0);
    // Nothing happened, so nothing is recorded for the page either.
    CHECK(fixture.recorded.empty());
}

TEST_CASE("a busy maintenance lease is a retry, not a result") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.lease_busy = true;
    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::lease_busy);
    CHECK(fixture.lease_acquisitions == 1);
    CHECK(fixture.execute_calls == 0);
    CHECK(fixture.heal_calls == 0);
    CHECK(fixture.recorded.empty());
}

TEST_CASE("boot recovery heals a held-aside init script before deciding") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.exact_copy_retained();
    fixture.version = "1.2.5";
    fixture.step.rolled_back = true;
    fixture.step.package_metadata_restored = true;
    fixture.heal_note =
        "Restored the nfqws2 init script from its held-aside copy.";
    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    // Exactly once, under the lease, before the plan ran (asserted inside
    // the hook), and the note reaches the operator log.
    CHECK(fixture.heal_calls == 1);
    CHECK(result.output.find("held-aside copy") != std::string::npos);
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::recovered);
}

TEST_CASE("a held init script forces the run through the no-journal gate") {
    BootRecoveryFixture fixture;
    fixture.init_held_evidence = true;
    fixture.heal_note = "Removed a stale held copy of the nfqws2 init "
                        "script.";
    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    // The held name is physical evidence; the lease is taken and the heal
    // runs even with nothing in the journal. No plan is executed and
    // nothing is recorded - there is no journal to record against.
    CHECK(fixture.lease_acquisitions == 1);
    CHECK(fixture.heal_calls == 1);
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::nothing_to_do);
    CHECK(result.output.find("stale held copy") != std::string::npos);
    CHECK(fixture.execute_calls == 0);
    CHECK(fixture.clear_calls == 0);
    CHECK(fixture.recorded.empty());
}

TEST_CASE("a held init script forces the run through the already-answered gate") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::verifying,
                              /*exact_previous=*/false);
    fixture.journal.record->started_at = 1787500000;
    NfqwsBootRecoveryLastAnswer answered;
    answered.journal_started_at = fixture.journal.record->started_at;
    answered.journal_operation = fixture.journal.record->operation;
    answered.outcome = "failed";
    fixture.last_answer = answered;
    fixture.init_held_evidence = true;
    fixture.heal_note =
        "Restored the nfqws2 init script from its held-aside copy.";
    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    // The heal runs - this is exactly the state where the answering run's
    // own restore failed - but the answered journal still gets no second
    // plan and the answer record is not overwritten.
    CHECK(fixture.heal_calls == 1);
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::nothing_to_do);
    CHECK(result.output.find("held-aside copy") != std::string::npos);
    CHECK(result.reason.find("already answered") != std::string::npos);
    CHECK(fixture.execute_calls == 0);
    CHECK(fixture.recorded.empty());
}

TEST_CASE("interrupted before mutation: the journal is cleared and recorded") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::started);
    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::recovered);
    CHECK(result.plan == "clear_journal");
    CHECK(result.journal_cleared);
    CHECK(fixture.clear_calls == 1);
    CHECK(fixture.execute_calls == 0);
    REQUIRE(fixture.recorded.size() == 1U);
    CHECK(fixture.recorded.front().journal_cleared);
}

TEST_CASE("exact previous package: reinstall plan runs, candidate dropped, journal cleared") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.exact_copy_retained();
    // The install replaced the package before the crash.
    fixture.version = "1.2.5";
    fixture.step.rolled_back = true;
    fixture.step.package_metadata_restored = true;

    SUBCASE("package version changed before the interruption") {
        CHECK(fixture.version != fixture.journal.record->previous_version);
    }
    SUBCASE("binary and version still match but the interrupted unpack needs metadata repair") {
        fixture.version = fixture.journal.record->previous_version;
        fixture.binary_sha = fixture.journal.record->binary_sha256;
    }

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::recovered);
    CHECK(result.plan == "reinstall_previous");
    CHECK(fixture.execute_calls == 1);
    CHECK(fixture.executed_plan.action ==
          ComponentBootRecoveryAction::reinstall_previous);
    CHECK(fixture.executed_plan.reinstall_version == "1.2.4");
    CHECK(fixture.discard_calls == 1);
    CHECK(fixture.clear_calls == 1);
    CHECK(result.journal_cleared);
    CHECK(result.output.find("restore ran") != std::string::npos);

}

TEST_CASE("a reinstall that only restored files is a failure, not a recovery") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.exact_copy_retained();
    fixture.version = "1.2.5";
    fixture.step.rolled_back = true;
    fixture.step.package_metadata_restored = false;

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::failed);
    CHECK(fixture.clear_calls == 0);
    CHECK(fixture.discard_calls == 0);
    CHECK_FALSE(result.journal_cleared);
    REQUIRE(fixture.recorded.size() == 1U);
}

TEST_CASE("without an exact copy the files come back but the journal stays") {
    BootRecoveryFixture fixture;
    // The journal never promised an exact copy.
    fixture.abandoned_journal(ComponentTransactionPhase::verifying,
                              /*exact_previous=*/false);
    fixture.version = "1.2.5";
    fixture.step.rolled_back = true;

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::journal_retained);
    CHECK(result.plan == "restore_files_inexact");
    CHECK(fixture.execute_calls == 1);
    // No exact reinstall happened, so no candidate is stale and the journal
    // must stay: package metadata is still unverified.
    CHECK(fixture.discard_calls == 0);
    CHECK(fixture.clear_calls == 0);
    CHECK_FALSE(result.journal_cleared);
}

TEST_CASE("a manual verdict runs nothing and keeps the journal") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating,
                              /*exact_previous=*/false);
    fixture.version = "1.2.5";
    fixture.capture = ComponentCaptureState::absent;

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::journal_retained);
    CHECK(result.plan == "manual");
    CHECK(fixture.execute_calls == 0);
    CHECK(fixture.clear_calls == 0);
    REQUIRE(fixture.recorded.size() == 1U);
    CHECK(fixture.recorded.front().plan == "manual");
}

TEST_CASE("a journal that survives its own clear is reported as a failure") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::verified);
    fixture.clear_ok = false;
    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::failed);
    CHECK_FALSE(result.journal_cleared);
    REQUIRE(fixture.recorded.size() == 1U);
}

TEST_CASE("one journal gets one answer: an already-answered journal is left alone") {
    // The journal from the interruption stayed on disk (journal_retained),
    // the operator repaired the package by hand, the daemon restarted.
    // Re-deriving a plan now would reinstall the old version over the
    // repair; the recorded answer's identity forbids it.
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.journal.record->started_at = 1787500000;
    fixture.exact_copy_retained();
    fixture.version = "1.2.6";
    NfqwsBootRecoveryLastAnswer answered;
    answered.journal_started_at = 1787500000;
    answered.journal_operation = "upgrade";
    answered.outcome = "journal_retained";
    fixture.last_answer = answered;

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::nothing_to_do);
    CHECK(result.reason.find("already answered") != std::string::npos);
    CHECK(fixture.lease_acquisitions == 0);
    CHECK(fixture.execute_calls == 0);
    CHECK(fixture.clear_calls == 0);
    // The matching record keeps describing the run that acted.
    CHECK(fixture.recorded.empty());

    // A DIFFERENT journal (a new interruption) is acted on even though an
    // old answer exists.
    fixture.journal.record->started_at = 1787600000;
    fixture.step.rolled_back = true;
    fixture.step.package_metadata_restored = true;
    const auto fresh = run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(fresh.outcome == NfqwsBootRecoveryOutcome::recovered);
    CHECK(fresh.journal_started_at == 1787600000);
    CHECK(fixture.execute_calls == 1);
}

TEST_CASE("the decision comes from the journal re-read under the lease") {
    // Between the free glance and the lease, an operator's repair cleared
    // the journal. Acting on the stale glance would run a rollback against
    // a component nobody asked to touch.
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.exact_copy_retained();
    fixture.journal_under_lease = ComponentTransactionStatus{};

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::nothing_to_do);
    CHECK(result.plan == "none");
    CHECK(fixture.execute_calls == 0);
    CHECK(fixture.clear_calls == 0);
    CHECK(fixture.journal_reads >= 2);
}

TEST_CASE("the restore_files plan needs no exact package and discards nothing") {
    // Package provably unchanged (version and digest match the record):
    // only the captured files come back, metadata was never in question.
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating,
                              /*exact_previous=*/false);
    fixture.version = "1.2.4";
    fixture.binary_sha = std::string(64, 'a');
    fixture.step.rolled_back = true;
    fixture.step.package_metadata_restored = false;

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::recovered);
    CHECK(result.plan == "restore_files");
    CHECK(fixture.execute_calls == 1);
    CHECK(fixture.discard_calls == 0);
    CHECK(fixture.clear_calls == 1);
    CHECK(result.journal_cleared);
}

TEST_CASE("a restore step that throws is a failure with the journal kept") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.exact_copy_retained();
    fixture.version = "1.2.5";
    fixture.execute_throws = true;

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::failed);
    CHECK(result.output.find("service refused to stop") != std::string::npos);
    CHECK(fixture.clear_calls == 0);
    CHECK(fixture.discard_calls == 0);
    REQUIRE(fixture.recorded.size() == 1U);
}

TEST_CASE("a restored component whose journal cannot be cleared is a failure") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.exact_copy_retained();
    fixture.version = "1.2.5";
    fixture.step.rolled_back = true;
    fixture.step.package_metadata_restored = true;
    fixture.clear_ok = false;

    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::failed);
    CHECK(fixture.execute_calls == 1);
    CHECK(fixture.clear_calls == 1);
    CHECK_FALSE(result.journal_cleared);
}

TEST_CASE("a lease failure that is not busy is final and recorded") {
    BootRecoveryFixture fixture;
    fixture.abandoned_journal(ComponentTransactionPhase::mutating);
    fixture.lease_unsafe = true;
    const auto result =
        run_nfqws_boot_recovery_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsBootRecoveryOutcome::failed);
    CHECK(result.output.find("unrecognized record") != std::string::npos);
    CHECK(fixture.execute_calls == 0);
    REQUIRE(fixture.recorded.size() == 1U);
}

TEST_CASE("every boot recovery outcome has a distinct stable name") {
    CHECK(std::string(nfqws_boot_recovery_outcome_name(
              NfqwsBootRecoveryOutcome::nothing_to_do)) == "nothing_to_do");
    CHECK(std::string(nfqws_boot_recovery_outcome_name(
              NfqwsBootRecoveryOutcome::lease_busy)) == "lease_busy");
    CHECK(std::string(nfqws_boot_recovery_outcome_name(
              NfqwsBootRecoveryOutcome::recovered)) == "recovered");
    CHECK(std::string(nfqws_boot_recovery_outcome_name(
              NfqwsBootRecoveryOutcome::journal_retained)) ==
          "journal_retained");
    CHECK(std::string(nfqws_boot_recovery_outcome_name(
              NfqwsBootRecoveryOutcome::failed)) == "failed");
}

namespace {

// Every input and effect of the retention backfill, scripted.
struct RetentionFixture {
    std::string version{"1.2.4"};
    IpkSlotInspection current_ipk;
    ComponentTransactionStatus journal;
    std::optional<std::pair<std::string, std::string>> last_answer;
    bool lease_busy{false};
    bool lease_unsafe{false};
    int lease_acquisitions{0};
    int retain_calls{0};
    bool retain_succeeds{false};
    bool feed_moved_on{false};
    bool retain_throws{false};
    // Filled by the retain hook so a test can show the slot was re-read
    // under the lease rather than trusted from the free glance.
    int version_reads{0};
    int inspect_reads{0};
    std::vector<NfqwsRetentionBackfillResult> recorded;

    void retained_slot(const std::string& slot_version) {
        current_ipk.state = IpkSlotState::usable;
        RetainedIpk retained;
        retained.version = slot_version;
        retained.sha256 = std::string(64, 'c');
        retained.size = 10;
        retained.filename = "x.ipk";
        current_ipk.retained = retained;
    }

    void unfinished_journal() {
        journal.state = ComponentTransactionState::abandoned;
        ComponentTransactionRecord record;
        record.component = "nfqws2-keenetic";
        record.operation = "upgrade";
        record.phase = ComponentTransactionPhase::mutating;
        journal.record = record;
    }

    NfqwsRetentionBackfillHooks hooks() {
        NfqwsRetentionBackfillHooks wired;
        wired.installed_version = [this] {
            ++version_reads;
            return version;
        };
        wired.inspect_current_ipk = [this] {
            ++inspect_reads;
            return current_ipk;
        };
        wired.read_journal = [this] { return journal; };
        wired.read_last_answer = [this] { return last_answer; };
        wired.acquire_lease =
            [this]() -> std::unique_ptr<MaintenanceLease> {
            ++lease_acquisitions;
            if (lease_busy) {
                throw MaintenanceLockError(MaintenanceLockErrorKind::busy,
                                           "held by S80");
            }
            if (lease_unsafe) {
                throw MaintenanceLockError(
                    MaintenanceLockErrorKind::unsafe_state,
                    "helper left an unrecognized record");
            }
            return std::make_unique<BootRecoveryFakeLease>();
        };
        wired.retain_installed = [this](const std::string&,
                                        std::string& output,
                                        bool& moved_on) {
            ++retain_calls;
            if (retain_throws) throw std::runtime_error("opkg exploded");
            output += "retention ran\n";
            moved_on = feed_moved_on;
            return retain_succeeds;
        };
        wired.record_result = [this](
                                  const NfqwsRetentionBackfillResult& result) {
            recorded.push_back(result);
        };
        return wired;
    }
};

} // namespace

TEST_CASE("retention backfill takes no lease when the store already holds the installed version") {
    RetentionFixture fixture;
    fixture.retained_slot("1.2.4");
    const auto result =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsRetentionBackfillOutcome::nothing_to_do);
    CHECK(fixture.lease_acquisitions == 0);
    CHECK(fixture.retain_calls == 0);
    // Nothing happened, so nothing is recorded: the durable answer exists to
    // stop repeat work, and there was none.
    CHECK(fixture.recorded.empty());
}

TEST_CASE("retention backfill does nothing when the component is not installed") {
    RetentionFixture fixture;
    fixture.version.clear();
    const auto result =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsRetentionBackfillOutcome::nothing_to_do);
    CHECK(fixture.lease_acquisitions == 0);
    CHECK(fixture.recorded.empty());
}

TEST_CASE("an unfinished package transaction keeps the backfill away from opkg") {
    // Boot recovery owns that state; refreshing feeds and downloading under
    // it is how a recovery loses the evidence it was about to act on.
    RetentionFixture fixture;
    fixture.unfinished_journal();
    const auto result =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsRetentionBackfillOutcome::nothing_to_do);
    CHECK(fixture.lease_acquisitions == 0);
    CHECK(fixture.retain_calls == 0);
}

TEST_CASE("retention: a feed that moved on is answered once, not at every start") {
    RetentionFixture fixture;
    fixture.feed_moved_on = true;

    const auto first =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(first.outcome == NfqwsRetentionBackfillOutcome::unavailable);
    CHECK(fixture.retain_calls == 1);
    REQUIRE(fixture.recorded.size() == 1U);
    CHECK(fixture.recorded.front().version == "1.2.4");

    // The next start reads that record and does not refresh feeds again.
    fixture.last_answer = std::make_pair(std::string("1.2.4"),
                                         std::string("unavailable"));
    const auto second =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(second.outcome == NfqwsRetentionBackfillOutcome::nothing_to_do);
    CHECK(fixture.retain_calls == 1);
    CHECK(fixture.lease_acquisitions == 1);

    // An upgrade later changes the installed version: the old answer is
    // about bytes nobody wants any more, so the look happens again.
    fixture.version = "1.2.5";
    fixture.feed_moved_on = false;
    fixture.retain_succeeds = true;
    const auto third =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(third.outcome == NfqwsRetentionBackfillOutcome::retained);
    CHECK(fixture.retain_calls == 2);
}

TEST_CASE("retention: a failed attempt is not a permanent answer") {
    RetentionFixture fixture;
    fixture.retain_succeeds = false;
    fixture.feed_moved_on = false;
    const auto result =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsRetentionBackfillOutcome::failed);
    REQUIRE(fixture.recorded.size() == 1U);
    // Recorded as failed, which the skip only honours for `unavailable`,
    // so the next start tries again.
    fixture.last_answer = std::make_pair(std::string("1.2.4"),
                                         std::string("failed"));
    fixture.retain_succeeds = true;
    const auto again =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(again.outcome == NfqwsRetentionBackfillOutcome::retained);
    CHECK(fixture.retain_calls == 2);
}

TEST_CASE("retention: a busy maintenance lease is a retry, not an answer") {
    RetentionFixture fixture;
    fixture.lease_busy = true;
    const auto result =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsRetentionBackfillOutcome::lease_busy);
    CHECK(fixture.lease_acquisitions == 1);
    CHECK(fixture.retain_calls == 0);
    // Nothing durable: a lease held by someone else says nothing about the
    // feed, and recording it would suppress the next real look.
    CHECK(fixture.recorded.empty());
}

TEST_CASE("retention: a lease failure that is not busy is final and recorded") {
    RetentionFixture fixture;
    fixture.lease_unsafe = true;
    const auto result =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsRetentionBackfillOutcome::failed);
    CHECK(fixture.retain_calls == 0);
    REQUIRE(fixture.recorded.size() == 1U);
}

TEST_CASE("a retention step that throws is a failure, not an escape") {
    RetentionFixture fixture;
    fixture.retain_throws = true;
    const auto result =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(result.outcome == NfqwsRetentionBackfillOutcome::failed);
    CHECK(result.output.find("opkg exploded") != std::string::npos);
    REQUIRE(fixture.recorded.size() == 1U);
}

TEST_CASE("retention: the decision comes from the state re-read under the lease") {
    // The free glance said the slot was empty; by the time the lease was
    // held an operator upgrade had filled it. Acting on the stale glance
    // would refresh feeds and download for nothing.
    RetentionFixture fixture;
    auto hooks = fixture.hooks();
    hooks.inspect_current_ipk = [&fixture]() -> IpkSlotInspection {
        ++fixture.inspect_reads;
        if (fixture.inspect_reads > 1) {
            fixture.retained_slot("1.2.4");
        }
        return fixture.current_ipk;
    };
    const auto result = run_nfqws_retention_backfill_for_testing(hooks);
    CHECK(result.outcome == NfqwsRetentionBackfillOutcome::nothing_to_do);
    CHECK(fixture.lease_acquisitions == 1);
    CHECK(fixture.retain_calls == 0);
    CHECK(fixture.inspect_reads == 2);
}

TEST_CASE("retention: a feed that has not reached the installed version stays retryable") {
    // The out-of-band case: nfqws2 was installed from somewhere ahead of the
    // feed, or a mirror was rolled back. Retention is impossible right now
    // and possible the moment the feed catches up, so recording it as the
    // permanent answer would lose the copy forever.
    RetentionFixture fixture;
    fixture.retain_succeeds = false;
    fixture.feed_moved_on = false;

    const auto first =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(first.outcome == NfqwsRetentionBackfillOutcome::failed);
    CHECK(first.output.find("not a permanent answer") != std::string::npos);

    // The feed catches up before the next look, which therefore happens.
    fixture.last_answer = std::make_pair(std::string("1.2.4"),
                                         std::string("failed"));
    fixture.retain_succeeds = true;
    const auto second =
        run_nfqws_retention_backfill_for_testing(fixture.hooks());
    CHECK(second.outcome == NfqwsRetentionBackfillOutcome::retained);
    CHECK(fixture.retain_calls == 2);
}

TEST_CASE("every retention outcome has a distinct stable name") {
    const std::vector<NfqwsRetentionBackfillOutcome> outcomes{
        NfqwsRetentionBackfillOutcome::nothing_to_do,
        NfqwsRetentionBackfillOutcome::lease_busy,
        NfqwsRetentionBackfillOutcome::retained,
        NfqwsRetentionBackfillOutcome::unavailable,
        NfqwsRetentionBackfillOutcome::failed,
    };
    std::set<std::string> names;
    for (const auto outcome : outcomes) {
        const std::string name =
            nfqws_retention_backfill_outcome_name(outcome);
        CHECK_FALSE(name.empty());
        CHECK(name != "unknown");
        names.insert(name);
    }
    CHECK(names.size() == outcomes.size());
}

namespace {

// A built-in strategy directory and an overrides directory, laid out the way
// the package and the panel lay them out.
struct StrategyWorld {
    std::filesystem::path root;

    StrategyWorld() {
        std::string pattern = "/tmp/keen-pbr-strategies-XXXXXX";
        REQUIRE(::mkdtemp(&pattern[0]) != nullptr);
        root = pattern;
        std::filesystem::create_directories(builtin_root());
        std::filesystem::create_directories(user_root());
    }
    ~StrategyWorld() {
        std::error_code error;
        std::filesystem::remove_all(root, error);
    }

    std::filesystem::path builtin_root() const { return root / "packaged"; }
    std::filesystem::path user_root() const { return root / "user"; }

    void lay_builtin(const std::string& name, const std::string& body) const {
        std::filesystem::create_directories(builtin_root() / name);
        std::ofstream file(builtin_root() / name / "nfqws2.conf",
                           std::ios::trunc);
        file << body;
    }
    void lay_override(const std::string& name, const std::string& body) const {
        std::ofstream file(user_root() / (name + ".conf"), std::ios::trunc);
        file << body;
    }
    bool builtin_present(const std::string& name) const {
        std::error_code error;
        return std::filesystem::is_regular_file(
            builtin_root() / name / "nfqws2.conf", error);
    }
    bool override_present(const std::string& name) const {
        std::error_code error;
        return std::filesystem::is_regular_file(user_root() / (name + ".conf"),
                                                error);
    }
    bool tombstoned(const std::string& name) const {
        std::error_code error;
        return std::filesystem::is_regular_file(user_root() / ".deleted" / name,
                                                error);
    }

    NfqwsStrategyDeleteOutcome remove(const std::string& name) const {
        return delete_nfqws_strategy_for_testing(
            name, builtin_root().string(), user_root().string());
    }
};

} // namespace

TEST_CASE("nfqws apply keeps a rollback before replacing a different edition or a custom strategy") {
    test_support::EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", test_support::missing_auth_path());
    StrategyWorld world;
    NfqwsApiTemporaryFile live;
    SseBroadcaster broadcaster;
    auto context = test_support::make_minimal_api_context(
        broadcaster, "/tmp/keen-pbr-nfqws-api-editions.json");
    context.request_netfilter_runtime_refresh_fn = [] { return true; };
    NfqwsApplyStrategyTestHooks hooks;
    hooks.installed = [] { return true; };
    hooks.active_path = live.path;
    hooks.rollback_directory = world.user_root().string();
    hooks.validate = [](const auto&, const auto&) {
        return std::vector<ConfigValidationIssue>{};
    };
    hooks.provision = [](const auto&) { return NfqwsStrategyAssetSync{}; };
    std::size_t protected_writes = 0;
    hooks.write_active = [&](const std::string& next) {
        for (const auto& entry : std::filesystem::directory_iterator(world.user_root())) {
            std::ifstream copy(entry.path());
            const std::string bytes{std::istreambuf_iterator<char>(copy), {}};
            if (bytes == live.read()) ++protected_writes;
        }
        std::ofstream(live.path) << next;
        return NfqwsFileWriteResult{};
    };
    hooks.restart = [](int& status) { status = 0; return std::string{}; };
    ApiServer server(ApiConfig{});
    register_nfqws_handler_for_test(server, context, std::move(hooks));
    httplib::Client client("127.0.0.1", server.start_on_loopback_for_testing());
    for (const auto* name : {"2.0.0 01 safe", "my profile", "my profile"}) {
        const auto request = nlohmann::json{{"action", "apply_strategy"}, {"name", name},
            {"content", std::string("# ") + name + "\nNFQWS_ARGS=\"\"\n"}};
        const auto response = client.Post("/api/nfqws", request.dump(), "application/json");
        REQUIRE(response != nullptr);
        REQUIRE(response->status == 200);
    }
    server.stop();
    CHECK(protected_writes == 2U);
    CHECK(std::distance(std::filesystem::directory_iterator(world.user_root()),
                        std::filesystem::directory_iterator{}) == 2);
}

TEST_CASE("nfqws rollback copies are private, exact, reusable and never overwrite user edits") {
    StrategyWorld world;
    const std::string original = "# local\nNFQWS_ARGS_CUSTOM=\"preserve this\"\n";
    const auto save = [&] {
        return preserve_nfqws_strategy_for_testing(original, world.user_root().string());
    };
    const auto name = save();
    REQUIRE(world.override_present(name));
    const auto file = world.user_root() / (name + ".conf");
    const auto forbidden = std::filesystem::perms::group_all | std::filesystem::perms::others_all;
    CHECK((std::filesystem::status(file).permissions() & forbidden) == std::filesystem::perms::none);
    CHECK(save() == name);
    world.lay_override(name, "edited");
    CHECK_THROWS(save());
    std::string line;
    std::ifstream input(file);
    std::getline(input, line);
    CHECK(line == "edited");
    const auto target = world.user_root() / "other.conf";
    std::filesystem::rename(file, target);
    std::filesystem::create_symlink(target, file);
    CHECK_THROWS(save());
}

TEST_CASE("nfqws shows the named strategy before an identical automatic rollback") {
    StrategyWorld world;
    const std::string base = "ISP_INTERFACE=\"eth3\"\nNFQUEUE_NUM=300\n";
    const auto saved = base + "IPV6_ENABLED=0\n";
    const auto backup = preserve_nfqws_strategy_for_testing(saved, world.user_root().string());
    const nlohmann::json copy = {{"name", backup}, {"content", saved}};
    const nlohmann::json named = {{"name", "my8"}, {"content", saved}};
    // A single {copy} can invoke the JSON copy constructor instead of making
    // the array returned by list_strategies(). Keep the wire shape explicit.
    using Json = nlohmann::json;
    const auto both = Json::array({copy, named});
    CHECK(active_nfqws_strategy_for_testing(saved, both) == "my8");
    CHECK(active_nfqws_strategy_for_testing(base + "IPV6_ENABLED=1\n", both) ==
          "my8");
    CHECK(active_nfqws_strategy_for_testing(saved, Json::array({named, copy})) == "my8");
    CHECK(active_nfqws_strategy_for_testing(saved, Json::array({copy})) == backup);
    CHECK(active_nfqws_strategy_for_testing("unrelated\n", both).empty());

    // A user's own name with the same prefix is not an automatic backup.
    const nlohmann::json custom = {{"name", "before-edit-mine"}, {"content", saved}};
    CHECK(active_nfqws_strategy_for_testing(saved, Json::array({copy, custom, named})) ==
          "before-edit-mine");
    const std::string edited = "ISP_INTERFACE=\"eth4\"\nNFQUEUE_NUM=300\n";
    const nlohmann::json changed_copy = {{"name", backup}, {"content", edited}};
    const nlohmann::json other = {{"name", "other"}, {"content", edited}};
    CHECK(active_nfqws_strategy_for_testing(edited, Json::array({changed_copy, other})) ==
          backup);
}

TEST_CASE("restoring a built-in strategy does not bury it") {
    // The panel calls the action "restore the built-in" when an override
    // exists, and the owner pressed it on the balanced strategy: the
    // override went away, the built-in should have surfaced - and the
    // tombstone written by the same call hid it, so the strategy vanished
    // from the list entirely.
    StrategyWorld world;
    world.lay_builtin("02 balanced", "NFQWS_ARGS=\"--packaged\"\n");
    world.lay_override("02 balanced", "NFQWS_ARGS=\"--tuned retrans=3\"\n");

    const auto outcome = world.remove("02 balanced");

    CHECK(outcome.override_removed);
    CHECK_FALSE(outcome.tombstone_written);
    CHECK_FALSE(world.tombstoned("02 balanced"));
    CHECK_FALSE(world.override_present("02 balanced"));
    // The point of the whole action: the packaged strategy is available
    // again, and nothing hides it.
    CHECK(world.builtin_present("02 balanced"));
}

TEST_CASE("deleting a built-in without an override hides it") {
    // The tombstone's one job: a packaged strategy cannot be removed from
    // disk, so hiding it is the only way to honour a delete.
    StrategyWorld world;
    world.lay_builtin("03 max", "NFQWS_ARGS=\"--packaged\"\n");

    const auto outcome = world.remove("03 max");

    CHECK_FALSE(outcome.override_removed);
    CHECK(outcome.tombstone_written);
    CHECK(world.tombstoned("03 max"));
}

TEST_CASE("a built-in can still be hidden, in two presses") {
    // Restore first, then delete: the labels the panel shows in each state
    // are exactly these two steps, and both have to work in sequence.
    StrategyWorld world;
    world.lay_builtin("02 balanced", "NFQWS_ARGS=\"--packaged\"\n");
    world.lay_override("02 balanced", "NFQWS_ARGS=\"--tuned\"\n");

    const auto restored = world.remove("02 balanced");
    CHECK(restored.override_removed);
    CHECK_FALSE(world.tombstoned("02 balanced"));

    const auto hidden = world.remove("02 balanced");
    CHECK_FALSE(hidden.override_removed);
    CHECK(hidden.tombstone_written);
    CHECK(world.tombstoned("02 balanced"));
}

TEST_CASE("deleting a strategy of the operator's own leaves no tombstone") {
    // Nothing to hide: the file is gone, and a tombstone would only wait to
    // hide a future strategy that happens to reuse the name.
    StrategyWorld world;
    world.lay_override("my tuning", "NFQWS_ARGS=\"--mine\"\n");

    const auto outcome = world.remove("my tuning");

    CHECK(outcome.override_removed);
    CHECK_FALSE(outcome.tombstone_written);
    CHECK_FALSE(world.tombstoned("my tuning"));
    CHECK_FALSE(world.override_present("my tuning"));
}

TEST_CASE("deleting what is already gone writes nothing") {
    StrategyWorld world;

    const auto outcome = world.remove("never existed");

    CHECK_FALSE(outcome.override_removed);
    CHECK_FALSE(outcome.tombstone_written);
    CHECK_FALSE(world.tombstoned("never existed"));
    CHECK(outcome.durable);
}

} // namespace keen_pbr3

#endif // WITH_API
