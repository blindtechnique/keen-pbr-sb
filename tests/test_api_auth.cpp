#ifdef WITH_API

#ifdef KEEN_PBR_HAS_CRYPT_R
#include <crypt.h>
#endif
#include <doctest/doctest.h>
#include <httplib.h>
#include <openssl/hmac.h>
#include "../src/util/base64.hpp"
#include <nlohmann/json.hpp>

#include "../src/api/auth_runtime.hpp"
#include "../src/api/handler_remote_access.hpp"
#include "../src/api/handler_config.hpp"
#include "../src/api/handler_rule_counters.hpp"
#include "../src/api/keenetic_auth.hpp"
#include "../src/api/local_password_hash.hpp"
#include "../src/api/server.hpp"
#include "../src/keenetic/ndms_http_config_resource.hpp"
#include "../src/keenetic/ndms_interface_resource.hpp"
#include "../src/log/logger.hpp"

#include <atomic>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <thread>
#include <unordered_set>
#include <unistd.h>
#include <utility>
#include <vector>

namespace keen_pbr3 {
namespace {

class AuthTempDir {
public:
    AuthTempDir() {
        char pattern[] = "/tmp/keen-pbr-auth-XXXXXX";
        const char* created = ::mkdtemp(pattern);
        REQUIRE(created != nullptr);
        path = created;
    }

    ~AuthTempDir() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }

    std::filesystem::path path;
};

class FixedLocalAddressProvider final
    : public KeeneticAuthLocalAddressProvider {
public:
    FixedLocalAddressProvider(std::unordered_set<std::string> ipv4,
                              std::unordered_set<std::string> ipv6)
        : ipv4_(std::move(ipv4))
        , ipv6_(std::move(ipv6)) {}

    bool contains(KeeneticAuthAddressFamily family,
                  std::string_view canonical_address) const override {
        const auto& addresses =
            family == KeeneticAuthAddressFamily::ipv4 ? ipv4_ : ipv6_;
        return addresses.find(std::string{canonical_address}) != addresses.end();
    }

private:
    std::unordered_set<std::string> ipv4_;
    std::unordered_set<std::string> ipv6_;
};

class EnvironmentVariableGuard {
public:
    EnvironmentVariableGuard(const char* name, const std::string& value)
        : name_(name) {
        if (const char* previous = std::getenv(name)) {
            previous_ = previous;
        }
        REQUIRE(::setenv(name, value.c_str(), 1) == 0);
    }

    ~EnvironmentVariableGuard() {
        if (previous_.has_value()) {
            (void)::setenv(name_.c_str(), previous_->c_str(), 1);
        } else {
            (void)::unsetenv(name_.c_str());
        }
    }

private:
    std::string name_;
    std::optional<std::string> previous_;
};

class VerifiedClosedRemoteAccessGuard {
public:
    VerifiedClosedRemoteAccessGuard()
        : wait_mode_("KEEN_PBR_TEST_REMOTE_XTABLES_WAIT", "timeout") {
        reset_remote_access_reconciler_for_testing();
        reset_remote_access_command_runner_for_testing();
        // A missing owned chain is the exact verified-closed result needed by
        // these auth-only tests; no real firewall command is executed.
        set_remote_access_command_runner_for_testing(
            [](const std::vector<std::string>&) { return 1; });
        const auto result =
            refresh_remote_access_reconcile("0.0.0.0:12121");
        REQUIRE(result.apply.applied);
        REQUIRE(result.status.state == RemoteAccessRuntimeState::closed);
        REQUIRE(result.status.desired_generation != 0U);
        REQUIRE(result.status.applied_generation ==
                result.status.desired_generation);
    }

    ~VerifiedClosedRemoteAccessGuard() {
        reset_remote_access_reconciler_for_testing();
        reset_remote_access_command_runner_for_testing();
    }

private:
    EnvironmentVariableGuard wait_mode_;
};

class TrustedLocalConnectionEvaluatorGuard {
public:
    explicit TrustedLocalConnectionEvaluatorGuard(
        TrustedLocalConnectionEvaluatorForTesting evaluator) {
        set_trusted_local_connection_evaluator_for_testing(
            std::move(evaluator));
    }

    ~TrustedLocalConnectionEvaluatorGuard() {
        reset_trusted_local_connection_evaluator_for_testing();
    }
};

class CredentialHandlerAdmissionHookGuard {
public:
    explicit CredentialHandlerAdmissionHookGuard(
        CredentialHandlerAdmissionHook hook) {
        set_credential_handler_admission_hook_for_testing(std::move(hook));
    }

    ~CredentialHandlerAdmissionHookGuard() {
        reset_credential_handler_admission_hook_for_testing();
    }
};

class ThrowingPostCommitAuthLogger {
public:
    ThrowingPostCommitAuthLogger()
        : previous_level_(Logger::instance().level()) {
        Logger::instance().set_level(LogLevel::debug);
        Logger::instance().set_sink([](const std::string& line) {
            if (line.find("auth.json was published") !=
                std::string::npos) {
                throw std::runtime_error(
                    "synthetic post-commit auth logging failure");
            }
        });
    }

    ~ThrowingPostCommitAuthLogger() {
        Logger::instance().clear_sink();
        Logger::instance().set_level(previous_level_);
    }

private:
    LogLevel previous_level_;
};

class BoundHttpServer {
public:
    explicit BoundHttpServer(httplib::Server& server)
        : server_(server)
        , port_(server_.bind_to_any_port("127.0.0.1")) {
        REQUIRE(port_ > 0);
        thread_ = std::thread([this] { server_.listen_after_bind(); });
        while (!server_.is_running()) {
            std::this_thread::sleep_for(
                std::chrono::milliseconds(5));
        }
    }

    ~BoundHttpServer() {
        server_.stop();
        if (thread_.joinable()) thread_.join();
    }

    int port() const noexcept { return port_; }

private:
    httplib::Server& server_;
    int port_;
    std::thread thread_;
};

std::atomic<int> next_api_port{18320};

// Only RCI's transport URL and the LAN verdict are substituted. Discovery,
// port parsing, /auth challenge validation, status and login are production
// code: a mocked HTTP 200 alone must not count as a usable first login.
class NdmsWebDiscoveryFixture {
public:
    explicit NdmsWebDiscoveryFixture(int port) : management_port(port) {
        ndms_.Get("/rci/show/interface", [this](const auto&, auto& response) {
            ++interface_reads;
            if (before_interface_read) before_interface_read();
            response.set_content(
                nlohmann::json{{"Bridge0", {
                    {"id", "Bridge0"}, {"address", "127.0.0.1"},
                    {"connected", interfaces_available.load() ? "yes" : "no"},
                    {"global", false}, {"admin-only", false},
                    {"security-level", "private"}
                }}}.dump(),
                "application/json");
        });
        ndms_.Get("/rci/show/rc/ip/http", [this](const auto&, auto& response) {
            ++http_config_reads;
            response.set_content(
                nlohmann::json{{"port", management_port.load()}}.dump(),
                "application/json");
        });
        ndms_.Get("/rci/show/rc/user", [](const auto&, auto& response) {
            response.set_content(
                R"({"admin":{"password":{"nt":{"hash":"fixture"}},"tag":["http"]}})",
                "application/json");
        });
        running_ = std::make_unique<BoundHttpServer>(ndms_);
        const auto base =
            "http://127.0.0.1:" + std::to_string(running_->port());
        interface_endpoint_ = std::make_unique<EnvironmentVariableGuard>(
            "KEEN_PBR_TEST_NDMS_INTERFACE_ENDPOINT",
            base + "/rci/show/interface");
        http_endpoint_ = std::make_unique<EnvironmentVariableGuard>(
            "KEEN_PBR_TEST_NDMS_HTTP_CONFIG_ENDPOINT",
            base + "/rci/show/rc/ip/http");
        user_endpoint_ = std::make_unique<EnvironmentVariableGuard>(
            "KEEN_PBR_TEST_NDMS_USER_ENDPOINT", base + "/rci/show/rc/user");
        invalidate();
    }

    ~NdmsWebDiscoveryFixture() { invalidate(); }

    void invalidate() {
        shared_ndms_interface_resource().invalidate();
        shared_ndms_http_config_resource().invalidate();
    }

    std::atomic<int> management_port;
    std::atomic<bool> interfaces_available{true};
    std::atomic<unsigned> interface_reads{0};
    std::atomic<unsigned> http_config_reads{0};
    std::function<void()> before_interface_read;

private:
    httplib::Server ndms_;
    std::unique_ptr<BoundHttpServer> running_;
    std::unique_ptr<EnvironmentVariableGuard> interface_endpoint_;
    std::unique_ptr<EnvironmentVariableGuard> http_endpoint_;
    std::unique_ptr<EnvironmentVariableGuard> user_endpoint_;
};

ApiConfig auth_api_config() {
    ApiConfig config;
    config.listen =
        "127.0.0.1:" +
        std::to_string(
            next_api_port.fetch_add(1, std::memory_order_relaxed));
    return config;
}

int configured_port(const ApiConfig& config) {
    REQUIRE(config.listen.has_value());
    const auto separator = config.listen->rfind(':');
    REQUIRE(separator != std::string::npos);
    return std::stoi(config.listen->substr(separator + 1));
}

std::string poll_after_background_credential_read(ApiServer& server) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds{2};
    std::string outcome;
    do {
        outcome = server.poll_router_credentials_for_testing();
        if (outcome != "concurrent") return outcome;
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    } while (std::chrono::steady_clock::now() < deadline);
    return outcome;
}

void write_text(const std::filesystem::path& path,
                const std::string& body) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    REQUIRE(output);
    output << body;
    REQUIRE(output);
}

nlohmann::json get_auth_status(httplib::Client& client) {
    const auto response = client.Get("/api/auth/status");
    REQUIRE(response != nullptr);
    REQUIRE(response->status == 200);
    CHECK(response->get_header_value("Cache-Control") == "no-store");
    CHECK(response->get_header_value("X-Content-Type-Options") == "nosniff");
    CHECK(response->get_header_value("X-Frame-Options") == "SAMEORIGIN");
    return nlohmann::json::parse(response->body);
}

std::string session_cookie(const httplib::Response& response) {
    const auto header = response.get_header_value("Set-Cookie");
    const auto separator = header.find(';');
    return header.substr(0, separator);
}

void grant_local_step_up(httplib::Client& client,
                         const httplib::Headers& headers,
                         const std::string& username,
                         const std::string& password) {
    const auto response = client.Post(
        "/api/auth/step-up",
        headers,
        nlohmann::json{{"username", username}, {"password", password}}.dump(),
        "application/json");
    REQUIRE(response != nullptr);
    REQUIRE(response->status == 200);
    CHECK(nlohmann::json::parse(response->body).at("granted").get<bool>());
}

struct RawHttpResult {
    std::string response;
    bool peer_closed{false};
    std::chrono::milliseconds elapsed{};
};

class CountingSensitiveRequestReservation final
    : public SensitiveRequestReservation {
public:
    explicit CountingSensitiveRequestReservation(
        std::atomic<unsigned int>& destroyed) noexcept
        : destroyed_(destroyed) {}

    ~CountingSensitiveRequestReservation() noexcept override {
        destroyed_.fetch_add(1U, std::memory_order_release);
    }

private:
    std::atomic<unsigned int>& destroyed_;
};

RawHttpResult post_headers_without_body(
    const int port,
    const std::string_view path,
    const std::string_view cookie = {},
    const std::string_view extra_headers = {}) {
    const int socket_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(socket_fd >= 0);
    struct SocketCloser {
        int fd;
        ~SocketCloser() {
            if (fd >= 0) {
                (void)::shutdown(fd, SHUT_RDWR);
                (void)::close(fd);
            }
        }
    } closer{socket_fd};

    const timeval timeout{2, 0};
    REQUIRE(::setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO,
                         &timeout, sizeof(timeout)) == 0);
    REQUIRE(::setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO,
                         &timeout, sizeof(timeout)) == 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    REQUIRE(::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
    REQUIRE(::connect(socket_fd,
                      reinterpret_cast<const sockaddr*>(&address),
                      sizeof(address)) == 0);

    std::string request =
        "POST " + std::string{path} + " HTTP/1.1\r\n" +
        "Host: 127.0.0.1\r\n" +
        "Content-Type: application/json\r\n" +
        "Content-Length: 1048576\r\n" +
        "Connection: keep-alive\r\n";
    if (!cookie.empty()) {
        request += "Cookie: " + std::string{cookie} + "\r\n";
    }
    request += std::string{extra_headers};
    request += "\r\n";

    std::size_t sent = 0U;
    while (sent < request.size()) {
        const auto count = ::send(
            socket_fd, request.data() + sent, request.size() - sent, 0);
        REQUIRE(count > 0);
        sent += static_cast<std::size_t>(count);
    }

    const auto started = std::chrono::steady_clock::now();
    RawHttpResult result;
    std::array<char, 4096> buffer{};
    while (true) {
        const auto count = ::recv(
            socket_fd, buffer.data(), buffer.size(), 0);
        if (count > 0) {
            result.response.append(
                buffer.data(), static_cast<std::size_t>(count));
            continue;
        }
        result.peer_closed = count == 0;
        break;
    }
    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    return result;
}

RawHttpResult post_truncated_body(
    const int port,
    const std::string_view path,
    const std::string_view cookie) {
    const int socket_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(socket_fd >= 0);
    struct SocketCloser {
        int fd;
        ~SocketCloser() {
            if (fd >= 0) {
                (void)::shutdown(fd, SHUT_RDWR);
                (void)::close(fd);
            }
        }
    } closer{socket_fd};

    const timeval timeout{2, 0};
    REQUIRE(::setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO,
                         &timeout, sizeof(timeout)) == 0);
    REQUIRE(::setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO,
                         &timeout, sizeof(timeout)) == 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    REQUIRE(::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
    REQUIRE(::connect(socket_fd,
                      reinterpret_cast<const sockaddr*>(&address),
                      sizeof(address)) == 0);

    const std::string partial_body{"part"};
    const std::string request =
        "POST " + std::string{path} + " HTTP/1.1\r\n" +
        "Host: 127.0.0.1\r\n" +
        "Content-Type: text/plain\r\n" +
        "Content-Length: 16\r\n" +
        "Connection: close\r\n" +
        "Cookie: " + std::string{cookie} + "\r\n\r\n" +
        partial_body;
    std::size_t sent = 0U;
    while (sent < request.size()) {
        const auto count = ::send(
            socket_fd, request.data() + sent, request.size() - sent, 0);
        REQUIRE(count > 0);
        sent += static_cast<std::size_t>(count);
    }
    REQUIRE(::shutdown(socket_fd, SHUT_WR) == 0);

    const auto started = std::chrono::steady_clock::now();
    RawHttpResult result;
    std::array<char, 4096> buffer{};
    while (true) {
        const auto count = ::recv(
            socket_fd, buffer.data(), buffer.size(), 0);
        if (count > 0) {
            result.response.append(
                buffer.data(), static_cast<std::size_t>(count));
            continue;
        }
        result.peer_closed = count == 0;
        break;
    }
    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    return result;
}

} // namespace

TEST_CASE("missing auth file keeps the bootstrap API open") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "missing-auth.json";
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.get("/api/auth-test/protected", [] { return R"({"ok":true})"; });
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto status = get_auth_status(client);
    const auto protected_response =
        client.Get("/api/auth-test/protected");

    CHECK_FALSE(status.at("enabled").get<bool>());
    CHECK(status.at("authenticated").get<bool>());
    CHECK_FALSE(status.at("trusted_local_connection").get<bool>());
    CHECK_FALSE(status.contains("error"));
    CHECK_FALSE(status.contains("keenetic_endpoint"));
    REQUIRE(protected_response != nullptr);
    CHECK(protected_response->status == 200);
}

TEST_CASE("observer login admits status but not configuration or actions") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    SseBroadcaster broadcaster;
    ApiContext context{(directory.path / "unused-config.json").string(), broadcaster};
    context.get_service_health_fn = [] {
        ServiceHealthState result;
        result.resolver_config_hash = "not-for-observers";
        return result;
    };
    context.get_runtime_outbounds_fn = [] {
        api::RuntimeOutboundsResponse data{};
        auto& item = data.outbounds.emplace_back();
        item.status = api::ResolverLiveStatus::HEALTHY;
        item.tag = "not-for-observers";
        return data;
    };
    const auto config = auth_api_config();
    ApiServer server(config);
    register_config_handler(server, context);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post("/api/auth/login",
        R"({"observer_credentials":{"username":"admin","password":"secret"}})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers session{{"Cookie", session_cookie(*login)}};
    const auto status = client.Get("/api/auth/status", session);
    REQUIRE(status != nullptr);
    CHECK(nlohmann::json::parse(status->body).at("observer_session") == true);
    const auto summary = client.Get("/api/observer", session);
    REQUIRE(summary != nullptr);
    REQUIRE(summary->status == 200);
    const auto view = nlohmann::json::parse(summary->body);
    CHECK(view.at("service") == "stopped");
    CHECK(view.at("resolver") == "unknown");
    CHECK(view.at("draft") == false);
    CHECK(view.at("exits").at("healthy") == 1);
    CHECK(view.at("exits").at("total") == 1);
    CHECK(summary->body.find("not-for-observers") == std::string::npos);
    CHECK_FALSE(view.contains("resolver_config_hash"));
    for (const auto* path : {"/api/config", "/api/config/history", "/api/health/service"}) {
        const auto read = client.Get(path, session);
        REQUIRE(read != nullptr);
        CHECK(read->status == 403);
    }
    const auto save = client.Post("/api/config", session, "{}", "application/json");
    REQUIRE(save != nullptr);
    CHECK(save->status == 403);
}

TEST_CASE("rule counter reads use the existing session without additional credentials") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    SseBroadcaster broadcaster;
    ApiContext context{(directory.path / "unused-config.json").string(), broadcaster};
    std::atomic<unsigned int> reads{0U};
    context.get_rule_counters_fn = [&]() {
        ++reads;
        return build_rule_counters_response(Config{}, false, {});
    };
    const auto config = auth_api_config();
    ApiServer server(config);
    register_rule_counters_handler(server, context);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));

    const auto anonymous = client.Get("/api/routing/counters");
    REQUIRE(anonymous != nullptr);
    CHECK(anonymous->status == 401);
    CHECK(anonymous->get_header_value("Cache-Control") == "no-store");
    CHECK(reads.load(std::memory_order_relaxed) == 0U);

    const auto login = client.Post("/api/auth/login",
        R"({"username":"admin","password":"secret"})", "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers session{{"Cookie", session_cookie(*login)}};
    // No step-up request and no grant: both reads use just the panel session.
    for (unsigned int expected = 1U; expected <= 2U; ++expected) {
        const auto response = client.Get("/api/routing/counters", session);
        REQUIRE(response != nullptr);
        CHECK(response->status == 200);
        CHECK(response->get_header_value("Cache-Control") == "no-store");
        CHECK(reads.load(std::memory_order_relaxed) == expected);
        CHECK(nlohmann::json::parse(response->body).at("rules").empty());
    }
}

TEST_CASE("present invalid auth file fails closed as auth_misconfigured") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(auth_path, R"({"enabled":true,"password":)");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.get("/api/auth-test/protected", [] { return R"({"ok":true})"; });
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto status = get_auth_status(client);
    const auto protected_response =
        client.Get("/api/auth-test/protected");
    const auto login_response = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");

    CHECK(status.at("enabled").get<bool>());
    CHECK_FALSE(status.at("authenticated").get<bool>());
    CHECK_FALSE(status.at("trusted_local_connection").get<bool>());
    CHECK(status.at("error") == "auth_misconfigured");
    CHECK_FALSE(status.contains("keenetic_endpoint"));
    REQUIRE(protected_response != nullptr);
    CHECK(protected_response->status == 401);
    REQUIRE(login_response != nullptr);
    CHECK(login_response->status == 503);
    CHECK(nlohmann::json::parse(login_response->body).at("error") ==
          "auth_misconfigured");
}

TEST_CASE("a non-regular auth path also fails closed") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    REQUIRE(std::filesystem::create_directory(auth_path));
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto status = get_auth_status(client);
    CHECK(status.at("enabled").get<bool>());
    CHECK_FALSE(status.at("authenticated").get<bool>());
    CHECK(status.at("error") == "auth_misconfigured");
}

TEST_CASE("a successful legacy login atomically migrates auth.json") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"legacy-secret","owner_note":"preserve-me"})");
    REQUIRE(::chmod(auth_path.c_str(), 0644) == 0);
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    {
        ApiServer server(config);
        server.start();
        httplib::Client client("127.0.0.1", configured_port(config));
        const auto login = client.Post(
            "/api/auth/login",
            R"({"username":"admin","password":"legacy-secret"})",
            "application/json");
        REQUIRE(login != nullptr);
        REQUIRE(login->status == 200);
        server.stop();
    }

    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    const auto persisted = stored.at("password").get<std::string>();
    CHECK(persisted != "legacy-secret");
    CHECK(stored.at("password_format") == kLocalPasswordHashFormat);
    CHECK(local_password_hash_encoded(persisted));
    CHECK(verify_local_password(persisted, "legacy-secret") ==
          LocalPasswordVerdict::matched);
    CHECK(stored.at("owner_note") == "preserve-me");
    struct stat metadata {};
    REQUIRE(::stat(auth_path.c_str(), &metadata) == 0);
    CHECK((metadata.st_mode & 0777) == 0600);

    // A crash/restart after the rename reads the new representation and still
    // admits the owner with the same password.
    ApiServer restarted(config);
    restarted.start();
    httplib::Client restarted_client(
        "127.0.0.1", configured_port(config));
    const auto after_restart = restarted_client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"legacy-secret"})",
        "application/json");
    REQUIRE(after_restart != nullptr);
    CHECK(after_restart->status == 200);
}

TEST_CASE("an untagged legacy password may look exactly like a hash") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    const std::string legacy = encode_local_password_hash(
        "not-the-owner-password",
        "0123456789abcdef0123456789abcdef",
        1000U);
    REQUIRE(local_password_hash_encoded(legacy));
    write_text(
        auth_path,
        nlohmann::json{
            {"enabled", true},
            {"provider", "local"},
            {"username", "admin"},
            {"password", legacy},
        }
                .dump());
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    {
        ApiServer server(config);
        server.start();
        httplib::Client client("127.0.0.1", configured_port(config));
        const auto login = client.Post(
            "/api/auth/login",
            nlohmann::json{
                {"username", "admin"},
                {"password", legacy},
            }
                .dump(),
            "application/json");
        REQUIRE(login != nullptr);
        REQUIRE(login->status == 200);
        server.stop();
    }

    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    REQUIRE(stored.at("password_format") == kLocalPasswordHashFormat);
    const auto persisted = stored.at("password").get<std::string>();
    REQUIRE(local_password_hash_encoded(persisted));
    CHECK(verify_local_password(persisted, legacy) ==
          LocalPasswordVerdict::matched);

    // The atomic password+format publication remains usable after restart.
    ApiServer restarted(config);
    restarted.start();
    httplib::Client restarted_client(
        "127.0.0.1", configured_port(config));
    const auto after_restart = restarted_client.Post(
        "/api/auth/login",
        nlohmann::json{
            {"username", "admin"},
            {"password", legacy},
        }
            .dump(),
        "application/json");
    REQUIRE(after_restart != nullptr);
    CHECK(after_restart->status == 200);
}

TEST_CASE("an explicitly tagged damaged local password fails closed") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        nlohmann::json{
            {"enabled", true},
            {"provider", "local"},
            {"username", "admin"},
            {"password", kLocalPasswordHashFormat},
            {"password_format", kLocalPasswordHashFormat},
        }
                .dump());
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto status = get_auth_status(client);
    CHECK(status.at("error") == "auth_misconfigured");
    const auto login = client.Post(
        "/api/auth/login",
        nlohmann::json{
            {"username", "admin"},
            {"password", kLocalPasswordHashFormat},
        }
            .dump(),
        "application/json");
    REQUIRE(login != nullptr);
    CHECK(login->status == 503);
}

TEST_CASE("a pre-commit migration failure never locks out the legacy owner") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    const std::string legacy =
        R"({"enabled":true,"provider":"local","username":"admin","password":"legacy-secret"})";
    write_text(auth_path, legacy);
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard write_fault(
        "KEEN_PBR_TEST_AUTH_WRITE_FAULT", "write");

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto login = client.Post(
            "/api/auth/login",
            R"({"username":"admin","password":"legacy-secret"})",
            "application/json");
        REQUIRE(login != nullptr);
        CHECK(login->status == 200);
    }
    server.stop();

    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    CHECK(stored.at("password") == "legacy-secret");
    CHECK_FALSE(stored.contains("password_format"));
}

TEST_CASE("a post-rename migration sync failure keeps old and new boots usable") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"legacy-secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard write_fault(
        "KEEN_PBR_TEST_AUTH_WRITE_FAULT", "directory_fsync");

    const auto config = auth_api_config();
    {
        ApiServer server(config);
        server.start();
        httplib::Client client("127.0.0.1", configured_port(config));
        const auto login = client.Post(
            "/api/auth/login",
            R"({"username":"admin","password":"legacy-secret"})",
            "application/json");
        REQUIRE(login != nullptr);
        CHECK(login->status == 200);
        server.stop();
    }

    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    const auto persisted = stored.at("password").get<std::string>();
    CHECK(stored.at("password_format") == kLocalPasswordHashFormat);
    CHECK(local_password_hash_encoded(persisted));
    CHECK(verify_local_password(persisted, "legacy-secret") ==
          LocalPasswordVerdict::matched);

    ApiServer restarted(config);
    restarted.start();
    httplib::Client restarted_client(
        "127.0.0.1", configured_port(config));
    const auto after_restart = restarted_client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"legacy-secret"})",
        "application/json");
    REQUIRE(after_restart != nullptr);
    CHECK(after_restart->status == 200);
}

TEST_CASE("auth settings are replaced atomically with private permissions") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"old","password":"old-secret"})");
    REQUIRE(::chmod(auth_path.c_str(), 0644) == 0);
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login_response = client.Post(
        "/api/auth/login",
        R"({"username":"old","password":"old-secret"})",
        "application/json");
    REQUIRE(login_response != nullptr);
    REQUIRE(login_response->status == 200);
    CHECK(login_response->get_header_value("Connection") == "close");
    const httplib::Headers headers{
        {"Cookie", session_cookie(*login_response)},
    };
    grant_local_step_up(client, headers, "old", "old-secret");
    const auto malformed = client.Post(
        "/api/auth/settings",
        headers,
        R"({"enabled":true,"provider":"local","password":"DO_NOT_ECHO",)",
        "application/json");
    REQUIRE(malformed != nullptr);
    CHECK(malformed->status == 400);
    CHECK(malformed->body.find("DO_NOT_ECHO") == std::string::npos);
    CHECK(nlohmann::json::parse(malformed->body).at("error") ==
          "invalid authentication settings request");
    const auto settings_response = client.Post(
        "/api/auth/settings",
        headers,
        R"({"enabled":true,"provider":"local","username":"new","password":"new-secret"})",
        "application/json");

    REQUIRE(settings_response != nullptr);
    CHECK(settings_response->status == 200);
    CHECK(nlohmann::json::parse(settings_response->body).at("saved") ==
          true);

    struct stat metadata {};
    REQUIRE(::stat(auth_path.c_str(), &metadata) == 0);
    CHECK((metadata.st_mode & 0777) == 0600);
    const auto stored = nlohmann::json::parse(
        std::ifstream(auth_path));
    CHECK(stored.at("username") == "new");
    // What is written is a derived key, never the password. The file is 0600,
    // but that is the only thing between it and anyone who reads it, and a
    // rescue snapshot copies this file as well.
    const auto persisted = stored.at("password").get<std::string>();
    CHECK(persisted != "new-secret");
    CHECK(persisted.find("new-secret") == std::string::npos);
    CHECK(stored.at("password_format") == kLocalPasswordHashFormat);
    CHECK(local_password_hash_encoded(persisted));
    CHECK(verify_local_password(persisted, "new-secret") ==
          LocalPasswordVerdict::matched);

    // Changing authentication invalidates every session from the old mode.
    const auto old_session_status =
        client.Get("/api/auth/status", headers);
    REQUIRE(old_session_status != nullptr);
    CHECK_FALSE(
        nlohmann::json::parse(old_session_status->body)
            .at("authenticated")
            .get<bool>());
}

TEST_CASE("authentication cannot be disabled while remote access is desired") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    const auto remote_path = directory.path / "remote-access.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    write_text(remote_path, R"({"enabled":true,"port":15443})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard remote_file(
        "KEEN_PBR_TEST_REMOTE_SETTINGS_FILE", remote_path.string());

    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers headers{
        {"Cookie", session_cookie(*login)},
    };
    grant_local_step_up(client, headers, "admin", "secret");
    const auto disable = client.Post(
        "/api/auth/settings",
        headers,
        R"({"enabled":false,"provider":"local"})",
        "application/json");

    REQUIRE(disable != nullptr);
    CHECK(disable->status == 409);
    CHECK(nlohmann::json::parse(disable->body).at("error") ==
          "remote_access_enabled");
    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    CHECK(stored.at("enabled").get<bool>());

    // Rejection neither replaces auth nor clears the administrator's session.
    const auto status = client.Get("/api/auth/status", headers);
    REQUIRE(status != nullptr);
    CHECK(nlohmann::json::parse(status->body)
              .at("authenticated")
              .get<bool>());
}

TEST_CASE("disabling local authentication removes the derived format tag") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    const auto remote_path = directory.path / "remote-access.json";
    const auto derived = encode_local_password_hash(
        "secret", "0123456789abcdef0123456789abcdef", 1000U);
    REQUIRE(local_password_hash_encoded(derived));
    write_text(
        auth_path,
        nlohmann::json{
            {"enabled", true},
            {"provider", "local"},
            {"username", "admin"},
            {"password", derived},
            {"password_format", kLocalPasswordHashFormat},
        }
            .dump());
    write_text(remote_path, R"({"enabled":false,"port":12121})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard remote_file(
        "KEEN_PBR_TEST_REMOTE_SETTINGS_FILE", remote_path.string());
    VerifiedClosedRemoteAccessGuard remote_access_closed;
    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    {
        ApiServer server(config);
        server.start();
        httplib::Client client("127.0.0.1", configured_port(config));
        const auto login = client.Post(
            "/api/auth/login",
            R"({"username":"admin","password":"secret"})",
            "application/json");
        REQUIRE(login != nullptr);
        REQUIRE(login->status == 200);
        const httplib::Headers headers{
            {"Cookie", session_cookie(*login)},
        };
        grant_local_step_up(client, headers, "admin", "secret");

        const auto disable = client.Post(
            "/api/auth/settings",
            headers,
            R"({"enabled":false,"provider":"local"})",
            "application/json");
        REQUIRE(disable != nullptr);
        CHECK(disable->status == 200);
        server.stop();
    }

    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    CHECK_FALSE(stored.at("enabled").get<bool>());
    CHECK(stored.at("password") == "");
    CHECK_FALSE(stored.contains("password_format"));

    // Restart must load the deliberately disabled state instead of treating a
    // stale representation tag as a damaged derived credential.
    ApiServer restarted(config);
    restarted.start();
    httplib::Client restarted_client(
        "127.0.0.1", configured_port(config));
    const auto status = get_auth_status(restarted_client);
    CHECK_FALSE(status.at("enabled").get<bool>());
    CHECK_FALSE(status.contains("error"));
}

TEST_CASE(
    "Keenetic provider switch preserves local auth until capability is usable") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    const auto remote_path = directory.path / "remote-access.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"local-secret"})");
    write_text(remote_path, R"({"enabled":false,"port":12121})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard remote_file(
        "KEEN_PBR_TEST_REMOTE_SETTINGS_FILE", remote_path.string());
    VerifiedClosedRemoteAccessGuard remote_access_closed;
    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    std::atomic<unsigned int> forwarded_credentials{0};
    httplib::Server router;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "challenge");
    });
    router.Post("/auth", [&forwarded_credentials](
                             const httplib::Request&,
                             httplib::Response& response) {
        forwarded_credentials.fetch_add(1, std::memory_order_relaxed);
        response.status = 200;
    });
    BoundHttpServer running_router(router);

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"local-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers headers{{"Cookie", session_cookie(*login)}};
    grant_local_step_up(client, headers, "admin", "local-secret");

    const auto endpoint =
        "127.0.0.1:" + std::to_string(running_router.port());
    const auto response = client.Post(
        "/api/auth/settings",
        headers,
        nlohmann::json{
            {"enabled", true},
            {"provider", "keenetic"},
            {"keenetic_endpoint_mode", "manual"},
            {"keenetic_endpoint", endpoint},
            {"username", "admin"},
            {"password", "router-secret"},
        }
            .dump(),
        "application/json");
    server.stop();

    REQUIRE(response != nullptr);
    CHECK(response->status == 503);
    const auto body = nlohmann::json::parse(response->body);
    CHECK(body.at("error") == "system_auth_capability_not_usable");
    CHECK(body.at("capability_state") == "loopback_not_accepted");
    CHECK(forwarded_credentials.load(std::memory_order_relaxed) == 0U);
    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    CHECK(stored.at("provider") == "local");
    const auto retained = stored.at("password").get<std::string>();
    CHECK(local_password_hash_encoded(retained));
    CHECK(verify_local_password(retained, "local-secret") ==
          LocalPasswordVerdict::matched);
}

TEST_CASE(
    "post-commit auth durability failure reloads the visible settings") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"old","password":"old-secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login_response = client.Post(
        "/api/auth/login",
        R"({"username":"old","password":"old-secret"})",
        "application/json");
    REQUIRE(login_response != nullptr);
    REQUIRE(login_response->status == 200);
    const httplib::Headers headers{
        {"Cookie", session_cookie(*login_response)},
    };
    grant_local_step_up(client, headers, "old", "old-secret");

    EnvironmentVariableGuard write_fault(
        "KEEN_PBR_TEST_AUTH_WRITE_FAULT", "directory_fsync");
    const auto settings_response = client.Post(
        "/api/auth/settings",
        headers,
        R"({"enabled":true,"provider":"local","username":"new","password":"new-secret"})",
        "application/json");

    REQUIRE(settings_response != nullptr);
    REQUIRE(settings_response->status == 200);
    const auto result = nlohmann::json::parse(settings_response->body);
    CHECK(result.at("saved").get<bool>());
    CHECK_FALSE(result.at("durable").get<bool>());
    CHECK(result.contains("warning"));

    std::ifstream stored_file(auth_path);
    REQUIRE(stored_file.is_open());
    const auto stored = nlohmann::json::parse(stored_file);
    CHECK(stored.at("username") == "new");
    const auto persisted = stored.at("password").get<std::string>();
    CHECK(persisted != "new-secret");
    CHECK(stored.at("password_format") == kLocalPasswordHashFormat);
    CHECK(verify_local_password(persisted, "new-secret") ==
          LocalPasswordVerdict::matched);

    // The old session is invalidated and the newly visible credentials are
    // authoritative in memory immediately, not only after a process restart.
    const auto old_session_status =
        client.Get("/api/auth/status", headers);
    REQUIRE(old_session_status != nullptr);
    CHECK_FALSE(
        nlohmann::json::parse(old_session_status->body)
            .at("authenticated")
            .get<bool>());
    const auto new_login = client.Post(
        "/api/auth/login",
        R"({"username":"new","password":"new-secret"})",
        "application/json");
    REQUIRE(new_login != nullptr);
    CHECK(new_login->status == 200);
}

TEST_CASE(
    "post-commit logging exception leaves auth publication fail closed") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"old","password":"old-secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard write_fault(
        "KEEN_PBR_TEST_AUTH_WRITE_FAULT", "directory_fsync");
    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"old","password":"old-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers headers{
        {"Cookie", session_cookie(*login)},
    };
    grant_local_step_up(client, headers, "old", "old-secret");

    int settings_status = 0;
    {
        ThrowingPostCommitAuthLogger throwing_logger;
        const auto response = client.Post(
            "/api/auth/settings", headers,
            R"({"enabled":true,"provider":"local","username":"new","password":"new-secret"})",
            "application/json");
        REQUIRE(response != nullptr);
        settings_status = response->status;
    }
    CHECK(settings_status == 400);
    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    CHECK(stored.at("username") == "new");

    // The rename was visible but runtime publication did not finish. The
    // application layer must remain closed instead of reverting to the old
    // in-memory authentication snapshot.
    const auto status = client.Get("/api/auth/status");
    REQUIRE(status != nullptr);
    CHECK(status->status == 503);
}

TEST_CASE("pre-commit auth write failure preserves disk and memory") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "missing-auth.json";
    const auto remote_path = directory.path / "remote-access.json";
    write_text(remote_path, R"({"enabled":false,"port":12121})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard remote_file(
        "KEEN_PBR_TEST_REMOTE_SETTINGS_FILE", remote_path.string());
    VerifiedClosedRemoteAccessGuard remote_access_closed;
    EnvironmentVariableGuard write_fault(
        "KEEN_PBR_TEST_AUTH_WRITE_FAULT", "write");

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto settings_response = client.Post(
        "/api/auth/settings",
        R"({"enabled":false,"provider":"local","username":"new","password":"new-secret"})",
        "application/json");

    REQUIRE(settings_response != nullptr);
    CHECK(settings_response->status == 500);
    CHECK(nlohmann::json::parse(settings_response->body).at("error") ==
          "cannot write auth.json");
    CHECK_FALSE(std::filesystem::exists(auth_path));

    const auto status = get_auth_status(client);
    CHECK_FALSE(status.at("enabled").get<bool>());
    CHECK(status.at("authenticated").get<bool>());
    CHECK(status.at("no_auth_scope") == "loopback_only");
    CHECK_FALSE(status.at("network_api_blocked").get<bool>());
}

TEST_CASE("concurrent auth settings writes leave disk and memory consistent") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    const auto remote_path = directory.path / "remote-access.json";
    write_text(remote_path, R"({"enabled":false,"port":12121})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard remote_file(
        "KEEN_PBR_TEST_REMOTE_SETTINGS_FILE", remote_path.string());
    VerifiedClosedRemoteAccessGuard remote_access_closed;

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    // Both requests must cross pre-routing before either one publishes the
    // auth latch. A request which arrives after that point is intentionally
    // rejected with 503, so scheduler timing must not decide whether this
    // test exercises two admitted writers or the fail-closed publication
    // fence.
    constexpr int writer_count = 2;
    std::mutex admission_mutex;
    std::condition_variable admission_cv;
    int admitted_writers = 0;
    bool release_writers = false;
    set_auth_settings_admission_hook_for_testing([&]() {
        std::unique_lock lock(admission_mutex);
        ++admitted_writers;
        admission_cv.notify_all();
        admission_cv.wait(lock, [&]() { return release_writers; });
    });
    struct AdmissionHookReset {
        ~AdmissionHookReset() {
            reset_auth_settings_admission_hook_for_testing();
        }
    } admission_hook_reset;

    const int port = configured_port(config);
    std::atomic<bool> failed{false};
    std::vector<std::thread> writers;
    writers.reserve(writer_count);
    for (int index = 0; index < writer_count; ++index) {
        writers.emplace_back([&] {
            httplib::Client client("127.0.0.1", port);
            nlohmann::json settings{
                {"enabled", false},
                {"provider", "local"},
            };
            const auto response = client.Post(
                "/api/auth/settings",
                settings.dump(),
                "application/json");
            if (!response || response->status != 200) {
                failed.store(true, std::memory_order_relaxed);
            }
        });
    }
    bool both_admitted = false;
    {
        std::unique_lock lock(admission_mutex);
        both_admitted = admission_cv.wait_for(
            lock,
            std::chrono::seconds{5},
            [&]() { return admitted_writers == writer_count; });
        release_writers = true;
    }
    admission_cv.notify_all();
    for (auto& writer : writers) writer.join();

    REQUIRE(both_admitted);
    CHECK_FALSE(failed.load(std::memory_order_relaxed));
    std::ifstream stored_input(auth_path);
    REQUIRE(stored_input);
    const auto stored = nlohmann::json::parse(stored_input);

    httplib::Client client("127.0.0.1", port);
    const auto status = get_auth_status(client);
    CHECK(status.at("provider") == stored.at("provider"));
    CHECK_FALSE(status.at("enabled").get<bool>());

    struct stat metadata {};
    REQUIRE(::stat(auth_path.c_str(), &metadata) == 0);
    CHECK((metadata.st_mode & 0777) == 0600);
}

TEST_CASE("public auth status hides the configured Keenetic endpoint") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint":"127.0.0.1:8080"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto status = get_auth_status(client);
    CHECK(status.at("provider") == "keenetic");
    CHECK_FALSE(status.at("authenticated").get<bool>());
    CHECK_FALSE(status.contains("keenetic_endpoint"));
}

TEST_CASE("fresh auto Keenetic auth discovers the port before collecting credentials") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    const std::string installed_auth =
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint_mode":"auto","session_ttl_seconds":604800})";
    write_text(auth_path, installed_auth);
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    std::atomic<unsigned> credentials{0};
    httplib::Server router;
    router.Get("/auth", [](const auto&, auto& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Netcraze Giga");
        response.set_header("X-NDM-Challenge", "fixture-challenge");
    });
    router.Post("/auth", [&](const auto&, auto& response) {
        ++credentials;
        response.status = 200;
    });
    BoundHttpServer running_router(router);
    REQUIRE(running_router.port() != 80);
    NdmsWebDiscoveryFixture ndms(running_router.port());
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));

    // This is AuthGate's first request. Login is never attempted while this
    // response contains an error, regardless of its HTTP status.
    const auto status = get_auth_status(client);
    CHECK(status.at("enabled") == true);
    CHECK(status.at("provider") == "keenetic");
    CHECK(status.at("trusted_local_connection") == true);
    CHECK(status.at("authenticated") == false);
    REQUIRE_FALSE(status.contains("error"));
    CHECK_FALSE(status.contains("keenetic_endpoint"));
    CHECK(credentials == 0U);
    const auto preflight = client.Get("/api/auth/status?credential_transport=1");
    REQUIRE(preflight != nullptr);
    CHECK_FALSE(nlohmann::json::parse(preflight->body).contains("error"));
    CHECK(ndms.interface_reads == 1U);
    CHECK(ndms.http_config_reads == 1U);

    const auto login = client.Post(
        "/api/auth/login", R"({"username":"admin","password":"fixture-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    CHECK(credentials == 1U);
    const auto signed_in = client.Get(
        "/api/auth/status", httplib::Headers{{"Cookie", session_cookie(*login)}});
    REQUIRE(signed_in != nullptr);
    const auto signed_in_status = nlohmann::json::parse(signed_in->body);
    CHECK(signed_in_status.at("authenticated") == true);
    CHECK(signed_in_status.at("keenetic_endpoint") ==
          "127.0.0.1:" + std::to_string(running_router.port()));
    CHECK(signed_in_status.at("keenetic_endpoint_source") == "ndms");
    std::ifstream stored(auth_path);
    CHECK(nlohmann::json::parse(stored) == nlohmann::json::parse(installed_auth));
}

TEST_CASE("auto Keenetic login follows a changed port without waiting for the RCI cache") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    std::atomic<bool> old_port_open{true};
    std::atomic<unsigned> old_credentials{0}, new_credentials{0};
    httplib::Server old_router, new_router;
    old_router.Get("/auth", [&](const auto&, auto& response) {
        response.status = old_port_open ? 401 : 503;
        if (old_port_open) {
            response.set_header("X-NDM-Realm", "Keenetic");
            response.set_header("X-NDM-Challenge", "old-challenge");
        }
    });
    new_router.Get("/auth", [](const auto&, auto& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "new-challenge");
    });
    old_router.Post("/auth", [&](const auto&, auto& response) {
        ++old_credentials;
        response.status = 200;
    });
    new_router.Post("/auth", [&](const auto&, auto& response) {
        ++new_credentials;
        response.status = 200;
    });
    BoundHttpServer first(old_router), second(new_router);
    NdmsWebDiscoveryFixture ndms(first.port());
    write_text(auth_path, nlohmann::json{
        {"enabled", true}, {"provider", "keenetic"},
        {"keenetic_endpoint_mode", "auto"},
        {"keenetic_endpoint", "127.0.0.1:" + std::to_string(first.port())}
    }.dump());
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login", R"({"username":"admin","password":"fixture-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers session{{"Cookie", session_cookie(*login)}};
    REQUIRE(shared_ndms_interface_resource().get().document != nullptr);
    REQUIRE(shared_ndms_http_config_resource().get().document != nullptr);
    const auto previous_reads = ndms.http_config_reads.load();

    // Simulate a firmware port change with the process and both caches alive.
    // Do not invalidate the caches from the test or restart keen-pbr.
    old_port_open = false;
    ndms.management_port = second.port();
    const auto new_login = client.Post(
        "/api/auth/login", R"({"username":"admin","password":"fixture-secret"})",
        "application/json");
    REQUIRE(new_login != nullptr);
    REQUIRE(new_login->status == 200);
    CHECK(new_credentials == 1U);
    CHECK(old_credentials == 1U);
    CHECK(ndms.http_config_reads == previous_reads + 1U);
    const auto existing_session = client.Get("/api/auth/status", session);
    REQUIRE(existing_session != nullptr);
    const auto status = nlohmann::json::parse(existing_session->body);
    CHECK(status.at("authenticated") == true);
    CHECK(status.at("keenetic_endpoint") ==
          "127.0.0.1:" + std::to_string(second.port()));
}

TEST_CASE("auto Keenetic status recovers when startup discovery becomes available") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(auth_path,
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint_mode":"auto"})");
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    httplib::Server router;
    std::atomic<unsigned> credentials{0};
    router.Get("/auth", [](const auto&, auto& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "fixture-challenge");
    });
    router.Post("/auth", [&](const auto&, auto&) { ++credentials; });
    BoundHttpServer running_router(router);
    NdmsWebDiscoveryFixture ndms(running_router.port());
    ndms.interfaces_available = false;
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    for (int i = 0; i != 3; ++i) {
        CHECK(get_auth_status(client).at("error") == "auth_endpoint_unavailable");
    }
    CHECK(ndms.interface_reads == 1U);
    CHECK(ndms.http_config_reads == 0U);

    ndms.interfaces_available = true;
    ndms.invalidate();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{12};
    auto status = get_auth_status(client);
    while (status.contains("error") && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
        status = get_auth_status(client);
    }
    CHECK_FALSE(status.contains("error"));
    CHECK(status.at("authenticated") == false);
    CHECK(ndms.interface_reads == 2U);
    CHECK(credentials == 0U);
}

TEST_CASE("pending auto discovery does not replace a newly selected auth provider") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(auth_path,
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint_mode":"auto"})");
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    httplib::Server router;
    router.Get("/auth", [](const auto&, auto& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "fixture-challenge");
    });
    BoundHttpServer running_router(router);
    NdmsWebDiscoveryFixture ndms(running_router.port());
    std::mutex mutex;
    std::condition_variable cv;
    bool entered = false, release = false;
    ndms.before_interface_read = [&]() {
        std::unique_lock lock(mutex);
        entered = true;
        cv.notify_all();
        cv.wait(lock, [&]() { return release; });
    };
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    std::string response_body;
    std::thread request([&]() {
        httplib::Client client("127.0.0.1", configured_port(config));
        const auto response = client.Get("/api/auth/status");
        if (response) response_body = response->body;
    });
    bool discovery_started;
    {
        std::unique_lock lock(mutex);
        discovery_started = cv.wait_for(
            lock, std::chrono::milliseconds{750}, [&]() { return entered; });
    }
    server.publish_auth_provider_for_testing("local");
    {
        std::lock_guard lock(mutex);
        release = true;
    }
    cv.notify_all();
    request.join();
    REQUIRE(discovery_started);
    REQUIRE_FALSE(response_body.empty());
    const auto status = nlohmann::json::parse(response_body);
    CHECK(status.at("provider") == "local");
    CHECK_FALSE(status.contains("keenetic_endpoint"));
    CHECK_FALSE(status.contains("error"));
}

TEST_CASE("auth status does not autodiscover for local or manual authentication") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    std::string provider;
    SUBCASE("local password") { provider = "local"; }
    SUBCASE("manual router endpoint") { provider = "keenetic"; }
    write_text(auth_path, nlohmann::json{
        {"enabled", true}, {"provider", provider},
        {"username", "admin"}, {"password", "fixture-secret"},
        {"keenetic_endpoint_mode", "manual"},
        {"keenetic_endpoint", "127.0.0.1:8090"}
    }.dump());
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    NdmsWebDiscoveryFixture ndms(8090);
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto status = get_auth_status(client);
    CHECK(status.at("provider") == provider);
    CHECK_FALSE(status.contains("error"));
    CHECK(ndms.interface_reads == 0U);
    CHECK(ndms.http_config_reads == 0U);
}

TEST_CASE("a temporarily unavailable Keenetic endpoint does not consume password attempts") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    std::atomic<bool> ready{false};
    std::atomic<unsigned> credentials{0};
    httplib::Server router;
    router.Get("/auth", [&](const auto&, auto& response) {
        response.status = ready ? 401 : 503;
        if (ready) {
            response.set_header("X-NDM-Realm", "Keenetic");
            response.set_header("X-NDM-Challenge", "fixture-challenge");
        }
    });
    router.Post("/auth", [&](const auto&, auto& response) {
        ++credentials;
        response.status = 200;
    });
    BoundHttpServer running_router(router);
    NdmsWebDiscoveryFixture ndms(running_router.port());
    ndms.interfaces_available = false;
    write_text(auth_path, nlohmann::json{
        {"enabled", true}, {"provider", "keenetic"},
        {"keenetic_endpoint_mode", "auto"},
        {"keenetic_endpoint",
         "127.0.0.1:" + std::to_string(running_router.port())}
    }.dump());
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    for (int i = 0; i != 6; ++i) {
        const auto attempt = client.Post(
            "/api/auth/login", R"({"username":"admin","password":"fixture-secret"})",
            "application/json");
        REQUIRE(attempt != nullptr);
        CHECK(attempt->status == 503);
    }
    CHECK(credentials == 0U);
    ready = true;
    const auto login = client.Post(
        "/api/auth/login", R"({"username":"admin","password":"fixture-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    CHECK(login->status == 200);
    CHECK(credentials == 1U);
}

TEST_CASE("Keenetic endpoint parser accepts canonical local targets") {
    const FixedLocalAddressProvider local_addresses{
        {"127.0.0.1", "192.0.2.20"},
        {"::1"},
    };
    const auto ipv4_default =
        parse_keenetic_auth_endpoint("127.0.0.1", local_addresses);
    const auto ipv4_legacy =
        parse_keenetic_auth_endpoint("127.0.0.1:80", local_addresses);
    const auto ipv4_custom =
        parse_keenetic_auth_endpoint("127.0.0.1:65535", local_addresses);
    const auto ipv6_default =
        parse_keenetic_auth_endpoint("[::1]", local_addresses);
    const auto ipv6_custom =
        parse_keenetic_auth_endpoint("[::1]:8080", local_addresses);

    REQUIRE(ipv4_default);
    CHECK(ipv4_default->host == "127.0.0.1");
    CHECK(ipv4_default->port == 80);
    CHECK(ipv4_default->canonical == "127.0.0.1:80");
    REQUIRE(ipv4_legacy);
    CHECK(ipv4_legacy->canonical == "127.0.0.1:80");
    REQUIRE(ipv4_custom);
    CHECK(ipv4_custom->port == 65535);
    REQUIRE(ipv6_default);
    CHECK(ipv6_default->host == "::1");
    CHECK(ipv6_default->canonical == "[::1]:80");
    REQUIRE(ipv6_custom);
    CHECK(ipv6_custom->canonical == "[::1]:8080");

    const auto lan_endpoint =
        parse_keenetic_auth_endpoint("192.0.2.20:777", local_addresses);
    REQUIRE(lan_endpoint);
    CHECK(lan_endpoint->host == "192.0.2.20");
    CHECK(lan_endpoint->port == 777);
}

TEST_CASE("Keenetic endpoint parser rejects SSRF and parser bypass forms") {
    const FixedLocalAddressProvider local_addresses{
        {"127.0.0.1"},
        {"::1"},
    };
    const std::vector<std::string> rejected{
        "",
        "localhost:80",
        "127.0.0.2:80",
        "127.0.0.1.evil:80",
        "127.1:80",
        "2130706433:80",
        "0x7f000001:80",
        "http://127.0.0.1:80",
        "127.0.0.1:80/auth",
        "127.0.0.1:80?x=1",
        "127.0.0.1:80#fragment",
        "admin@127.0.0.1:80",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:-1",
        "127.0.0.1:+80",
        "127.0.0.1:80junk",
        "127.0.0.1:",
        "127.0.0.1:80\nHost:evil",
        "::1",
        "[::1",
        "[::1]extra",
        "[::1]:0",
        "[::1]:65536",
        "[0:0:0:0:0:0:0:1]:80",
        "[::ffff:127.0.0.1]:80",
    };

    for (const auto& endpoint : rejected) {
        CAPTURE(endpoint);
        std::string error;
        CHECK_FALSE(parse_keenetic_auth_endpoint(
            endpoint, local_addresses, &error));
        CHECK_FALSE(error.empty());
    }
}

TEST_CASE("auto Keenetic auth treats an invalid fallback as unavailable") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint":"192.0.2.10:80"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto status = get_auth_status(client);
    CHECK(status.at("enabled").get<bool>());
    CHECK_FALSE(status.at("authenticated").get<bool>());
    CHECK(status.at("error") == "auth_endpoint_unavailable");
}

TEST_CASE("manual Keenetic auth rejects an invalid local endpoint") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint_mode":"manual","keenetic_endpoint":"192.0.2.10:80"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto status = get_auth_status(client);
    CHECK(status.at("enabled").get<bool>());
    CHECK_FALSE(status.at("authenticated").get<bool>());
    CHECK(status.at("error") == "auth_misconfigured");
}

TEST_CASE("auth settings reject a non-loopback Keenetic endpoint") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "missing-auth.json";
    const auto remote_path = directory.path / "remote-access.json";
    write_text(remote_path, R"({"enabled":false,"port":12121})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard remote_file(
        "KEEN_PBR_TEST_REMOTE_SETTINGS_FILE", remote_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    const auto response = client.Post(
        "/api/auth/settings",
        R"({"enabled":false,"provider":"keenetic","keenetic_endpoint":"http://127.0.0.1:80/auth"})",
        "application/json");

    REQUIRE(response != nullptr);
    CHECK(response->status == 400);
    CHECK(nlohmann::json::parse(response->body).at("error") ==
          "invalid Keenetic endpoint");
    CHECK_FALSE(std::filesystem::exists(auth_path));
}

TEST_CASE("Keenetic login serializes an adversarial username as JSON data") {
    httplib::Server router;
    const std::string username =
        R"(admin"},"injected":true,"login":"attacker)";
    std::optional<nlohmann::json> received;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "challenge");
        response.set_header("Set-Cookie", "session=test; Path=/");
    });
    router.Post("/auth", [&received, &username](
                             const httplib::Request& request,
                             httplib::Response& response) {
        received = nlohmann::json::parse(request.body);
        response.status =
            received->is_object() &&
                    received->size() == 2U &&
                    received->value("login", std::string{}) == username &&
                    !received->contains("injected")
                ? 200
                : 401;
    });
    BoundHttpServer running(router);

    const auto result = verify_keenetic_credentials(
        "127.0.0.1:" + std::to_string(running.port()),
        username,
        "secret");

    CHECK(result.authenticated);
    CHECK(result.endpoint_verified);
    REQUIRE(received.has_value());
    CHECK(received->at("login") == username);
    CHECK(received->contains("password"));
    CHECK_FALSE(received->contains("injected"));
}

TEST_CASE("Keenetic login fails closed when router sends no challenge") {
    httplib::Server router;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 200;
        response.set_content(R"({"authenticated":true})", "application/json");
    });
    BoundHttpServer running(router);

    const auto result = verify_keenetic_credentials(
        "127.0.0.1:" + std::to_string(running.port()),
        "admin",
        "secret");

    CHECK(result.reachable);
    CHECK_FALSE(result.authenticated);
    CHECK_FALSE(result.endpoint_verified);
    CHECK(result.error == "router authentication is not enabled");
}

TEST_CASE("Keenetic login keeps firmware errors distinct without exposing its response") {
    int challenge_status = 401, login_status = 401, expected_status = 401;
    std::string expected_code = "keenetic_auth_rejected";
    std::string retry_after;
    std::vector<std::string> schemes;
    SUBCASE("firmware did not confirm login") {}
    SUBCASE("NDW4 rejects an unknown user") {
        schemes = {"x-ndw4-interactive"};
    }
    SUBCASE("dual offer rejects a sign-in without a legacy retry") {
        schemes = {"x-ndw2-interactive", "x-ndw4-interactive endpoint=\"/private-fixture\""};
    }
    SUBCASE("combined challenges are case insensitive") {
        schemes = {"x-ndw2-interactive, X-NDW4-Interactive"};
    }
    SUBCASE("a quoted parameter and a longer token are not an NDW4 offer") {
        schemes = {"Other realm=\"private-fixture, x-ndw4-interactive foo\", x-ndw4-interactive-other"};
    }
    SUBCASE("firmware denied access") {
        login_status = expected_status = 403;
        expected_code = "keenetic_auth_forbidden";
    }
    SUBCASE("firmware temporarily limited login") {
        schemes = {"x-ndw2-interactive", "x-ndw4-interactive"};
        login_status = expected_status = 429;
        expected_code = "keenetic_auth_limited";
        retry_after = "75";
    }
    SUBCASE("invalid delay is never echoed") {
        login_status = expected_status = 429;
        expected_code = "keenetic_auth_limited";
        retry_after = "75-private-fixture";
    }
    SUBCASE("firmware service failure is not a bad password") {
        login_status = expected_status = 503;
        expected_code = "keenetic_auth_unavailable";
    }
    SUBCASE("unexpected login response is not success") {
        login_status = 302;
        expected_status = 503;
        expected_code = "keenetic_auth_protocol";
    }
    SUBCASE("challenge rate limit never submits a credential") {
        challenge_status = expected_status = 429;
        expected_code = "keenetic_auth_limited";
        retry_after = "75";
    }
    SUBCASE("challenge refusal never submits a credential") {
        challenge_status = expected_status = 403;
        expected_code = "keenetic_auth_forbidden";
    }
    std::atomic<unsigned> submissions{0};
    httplib::Server router;
    const auto respond = [&](httplib::Response& response, int status) {
        response.status = status;
        response.set_header("Set-Cookie", "fixture=private-fixture; Path=/");
        if (!retry_after.empty()) response.set_header("Retry-After", retry_after);
        response.set_content("private-fixture", "text/plain");
    };
    router.Get("/auth", [&](const auto&, auto& response) {
        respond(response, challenge_status);
        for (const auto& scheme : schemes)
            response.set_header("WWW-Authenticate", scheme);
        response.set_header("X-NDM-Realm", "fixture-realm");
        response.set_header("X-NDM-Challenge", "private-fixture");
    });
    router.Post("/auth", [&](const auto&, auto& response) {
        ++submissions;
        respond(response, login_status);
    });
    BoundHttpServer running(router);
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(auth_path, nlohmann::json{
        {"enabled", true}, {"provider", "keenetic"},
        {"keenetic_endpoint_mode", "manual"},
        {"keenetic_endpoint", "127.0.0.1:" + std::to_string(running.port())}
    }.dump());
    EnvironmentVariableGuard auth_file("KEEN_PBR_AUTH_FILE", auth_path.string());
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto response = client.Post(
        "/api/auth/login", R"({"username":"fixture","password":"private-fixture"})",
        "application/json");
    REQUIRE(response != nullptr);
    CHECK(response->status == expected_status);
    CHECK(nlohmann::json::parse(response->body).at("code") == expected_code);
    CHECK(response->body.find("private-fixture") == std::string::npos);
    CHECK_FALSE(response->has_header("Set-Cookie"));
    CHECK(response->get_header_value("Retry-After") == (retry_after == "75" ? "75" : ""));
    CHECK(submissions.load() == (challenge_status == 401 ? 1U : 0U));
}

TEST_CASE("NDW4 requires both proofs, honors resource bounds and never retries NDW2") {
    bool dual = false, reject = false, too_costly = false, wrong = false;
    bool premature = false, malformed = false;
    SUBCASE("NDW4 only") {}
    SUBCASE("prefer NDW4 when both are offered") { dual = true; }
    SUBCASE("wrong password never reaches the final POST") { dual = wrong = true; }
    SUBCASE("final 401") { reject = true; }
    SUBCASE("untrusted memory cost") { too_costly = true; }
    SUBCASE("200 before proof") { premature = true; }
    SUBCASE("malformed exchange") { malformed = true; }
    using Json = nlohmann::json;
    httplib::Server router;
    router.Get("/auth", [&](const auto&, auto& response) {
        response.status = 401;
        response.set_header("Set-Cookie", "sid=fixture; Path=/");
        response.set_header("WWW-Authenticate", "x-ndw4-interactive");
        if (dual) {
            response.set_header("WWW-Authenticate", "x-ndw2-interactive");
            response.set_header("X-NDM-Realm", "old");
            response.set_header("X-NDM-Challenge", "old");
        }
    });
    // Independent Node crypto.argon2Sync + SHA3 fixture: one lane, 8 KiB, two passes.
    const auto client_key = base64_decode("CinyGghrU1HL07s/25XByw/1dPzJw6hBKTunLF11yvvZtyZvUX0f8hOkXOBsVnSgscMvMwLlvpIeycfUPaG+mA==");
    const auto stored = base64_decode("JvB1TUWqYfAlO8vn6rnbJ3qqm2i/b8JwuFKWSem4ZsI5o7V+ft+7UTSq0K/6QaSAhhBo/Ub/iO8tDHzbtcuFQQ==");
    const auto server_key = base64_decode("4orPlWgQNjTBQjt+pgiB27ejhMjjNnfl0dslm2/hqnqmnYHtxul/BuJC2JA1J1krO7lJunqdw/72TJEFbV1sqA==");
    const auto sign = [](const std::string& key, const std::string& msg) {
        std::string digest(64, '\0');
        unsigned size = 0;
        HMAC(EVP_sha3_512(), key.data(), static_cast<int>(key.size()),
             reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
             reinterpret_cast<unsigned char*>(digest.data()), &size);
        return digest;
    };
    std::atomic<int> posts{0};
    std::string transcript;
    router.Post("/auth", [&](const auto& req, auto& rsp) {
        ++posts;
        const auto body = Json::parse(req.body);
        rsp.status = 400;
        if (req.get_header_value("Cookie") != "sid=fixture" ||
            body.at("login") != "fixture" || body.contains("password")) return;
        const auto send = [&](const Json& data) {
            rsp.status = 401;
            rsp.set_header("X-NDM-Data", base64_encode(data.dump()));
        };
        if (posts == 1) {
            const auto nonce = body.at("nonce").template get<std::string>();
            if (base64_decode(nonce).size() != 16) return;
            if (premature) { rsp.status = 200; return; }
            const auto salt = base64_encode("0123456789abcdef");
            transcript = "login1=fixture,nonce1=" + nonce +
                         ";iter2=2,memcost2=8,nonce2=peer@nonce,salt2=" + salt +
                         ";login3=fixture,nonce3=peer@nonce";
            send({{"nonce","peer@nonce"},{"salt",salt},{"iter",2},
                  {"memcost",too_costly ? 2147483648U : 8U}});
            return;
        }
        if (body.at("nonce") != "peer@nonce") return;
        const auto signature = base64_encode(sign(server_key, transcript));
        const auto expected = [&](const std::string& msg) {
            auto masked = sign(stored, msg);
            for (std::size_t i = 0; i < masked.size(); ++i) masked[i] ^= client_key[i];
            return base64_encode(masked);
        };
        if (posts == 2 && (wrong || body.at("proof") == expected(transcript))) {
            if (malformed) { rsp.status = 401; return; }
            send({{"signature", signature}});
        } else if (posts == 3 && body.at("signature-proof") ==
                                 expected(transcript + ";signature4=" + signature)) {
            rsp.status = reject ? 401 : 200;
        }
    });
    BoundHttpServer running(router);
    const auto endpoint = "127.0.0.1:" + std::to_string(running.port());
    CHECK(probe_keenetic_auth_challenge(endpoint));
    const auto result = verify_keenetic_credentials(
        endpoint, "fixture", wrong ? "incorrect" : "fixture-secret");
    CHECK(result.ndw4_offered);
    CHECK(result.endpoint_verified);
    CHECK(result.protocol_error == (too_costly || premature || malformed));
    CHECK(result.authenticated == !(wrong || reject || too_costly || premature || malformed));
    CHECK(posts.load() == ((too_costly || premature) ? 1 : (wrong || malformed) ? 2 : 3));
}

TEST_CASE("legacy sign-in remains available when the router accepts NDW2") {
    std::vector<std::string> schemes;
    SUBCASE("older firmware sends no scheme list") {}
    SUBCASE("explicit NDW2") { schemes = {"x-ndw2-interactive"}; }
    std::atomic<unsigned> submissions{0};
    httplib::Server router;
    router.Get("/auth", [&](const auto&, auto& response) {
        response.status = 401;
        for (const auto& scheme : schemes)
            response.set_header("WWW-Authenticate", scheme);
        response.set_header("X-NDM-Realm", "fixture-realm");
        response.set_header("X-NDM-Challenge", "fixture-challenge");
    });
    router.Post("/auth", [&](const auto&, auto& response) {
        ++submissions;
        response.status = 200;
    });
    BoundHttpServer running(router);
    const auto endpoint = "127.0.0.1:" + std::to_string(running.port());
    CHECK(probe_keenetic_auth_challenge(endpoint));
    const auto result = verify_keenetic_credentials(endpoint, "fixture", "fixture");
    CHECK(result.authenticated);
    CHECK_FALSE(result.method_unavailable);
    CHECK(submissions.load() == 1);
}

TEST_CASE("login failures are rate limited per remote address") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    for (std::size_t index = 0;
         index < kAuthLoginMaxFailures;
         ++index) {
        const auto response = client.Post(
            "/api/auth/login",
            R"({"username":"admin","password":"wrong"})",
            "application/json");
        REQUIRE(response != nullptr);
        CHECK(response->status == 401);
    }

    const auto blocked = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(blocked != nullptr);
    CHECK(blocked->status == 429);
    CHECK(blocked->get_header_value("Retry-After") == "60");
}

TEST_CASE("rate limiter is per-source bounded and garbage collects stale entries") {
    using Clock = AuthLoginRateLimiter::Clock;
    const auto start = Clock::time_point{std::chrono::seconds{100}};
    AuthLoginRateLimiter limiter({
        2,
        std::chrono::seconds{10},
        std::chrono::seconds{20},
        2,
    });

    limiter.record_failure("192.0.2.1", start);
    limiter.record_failure("192.0.2.1", start + std::chrono::seconds{1});
    CHECK_FALSE(limiter.allow(
        "192.0.2.1", start + std::chrono::seconds{2}));
    CHECK(limiter.allow(
        "192.0.2.2", start + std::chrono::seconds{2}));

    limiter.record_failure(
        "192.0.2.2", start + std::chrono::seconds{2});
    CHECK(limiter.tracked_source_count(
              start + std::chrono::seconds{2}) <= 2);
    limiter.record_failure(
        "192.0.2.3", start + std::chrono::seconds{3});
    CHECK(limiter.tracked_source_count(
              start + std::chrono::seconds{3}) <= 2);
    CHECK_FALSE(limiter.allow(
        "192.0.2.4", start + std::chrono::seconds{4}));
    CHECK(limiter.allow(
        "192.0.2.4", start + std::chrono::seconds{24}));

    CHECK(limiter.tracked_source_count(
              start + std::chrono::seconds{40}) == 0);
    CHECK(limiter.allow(
        "192.0.2.1", start + std::chrono::seconds{40}));
}

TEST_CASE("rate limiter normalizes IPv4-mapped peer addresses") {
    using Clock = AuthLoginRateLimiter::Clock;
    const auto start = Clock::time_point{std::chrono::seconds{100}};
    AuthLoginRateLimiter limiter({
        2,
        std::chrono::seconds{10},
        std::chrono::seconds{20},
        8,
    });

    limiter.record_failure("127.0.0.1", start);
    limiter.record_failure(
        "::ffff:127.0.0.1", start + std::chrono::seconds{1});
    CHECK_FALSE(limiter.allow(
        "127.0.0.1", start + std::chrono::seconds{2}));
}

TEST_CASE("queued auth settings cannot publish after an earlier request revokes its session") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    const auto remote_path = directory.path / "remote-access.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    write_text(remote_path, R"({"enabled":false,"port":12121})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard remote_file(
        "KEEN_PBR_TEST_REMOTE_SETTINGS_FILE", remote_path.string());
    VerifiedClosedRemoteAccessGuard remote_access_closed;
    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    const int port = configured_port(config);
    httplib::Client client("127.0.0.1", port);
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const std::string cookie = session_cookie(*login);
    const httplib::Headers session{{"Cookie", cookie}};
    grant_local_step_up(client, session, "admin", "secret");

    std::mutex admission_mutex;
    std::condition_variable admission_cv;
    int admitted = 0;
    bool release_first = false;
    set_auth_settings_admission_hook_for_testing([&]() {
        std::unique_lock lock(admission_mutex);
        ++admitted;
        admission_cv.notify_all();
        if (admitted == 1) {
            admission_cv.wait(lock, [&]() { return release_first; });
        }
    });
    struct AdmissionHookReset {
        ~AdmissionHookReset() {
            reset_auth_settings_admission_hook_for_testing();
        }
    } admission_hook_reset;

    std::atomic<int> queued_status{0};
    std::thread queued([&]() {
        httplib::Client queued_client("127.0.0.1", port);
        const httplib::Headers queued_session{{"Cookie", cookie}};
        const auto response = queued_client.Post(
            "/api/auth/settings", queued_session,
            R"({"enabled":true,"provider":"local","username":"attacker","password":"replacement"})",
            "application/json");
        queued_status.store(
            response ? response->status : -1,
            std::memory_order_release);
    });

    bool first_admitted = false;
    {
        std::unique_lock lock(admission_mutex);
        first_admitted = admission_cv.wait_for(
            lock, std::chrono::seconds{5}, [&]() { return admitted == 1; });
    }
    int disabling_status = -1;
    if (first_admitted) {
        const auto disabling = client.Post(
            "/api/auth/settings", session,
            R"({"enabled":false,"provider":"local"})",
            "application/json");
        disabling_status = disabling ? disabling->status : -1;
    }
    {
        std::lock_guard lock(admission_mutex);
        release_first = true;
    }
    admission_cv.notify_all();
    queued.join();

    REQUIRE(first_admitted);
    REQUIRE(disabling_status == 200);
    CHECK(queued_status.load(std::memory_order_acquire) == 401);
    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    CHECK_FALSE(stored.at("enabled").get<bool>());
    CHECK(stored.at("provider") == "local");
    const bool attacker_published =
        stored.contains("username") && stored.at("username") == "attacker";
    CHECK_FALSE(attacker_published);
}

TEST_CASE("queued auth settings cannot publish after its step-up grant expires") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    VerifiedClosedRemoteAccessGuard remote_access_closed;
    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    const int port = configured_port(config);
    httplib::Client client("127.0.0.1", port);
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const std::string cookie = session_cookie(*login);
    const httplib::Headers session{{"Cookie", cookie}};
    grant_local_step_up(client, session, "admin", "secret");

    std::mutex admission_mutex;
    std::condition_variable admission_cv;
    bool admitted = false;
    bool release = false;
    set_auth_settings_admission_hook_for_testing([&]() {
        std::unique_lock lock(admission_mutex);
        admitted = true;
        admission_cv.notify_all();
        admission_cv.wait(lock, [&]() { return release; });
    });
    struct AdmissionHookReset {
        ~AdmissionHookReset() {
            reset_auth_settings_admission_hook_for_testing();
        }
    } admission_hook_reset;

    std::atomic<int> queued_status{0};
    std::thread queued([&]() {
        httplib::Client queued_client("127.0.0.1", port);
        const auto response = queued_client.Post(
            "/api/auth/settings", session,
            R"({"enabled":true,"provider":"local","username":"attacker","password":"replacement"})",
            "application/json");
        queued_status.store(
            response ? response->status : -1,
            std::memory_order_release);
    });

    bool request_admitted = false;
    {
        std::unique_lock lock(admission_mutex);
        request_admitted = admission_cv.wait_for(
            lock, std::chrono::seconds{5}, [&]() { return admitted; });
    }
    const auto separator = cookie.find('=');
    if (request_admitted && separator != std::string::npos) {
        server.revoke_step_up_grant_for_testing(cookie.substr(separator + 1));
    }
    {
        std::lock_guard lock(admission_mutex);
        release = true;
    }
    admission_cv.notify_all();
    queued.join();

    REQUIRE(request_admitted);
    REQUIRE(separator != std::string::npos);
    CHECK(queued_status.load(std::memory_order_acquire) == 403);
    const auto stored = nlohmann::json::parse(std::ifstream(auth_path));
    CHECK(stored.at("username") == "admin");
    CHECK_FALSE(stored.at("password") == "replacement");
}

TEST_CASE("login admission cannot cross a local to Keenetic publication") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"local-secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    std::atomic<unsigned int> forwarded_credentials{0U};
    httplib::Server router;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "challenge");
    });
    router.Post("/auth", [&forwarded_credentials](
                             const httplib::Request&,
                             httplib::Response& response) {
        forwarded_credentials.fetch_add(1U, std::memory_order_relaxed);
        response.status = 200;
    });
    BoundHttpServer running_router(router);

    std::mutex hook_mutex;
    std::condition_variable hook_cv;
    bool admitted = false;
    bool release = false;
    CredentialHandlerAdmissionHookGuard admission_hook(
        [&](const std::string_view path) {
            if (path != "/api/auth/login") return;
            std::unique_lock lock(hook_mutex);
            admitted = true;
            hook_cv.notify_all();
            hook_cv.wait(lock, [&]() { return release; });
        });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    std::atomic<int> login_status{-1};
    std::thread login_thread([&]() {
        httplib::Client client("127.0.0.1", configured_port(config));
        const auto response = client.Post(
            "/api/auth/login",
            R"({"username":"admin","password":"DO_NOT_FORWARD"})",
            "application/json");
        login_status.store(
            response ? response->status : -1,
            std::memory_order_release);
    });

    bool request_admitted = false;
    {
        std::unique_lock lock(hook_mutex);
        request_admitted = hook_cv.wait_for(
            lock, std::chrono::seconds{5}, [&]() { return admitted; });
    }
    if (request_admitted) {
        server.publish_auth_provider_for_testing(
            "keenetic",
            "127.0.0.1:" + std::to_string(running_router.port()));
    }
    {
        std::lock_guard lock(hook_mutex);
        release = true;
    }
    hook_cv.notify_all();
    login_thread.join();

    REQUIRE(request_admitted);
    CHECK(login_status.load(std::memory_order_acquire) == 403);
    CHECK(forwarded_credentials.load(std::memory_order_relaxed) == 0U);
}

TEST_CASE("step-up admission cannot cross a local to Keenetic publication") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"local-secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    std::atomic<unsigned int> forwarded_credentials{0U};
    httplib::Server router;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "challenge");
    });
    router.Post("/auth", [&forwarded_credentials](
                             const httplib::Request&,
                             httplib::Response& response) {
        forwarded_credentials.fetch_add(1U, std::memory_order_relaxed);
        response.status = 200;
    });
    BoundHttpServer running_router(router);

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"local-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const std::string cookie = session_cookie(*login);

    std::mutex hook_mutex;
    std::condition_variable hook_cv;
    bool admitted = false;
    bool release = false;
    CredentialHandlerAdmissionHookGuard admission_hook(
        [&](const std::string_view path) {
            if (path != "/api/auth/step-up") return;
            std::unique_lock lock(hook_mutex);
            admitted = true;
            hook_cv.notify_all();
            hook_cv.wait(lock, [&]() { return release; });
        });
    std::atomic<int> step_up_status{-1};
    std::thread step_up_thread([&]() {
        httplib::Client step_up_client(
            "127.0.0.1", configured_port(config));
        const httplib::Headers session{{"Cookie", cookie}};
        const auto response = step_up_client.Post(
            "/api/auth/step-up", session,
            R"({"username":"admin","password":"DO_NOT_FORWARD"})",
            "application/json");
        step_up_status.store(
            response ? response->status : -1,
            std::memory_order_release);
    });

    bool request_admitted = false;
    {
        std::unique_lock lock(hook_mutex);
        request_admitted = hook_cv.wait_for(
            lock, std::chrono::seconds{5}, [&]() { return admitted; });
    }
    if (request_admitted) {
        server.publish_auth_provider_for_testing(
            "keenetic",
            "127.0.0.1:" + std::to_string(running_router.port()));
    }
    {
        std::lock_guard lock(hook_mutex);
        release = true;
    }
    hook_cv.notify_all();
    step_up_thread.join();

    REQUIRE(request_admitted);
    CHECK(step_up_status.load(std::memory_order_acquire) == 403);
    CHECK(forwarded_credentials.load(std::memory_order_relaxed) == 0U);
}

TEST_CASE("Keenetic login rejects untrusted and forwarded transport before body parsing") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint_mode":"manual","keenetic_endpoint":"127.0.0.1:8080"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    std::atomic<unsigned int> evaluations{0U};
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [&](std::string_view, std::string_view, const bool credential_fresh) {
            evaluations.fetch_add(1U, std::memory_order_relaxed);
            CHECK(credential_fresh);
            return false;
        });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));

    const auto untrusted = client.Post(
        "/api/auth/login", "this is deliberately not JSON", "application/json");
    REQUIRE(untrusted != nullptr);
    CHECK(untrusted->status == 403);
    CHECK(untrusted->get_header_value("Cache-Control") == "no-store");
    CHECK(nlohmann::json::parse(untrusted->body).at("error") ==
          "protected_secret_transport_unavailable");
    CHECK(evaluations.load(std::memory_order_relaxed) == 1U);

    const httplib::Headers forwarded{{"X-Forwarded-For", "192.168.1.5"}};
    const auto spoofed = client.Post(
        "/api/auth/login", forwarded, "still not JSON", "application/json");
    REQUIRE(spoofed != nullptr);
    CHECK(spoofed->status == 403);
    // Forwarding headers are denied before the injectable socket evaluator.
    CHECK(evaluations.load(std::memory_order_relaxed) == 1U);

    const httplib::Headers plaintext_proxy{
        {"Origin", "http://vpn.router.keenetic.pro"},
        {"Sec-Fetch-Site", "same-origin"},
        {"X-Forwarded-Proto", "https"},
    };
    const auto plaintext = client.Post(
        "/api/auth/login", plaintext_proxy, "still not JSON", "application/json");
    REQUIRE(plaintext != nullptr);
    CHECK(plaintext->status == 403);
    // A claimed forwarding scheme cannot override the browser-visible HTTP
    // Origin, and the direct-local evaluator remains bypassed.
    CHECK(evaluations.load(std::memory_order_relaxed) == 1U);

}

TEST_CASE("Keenetic login rejects ambiguous HTTPS proxy headers") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint_mode":"manual","keenetic_endpoint":"127.0.0.1:8080"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](std::string_view, std::string_view, bool) { return false; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const httplib::Headers duplicate_origin{
        {"Origin", "https://one.router.keenetic.pro"},
        {"Origin", "https://two.router.keenetic.pro"},
    };
    const auto response = client.Post(
        "/api/auth/login", duplicate_origin, "must not be parsed",
        "application/json");

    REQUIRE(response != nullptr);
    CHECK(response->status == 403);
    CHECK(nlohmann::json::parse(response->body).at("error") ==
          "protected_secret_transport_unavailable");
}

TEST_CASE("Keenetic credential gates answer and close before a withheld body") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic","keenetic_endpoint_mode":"manual","keenetic_endpoint":"127.0.0.1:8080"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](std::string_view, std::string_view, bool) { return false; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    const auto denied = post_headers_without_body(
        configured_port(config), "/api/auth/login");

    CHECK(denied.response.rfind("HTTP/1.1 403", 0U) == 0U);
    CHECK(denied.response.find("protected_secret_transport_unavailable") !=
          std::string::npos);
    CHECK(denied.response.find("Cache-Control: no-store") !=
          std::string::npos);
    CHECK(denied.response.find("Connection: close") != std::string::npos);
    CHECK(denied.peer_closed);
    CHECK(denied.elapsed < std::chrono::milliseconds{1000});
}

TEST_CASE("internal web password is opt-in, private, session-bound and revocable") {
    AuthTempDir directory;
    const auto path = directory.path / "auth.json";
    std::atomic<unsigned> forwarded{0};
    httplib::Server router;
    router.Get("/auth", [](const auto&, auto& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "fixture-challenge");
    });
    router.Post("/auth", [&](const auto&, auto& response) {
        ++forwarded;
        response.status = 200;
    });
    BoundHttpServer running(router);
    const auto endpoint = "127.0.0.1:" + std::to_string(running.port());
    write_text(path, nlohmann::json{
        {"enabled", true}, {"provider", "keenetic"}, {"owner_note", "preserve"},
        {"keenetic_endpoint_mode", "manual"}, {"keenetic_endpoint", endpoint}
    }.dump());
    EnvironmentVariableGuard file("KEEN_PBR_AUTH_FILE", path.string());
    std::atomic<bool> trusted{true};
    TrustedLocalConnectionEvaluatorGuard transport(
        [&](auto, auto, bool) { return trusted.load(); });
    const auto config = auth_api_config();
    const auto hash = encode_local_password_hash(
        "fixture-panel-password", std::string(32, 'a'), 1000U);
    const auto next = encode_local_password_hash(
        "fixture-replacement", std::string(32, 'b'), 1000U);
    REQUIRE_FALSE(hash.empty());
    REQUIRE_FALSE(next.empty());
    const std::string internal = R"({"internal_password":"fixture-panel-password"})";
    const std::string primary = R"({"username":"admin","password":"fixture-router"})";
    const auto type = "application/json";
    {
        ApiServer server(config);
        server.start();
        httplib::Client client("127.0.0.1", configured_port(config));
        CHECK_FALSE(get_auth_status(client).contains("internal_login_available"));
        CHECK_THROWS(server.set_internal_login("not-a-derived-key"));
        const auto absent = client.Post("/api/auth/login", internal, type);
        REQUIRE(absent != nullptr);
        CHECK(absent->status == 401);
        REQUIRE(server.set_internal_login(hash));
        struct stat st{};
        REQUIRE(::stat(path.c_str(), &st) == 0);
        CHECK((st.st_mode & 0777) == 0600);
        const auto disk = nlohmann::json::parse(std::ifstream(path));
        CHECK(disk.at("provider") == "keenetic");
        CHECK(disk.at("owner_note") == "preserve");
        CHECK(disk.at("keenetic_endpoint") == endpoint);
        CHECK(disk.at("internal_password_hash") == hash);
        CHECK(disk.dump().find("fixture-panel-password") == std::string::npos);
        const auto status = get_auth_status(client);
        CHECK(status.at("internal_login_available") == true);
        CHECK_FALSE(status.contains("internal_session"));
        CHECK(status.dump().find(hash) == std::string::npos);
        const auto login = client.Post("/api/auth/login", internal, type);
        REQUIRE(login != nullptr);
        REQUIRE(login->status == 200);
        const httplib::Headers headers{{"Cookie", session_cookie(*login)}};
        const auto logged = client.Get("/api/auth/status", headers);
        REQUIRE(logged != nullptr);
        CHECK(nlohmann::json::parse(logged->body).at("internal_session") == true);
        const auto mismatch = client.Post("/api/auth/step-up", headers, primary, type);
        REQUIRE(mismatch != nullptr);
        CHECK(mismatch->status == 401);
        const auto grant = client.Post("/api/auth/step-up", headers, internal, type);
        REQUIRE(grant != nullptr);
        CHECK(grant->status == 200);
        const auto mixed = client.Post("/api/auth/login",
            R"({"username":"admin","password":"fixture","internal_password":"fixture-panel-password"})", type);
        REQUIRE(mixed != nullptr);
        CHECK(mixed->status == 401);
        CHECK(forwarded == 0U);
        const auto normal = client.Post("/api/auth/login", primary, type);
        REQUIRE(normal != nullptr);
        REQUIRE(normal->status == 200);
        const httplib::Headers normal_headers{{"Cookie", session_cookie(*normal)}};
        const auto wrong = client.Post("/api/auth/step-up", normal_headers, internal, type);
        REQUIRE(wrong != nullptr);
        CHECK(wrong->status == 401);
        CHECK(forwarded == 1U);
        REQUIRE(server.set_internal_login(next));
        const auto revoked = client.Get("/api/auth/status", headers);
        REQUIRE(revoked != nullptr);
        CHECK(nlohmann::json::parse(revoked->body).at("authenticated") == false);
        const auto obsolete = client.Post("/api/auth/login", internal, type);
        REQUIRE(obsolete != nullptr);
        CHECK(obsolete->status == 401);
        CHECK(forwarded == 1U);
    }
    {
        ApiServer server(config);
        server.start();
        httplib::Client client("127.0.0.1", configured_port(config));
        const auto body = R"({"internal_password":"fixture-replacement"})";
        trusted = false;
        const auto refused = client.Post("/api/auth/login", body, type);
        REQUIRE(refused != nullptr);
        CHECK(refused->status == 403);
        trusted = true;
        const auto login = client.Post("/api/auth/login", body, type);
        REQUIRE(login != nullptr);
        REQUIRE(login->status == 200);
        const httplib::Headers headers{{"Cookie", session_cookie(*login)}};
        REQUIRE(server.set_internal_login({}));
        const auto status = client.Get("/api/auth/status", headers);
        REQUIRE(status != nullptr);
        const auto parsed = nlohmann::json::parse(status->body);
        CHECK_FALSE(parsed.contains("internal_login_available"));
        CHECK(parsed.at("authenticated") == false);
        CHECK_FALSE(nlohmann::json::parse(std::ifstream(path)).contains("internal_password_hash"));
        const auto removed = client.Post("/api/auth/login", body, type);
        REQUIRE(removed != nullptr);
        CHECK(removed->status == 401);
        CHECK(forwarded == 1U);
    }
}

TEST_CASE("panel settings preserve only the CLI-provisioned secondary verifier") {
    AuthTempDir directory;
    const auto path = directory.path / "auth.json";
    const auto remote_path = directory.path / "remote-access.json";
    write_text(remote_path, R"({"enabled":false,"port":12121})");
    EnvironmentVariableGuard remote_file(
        "KEEN_PBR_TEST_REMOTE_SETTINGS_FILE", remote_path.string());
    VerifiedClosedRemoteAccessGuard remote_access_closed;
    httplib::Server router;
    router.Get("/auth", [](const auto&, auto& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "fixture-challenge");
    });
    BoundHttpServer running(router);
    const auto endpoint = "127.0.0.1:" + std::to_string(running.port());
    nlohmann::json settings{{"enabled", true}, {"provider", "keenetic"},
                            {"keenetic_endpoint_mode", "manual"},
                            {"keenetic_endpoint", endpoint}};
    write_text(path, settings.dump());
    EnvironmentVariableGuard file("KEEN_PBR_AUTH_FILE", path.string());
    TrustedLocalConnectionEvaluatorGuard transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto hash = encode_local_password_hash(
        "fixture-panel-password", std::string(32, 'a'), 1000U);
    REQUIRE(server.set_internal_login(hash));
    const auto confirm = [&]() -> httplib::Headers {
        const auto body = R"({"internal_password":"fixture-panel-password"})";
        const auto login = client.Post("/api/auth/login", body, "application/json");
        REQUIRE(login != nullptr);
        REQUIRE(login->status == 200);
        const httplib::Headers headers{{"Cookie", session_cookie(*login)}};
        const auto grant = client.Post("/api/auth/step-up", headers, body, "application/json");
        REQUIRE(grant != nullptr);
        REQUIRE(grant->status == 200);
        return headers;
    };
    settings["internal_password_hash"] = "ignored-web-field";
    const auto save = client.Post("/api/auth/settings", confirm(), settings.dump(), "application/json");
    REQUIRE(save != nullptr);
    REQUIRE(save->status == 200);
    CHECK(save->body.find(hash) == std::string::npos);
    CHECK(nlohmann::json::parse(std::ifstream(path)).at("internal_password_hash") == hash);
    const auto change = client.Post("/api/auth/settings", confirm(),
        R"({"enabled":true,"provider":"local","username":"admin","password":"standalone-fixture"})",
        "application/json");
    REQUIRE(change != nullptr);
    REQUIRE(change->status == 200);
    CHECK_FALSE(server.internal_login_enabled());
    CHECK_FALSE(nlohmann::json::parse(std::ifstream(path)).contains("internal_password_hash"));
}

TEST_CASE("unavailable router does not disable an explicitly configured internal login") {
    AuthTempDir directory;
    const auto path = directory.path / "auth.json";
    NdmsWebDiscoveryFixture ndms(8080);
    ndms.interfaces_available = false;
    write_text(path, R"({"enabled":true,"provider":"keenetic","internal_password_hash":"damaged"})");
    EnvironmentVariableGuard file("KEEN_PBR_AUTH_FILE", path.string());
    TrustedLocalConnectionEvaluatorGuard transport(
        [](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    CHECK_FALSE(server.internal_login_enabled());
    const auto hash = encode_local_password_hash(
        "fixture-panel-password", std::string(32, 'a'), 1000U);
    {
        EnvironmentVariableGuard fault("KEEN_PBR_TEST_AUTH_WRITE_FAULT", "write");
        CHECK_THROWS(server.set_internal_login(hash));
        CHECK_FALSE(server.internal_login_enabled());
    }
    REQUIRE(server.set_internal_login(hash));
    const auto status = get_auth_status(client);
    CHECK(status.at("error") == "auth_endpoint_unavailable");
    CHECK(status.at("internal_login_available") == true);
    const auto login = client.Post("/api/auth/login",
        R"({"internal_password":"fixture-panel-password"})", "application/json");
    REQUIRE(login != nullptr);
    CHECK(login->status == 200);
}

#ifdef KEEN_PBR_HAS_CRYPT_R
TEST_CASE("Entware fallback is local, opt-in and separate from the internal password") {
    AuthTempDir directory;
    const auto path = directory.path / "auth.json";
    const auto shadow = directory.path / "shadow";
    NdmsWebDiscoveryFixture ndms(8080);
    ndms.interfaces_available = false;
    write_text(path, R"({"enabled":true,"provider":"keenetic"})");
    EnvironmentVariableGuard file("KEEN_PBR_AUTH_FILE", path.string());
    EnvironmentVariableGuard fixture("KEEN_PBR_TEST_ENTWARE_SHADOW", shadow.string());
    TrustedLocalConnectionEvaluatorGuard transport([](auto, auto, bool) { return true; });
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto hash = encode_local_password_hash("fixture-panel", std::string(32, 'f'), 1000U);
    REQUIRE(server.set_internal_login(hash));
    CHECK_THROWS(server.set_entware_login(true));
    crypt_data state{};
    const auto* encoded = ::crypt_r("fixture-router-OS", "$6$fixture$", &state);
    REQUIRE(encoded != nullptr);
    write_text(shadow, std::string("root:") + encoded + ":0:0:99999:7:::\n");
    REQUIRE(::chmod(shadow.c_str(), 0600) == 0);
    CHECK_FALSE(get_auth_status(client).contains("entware_login_available"));
    const auto* body = R"({"entware_password":"fixture-router-OS"})";
    const auto* type = "application/json";
    const auto disabled = client.Post("/api/auth/login", body, type);
    REQUIRE(disabled != nullptr);
    CHECK(disabled->status == 401);
    REQUIRE(server.set_entware_login(true));
    CHECK(get_auth_status(client).at("entware_login_available") == true);
    const auto login = client.Post("/api/auth/login", body, type);
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers headers{{"Cookie", session_cookie(*login)}};
    const auto status = client.Get("/api/auth/status", headers);
    REQUIRE(status != nullptr);
    CHECK(nlohmann::json::parse(status->body).at("entware_session") == true);
    const auto mismatch = client.Post("/api/auth/step-up", headers,
        R"({"internal_password":"fixture-panel"})", type);
    REQUIRE(mismatch != nullptr);
    CHECK(mismatch->status == 401);
    const auto grant = client.Post("/api/auth/step-up", headers, body, type);
    REQUIRE(grant != nullptr);
    CHECK(grant->status == 200);
    write_text(shadow, "root:!:0:0:99999:7:::\n");
    CHECK_FALSE(get_auth_status(client).contains("entware_login_available"));
    REQUIRE(server.set_entware_login(false));
    CHECK(nlohmann::json::parse(std::ifstream(path)).at("internal_password_hash") == hash);
    const auto after = client.Get("/api/auth/status", headers);
    REQUIRE(after != nullptr);
    CHECK(nlohmann::json::parse(after->body).at("authenticated") == false);
}
#endif

TEST_CASE("internal provisioning does not replace a standalone local account") {
    AuthTempDir directory;
    const auto path = directory.path / "auth.json";
    write_text(path, R"({"enabled":true,"provider":"local","username":"admin","password":"fixture"})");
    EnvironmentVariableGuard file("KEEN_PBR_AUTH_FILE", path.string());
    ApiServer server(auth_api_config());
    const auto hash = encode_local_password_hash("fixture", std::string(32, 'c'), 1000U);
    CHECK_THROWS(server.set_internal_login(hash));
    CHECK_FALSE(server.internal_login_enabled());
    CHECK_FALSE(nlohmann::json::parse(std::ifstream(path)).contains("internal_password_hash"));
}

TEST_CASE("Keenetic login and step-up use trusted local HTTP transport") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    std::atomic<unsigned int> forwarded_credentials{0U};
    httplib::Server router;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "challenge");
    });
    router.Post("/auth", [&forwarded_credentials](
                             const httplib::Request&,
                             httplib::Response& response) {
        forwarded_credentials.fetch_add(1U, std::memory_order_relaxed);
        response.status = 200;
    });
    BoundHttpServer running_router(router);
    write_text(
        auth_path,
        nlohmann::json{
            {"enabled", true},
            {"provider", "keenetic"},
            {"keenetic_endpoint_mode", "manual"},
            {"keenetic_endpoint",
             "127.0.0.1:" + std::to_string(running_router.port())},
        }.dump());
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    std::atomic<unsigned int> evaluations{0U};
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [&](std::string_view remote, std::string_view local,
            const bool credential_fresh) {
            CHECK_FALSE(remote.empty());
            CHECK_FALSE(local.empty());
            CHECK(credential_fresh);
            evaluations.fetch_add(1U, std::memory_order_relaxed);
            return true;
        });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"router-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers session{{"Cookie", session_cookie(*login)}};
    const auto step_up = client.Post(
        "/api/auth/step-up",
        session,
        R"({"username":"admin","password":"router-secret"})",
        "application/json");
    REQUIRE(step_up != nullptr);
    CHECK(step_up->status == 200);
    CHECK(nlohmann::json::parse(step_up->body).at("granted").get<bool>());
    CHECK(evaluations.load(std::memory_order_relaxed) == 2U);
    CHECK(forwarded_credentials.load(std::memory_order_relaxed) == 2U);
}

TEST_CASE("Keenetic login and step-up allow router-owned HTTPS proxy transport") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    std::atomic<unsigned int> forwarded_credentials{0U};
    httplib::Server router;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "challenge");
    });
    router.Post("/auth", [&forwarded_credentials](
                             const httplib::Request&,
                             httplib::Response& response) {
        forwarded_credentials.fetch_add(1U, std::memory_order_relaxed);
        response.status = 200;
    });
    BoundHttpServer running_router(router);
    write_text(
        auth_path,
        nlohmann::json{
            {"enabled", true},
            {"provider", "keenetic"},
            {"keenetic_endpoint_mode", "manual"},
            {"keenetic_endpoint",
             "127.0.0.1:" + std::to_string(running_router.port())},
        }.dump());
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    std::atomic<unsigned int> local_evaluations{0U};
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [&](std::string_view, std::string_view, bool) {
            local_evaluations.fetch_add(1U, std::memory_order_relaxed);
            return false;
        });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const httplib::Headers https_proxy{
        {"Origin", "https://vpn.router.keenetic.pro"},
        {"Sec-Fetch-Site", "same-origin"},
        {"X-Forwarded-For", "198.51.100.25"},
        {"X-Forwarded-Proto", "https"},
    };
    const auto login = client.Post(
        "/api/auth/login",
        https_proxy,
        R"({"username":"admin","password":"router-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    CHECK(login->get_header_value("Set-Cookie").find("; Secure") !=
          std::string::npos);

    auto step_up_headers = https_proxy;
    step_up_headers.emplace("Cookie", session_cookie(*login));
    const auto step_up = client.Post(
        "/api/auth/step-up",
        step_up_headers,
        R"({"username":"admin","password":"router-secret"})",
        "application/json");
    REQUIRE(step_up != nullptr);
    CHECK(step_up->status == 200);
    CHECK(nlohmann::json::parse(step_up->body).at("granted").get<bool>());
    // X-Forwarded-For prevents this request from entering the direct-LAN
    // evaluator; only the separate router-owned HTTPS proof may admit it.
    CHECK(local_evaluations.load(std::memory_order_relaxed) == 0U);
    CHECK(forwarded_credentials.load(std::memory_order_relaxed) == 2U);

    const auto settings = client.Post(
        "/api/auth/settings",
        step_up_headers,
        R"({"enabled":true,"provider":"keenetic"})",
        "application/json");
    REQUIRE(settings != nullptr);
    CHECK(settings->status == 403);

    const auto logout = client.Post(
        "/api/auth/logout", step_up_headers, "", "application/json");
    REQUIRE(logout != nullptr);
    CHECK(logout->status == 200);
    CHECK(logout->get_header_value("Set-Cookie").find("; Secure") !=
          std::string::npos);
}

TEST_CASE("Keenetic step-up rejects stale local proof before forwarding credentials") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    std::atomic<unsigned int> forwarded_credentials{0U};
    httplib::Server router;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "challenge");
    });
    router.Post("/auth", [&forwarded_credentials](
                             const httplib::Request&,
                             httplib::Response& response) {
        forwarded_credentials.fetch_add(1U, std::memory_order_relaxed);
        response.status = 200;
    });
    BoundHttpServer running_router(router);
    write_text(
        auth_path,
        nlohmann::json{
            {"enabled", true},
            {"provider", "keenetic"},
            {"keenetic_endpoint_mode", "manual"},
            {"keenetic_endpoint",
             "127.0.0.1:" + std::to_string(running_router.port())},
        }.dump());
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    std::atomic<bool> transport_trusted{true};
    std::atomic<unsigned int> evaluations{0U};
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [&](std::string_view, std::string_view,
            const bool credential_fresh) {
            CHECK(credential_fresh);
            evaluations.fetch_add(1U, std::memory_order_relaxed);
            return transport_trusted.load(std::memory_order_relaxed);
        });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"router-secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    REQUIRE(forwarded_credentials.load(std::memory_order_relaxed) == 1U);
    const httplib::Headers session{{"Cookie", session_cookie(*login)}};

    transport_trusted.store(false, std::memory_order_relaxed);
    const auto denied = client.Post(
        "/api/auth/step-up",
        session,
        "not JSON and must not be parsed",
        "application/json");
    REQUIRE(denied != nullptr);
    CHECK(denied->status == 403);
    CHECK(nlohmann::json::parse(denied->body).at("error") ==
          "protected_secret_transport_unavailable");
    CHECK(evaluations.load(std::memory_order_relaxed) == 2U);
    CHECK(forwarded_credentials.load(std::memory_order_relaxed) == 1U);
}

TEST_CASE("signed self-update admits a session without granting backup or rollback authority") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    std::atomic<unsigned int> updates{0U};
    std::atomic<unsigned int> protected_operations{0U};
    // Only exercise middleware admission. No helper, package operation or
    // real credential-bearing backup is invoked by this test.
    server.post("/api/system/update", [&]() {
        updates.fetch_add(1U, std::memory_order_relaxed);
        return R"({"ok":true,"started":true})";
    });
    const std::vector<std::string> protected_paths{
        "/api/backup", "/api/backup/restore", "/api/backup/rollback",
        "/api/system/update/rollback"};
    for (const auto& path : protected_paths) {
        server.post(path, [&]() {
            protected_operations.fetch_add(1U, std::memory_order_relaxed);
            return std::string{"{}"};
        });
    }
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));

    const auto anonymous = client.Post(
        "/api/system/update", "", "application/json");
    REQUIRE(anonymous != nullptr);
    CHECK(anonymous->status == 401);
    CHECK(anonymous->get_header_value("Cache-Control") == "no-store");
    CHECK(updates.load(std::memory_order_relaxed) == 0U);

    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    CHECK(login->get_header_value("Set-Cookie").find("; HttpOnly") !=
          std::string::npos);
    CHECK(login->get_header_value("Set-Cookie").find("; SameSite=Strict") !=
          std::string::npos);
    const httplib::Headers session{{"Cookie", session_cookie(*login)}};

    // Preserve the existing browser boundary: a cross-site request does not
    // carry a Strict cookie. This does not pretend that a general Origin
    // middleware exists or model a non-browser client forging Cookie.
    const httplib::Headers cross_site{
        {"Origin", "https://unrelated.example"},
        {"Sec-Fetch-Site", "cross-site"}};
    const auto cross_site_request = client.Post(
        "/api/system/update", cross_site, "", "application/json");
    REQUIRE(cross_site_request != nullptr);
    CHECK(cross_site_request->status == 401);
    CHECK(updates.load(std::memory_order_relaxed) == 0U);

    const auto accepted = client.Post(
        "/api/system/update", session, "", "application/json");
    REQUIRE(accepted != nullptr);
    CHECK(accepted->status == 200);
    CHECK(accepted->get_header_value("Cache-Control") == "no-store");
    CHECK(updates.load(std::memory_order_relaxed) == 1U);

    // The normal update neither needs nor creates a reusable step-up grant.
    for (const auto& path : protected_paths) {
        const auto denied = client.Post(path, session, "{}", "application/json");
        REQUIRE(denied != nullptr);
        CHECK(denied->status == 403);
        CHECK(nlohmann::json::parse(denied->body).at("error") ==
              "step_up_required");
        CHECK(denied->get_header_value("Cache-Control") == "no-store");
    }
    CHECK(protected_operations.load(std::memory_order_relaxed) == 0U);

    grant_local_step_up(client, session, "admin", "secret");
    for (const auto& path : protected_paths) {
        const auto accepted_protected = client.Post(
            path, session, "{}", "application/json");
        REQUIRE(accepted_protected != nullptr);
        CHECK(accepted_protected->status == 200);
    }
    CHECK(protected_operations.load(std::memory_order_relaxed) ==
          protected_paths.size());
}

TEST_CASE("nfqws action step-up runs after body read and before its handler") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    std::atomic<unsigned int> handled{0U};
    server.post(
        "/api/nfqws",
        [&](const std::string& body) {
            handled.fetch_add(1U, std::memory_order_relaxed);
            return nlohmann::json{{"body", body}}.dump();
        });
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers session{{"Cookie", session_cookie(*login)}};

    // `install` stands in for the protected set here: it is the first
    // installation of a component, which is what the step-up still guards.
    // `upgrade` deliberately does not - see the ordinary payloads below.
    const auto install = client.Post(
        "/api/nfqws", session, R"({"action":"install"})",
        "application/json");
    REQUIRE(install != nullptr);
    CHECK(install->status == 403);
    CHECK(nlohmann::json::parse(install->body).at("error") ==
          "step_up_required");
    CHECK(handled.load(std::memory_order_relaxed) == 0U);

    const std::vector<nlohmann::json> ordinary_payloads{
        {{"action", "service"}, {"command", "start"}},
        {{"action", "service"}, {"command", "stop"}},
        {{"action", "service"}, {"command", "restart"}},
        {{"action", "check_update"}},
        // Reaches its handler on the session alone: the upgrade verifies
        // what it installs and keeps an exact rollback, so a second
        // password guarded nothing.
        {{"action", "upgrade"}},
    };
    for (const auto& payload : ordinary_payloads) {
        const auto ordinary = client.Post(
            "/api/nfqws", session, payload.dump(),
            "application/json");
        REQUIRE(ordinary != nullptr);
        CHECK(ordinary->status == 200);
    }
    CHECK(handled.load(std::memory_order_relaxed) == 5U);

    grant_local_step_up(client, session, "admin", "secret");
    const auto granted = client.Post(
        "/api/nfqws", session, R"({"action":"install"})",
        "application/json");
    REQUIRE(granted != nullptr);
    CHECK(granted->status == 200);
    CHECK(handled.load(std::memory_order_relaxed) == 6U);
}

TEST_CASE("native secret imports are admitted before bounded body streaming") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    std::atomic<bool> protected_transport{true};
    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [&](std::string_view, std::string_view, bool) {
            return protected_transport.load(std::memory_order_relaxed);
        });

    const auto config = auth_api_config();
    ApiServer server(config);
    std::atomic<unsigned int> handled{0U};
    std::atomic<bool> throw_before_consume{false};
    std::atomic<unsigned int> reservations_created{0U};
    std::atomic<unsigned int> reservations_destroyed{0U};
    std::atomic<unsigned int> live_reservations_seen_by_handler{0U};
    std::atomic<const SensitiveRequestReservation*> last_reservation{nullptr};
    std::atomic<unsigned int> null_admissions{0U};
    std::atomic<unsigned int> null_route_handled{0U};
    // Sensitive streaming and step-up are independent policies. A route may
    // keep the authenticated protected-transport boundary without requiring
    // the user to enter the same password a second time.
    server.post_sensitive(
        "/api/unprotected-sensitive-route",
        32U,
        [](const httplib::Request&, SensitiveRequestBody) {
            return std::string{"{}"};
        });
    server.post_sensitive(
        "/api/system/ndms/interfaces/import/preflight",
        32U,
        [&](const httplib::Request&)
            -> ApiServer::SensitiveRequestReservationPtr {
            null_admissions.fetch_add(1U, std::memory_order_relaxed);
            return {};
        },
        [&](const httplib::Request&,
            SensitiveRequestBody,
            const ApiServer::SensitiveRequestReservationPtr&) {
            null_route_handled.fetch_add(1U, std::memory_order_relaxed);
            return std::string{"{}"};
        });
    server.post_sensitive(
        "/api/system/ndms/interfaces/import",
        32U,
        [&](const httplib::Request&)
            -> ApiServer::SensitiveRequestReservationPtr {
            auto reservation = std::make_shared<
                CountingSensitiveRequestReservation>(
                    reservations_destroyed);
            last_reservation.store(
                reservation.get(), std::memory_order_release);
            reservations_created.fetch_add(
                1U, std::memory_order_release);
            return reservation;
        },
        [&](const httplib::Request&,
            SensitiveRequestBody body,
            const ApiServer::SensitiveRequestReservationPtr& reservation) {
            const auto created = reservations_created.load(
                std::memory_order_acquire);
            const auto destroyed = reservations_destroyed.load(
                std::memory_order_acquire);
            if (reservation &&
                reservation.get() == last_reservation.load(
                    std::memory_order_acquire) &&
                created == destroyed + 1U) {
                live_reservations_seen_by_handler.fetch_add(
                    1U, std::memory_order_relaxed);
            }
            handled.fetch_add(1U, std::memory_order_relaxed);
            if (throw_before_consume.load(std::memory_order_relaxed)) {
                throw std::runtime_error("synthetic sensitive handler failure");
            }
            auto secret = body.take_string_once();
            const auto size = secret.size();
            volatile char* cursor = secret.data();
            for (std::size_t index = 0U; index < secret.size(); ++index) {
                cursor[index] = 0;
            }
            secret.clear();
            return nlohmann::json{{"accepted_bytes", size}}.dump();
        });
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));

    reset_sensitive_request_body_wipe_count_for_testing();
    const auto unauthenticated = client.Post(
        "/api/system/ndms/interfaces/import",
        "must-not-enter-memory",
        "text/plain");
    REQUIRE(unauthenticated != nullptr);
    CHECK(unauthenticated->status == 401);
    CHECK(unauthenticated->get_header_value("Cache-Control") == "no-store");
    CHECK(handled.load(std::memory_order_relaxed) == 0U);
    CHECK(sensitive_request_body_wipe_count_for_testing() == 0U);
    CHECK(reservations_created.load(std::memory_order_acquire) == 0U);
    CHECK(reservations_destroyed.load(std::memory_order_acquire) == 0U);

    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const auto cookie = session_cookie(*login);
    const httplib::Headers session{{"Cookie", cookie}};

    reset_sensitive_request_body_wipe_count_for_testing();
    const auto accepted_without_step_up = client.Post(
        "/api/system/ndms/interfaces/import",
        session,
        "never-read-secret",
        "text/plain");
    REQUIRE(accepted_without_step_up != nullptr);
    CHECK(accepted_without_step_up->status == 200);
    CHECK(accepted_without_step_up->get_header_value("Cache-Control") ==
          "no-store");
    CHECK(handled.load(std::memory_order_relaxed) == 1U);
    CHECK(sensitive_request_body_wipe_count_for_testing() >= 1U);
    CHECK(reservations_created.load(std::memory_order_acquire) == 1U);
    CHECK(reservations_destroyed.load(std::memory_order_acquire) == 1U);

    reset_sensitive_request_body_stream_count_for_testing();
    const auto null_reservation = post_headers_without_body(
        configured_port(config),
        "/api/system/ndms/interfaces/import/preflight",
        cookie);
    CHECK(null_reservation.response.find(" 503 ") != std::string::npos);
    CHECK(null_reservation.response.find(
              R"({"error":"sensitive_request_rejected"})") !=
          std::string::npos);
    CHECK(null_reservation.response.find("Connection: close") !=
          std::string::npos);
    CHECK(null_reservation.peer_closed);
    CHECK(null_admissions.load(std::memory_order_relaxed) == 1U);
    CHECK(null_route_handled.load(std::memory_order_relaxed) == 0U);
    CHECK(sensitive_request_body_stream_count_for_testing() == 0U);

    const auto accepted = client.Post(
        "/api/system/ndms/interfaces/import",
        session,
        "one-shot-secret",
        "text/plain");
    REQUIRE(accepted != nullptr);
    CHECK(accepted->status == 200);
    CHECK(accepted->get_header_value("Cache-Control") == "no-store");
    CHECK(nlohmann::json::parse(accepted->body).at("accepted_bytes") ==
          15U);
    CHECK(handled.load(std::memory_order_relaxed) == 2U);
    CHECK(sensitive_request_body_wipe_count_for_testing() >= 1U);
    CHECK(reservations_created.load(std::memory_order_acquire) == 2U);
    CHECK(reservations_destroyed.load(std::memory_order_acquire) == 2U);
    CHECK(live_reservations_seen_by_handler.load(
              std::memory_order_relaxed) == 2U);

    throw_before_consume.store(true, std::memory_order_relaxed);
    reset_sensitive_request_body_wipe_count_for_testing();
    const auto failed = client.Post(
        "/api/system/ndms/interfaces/import",
        session,
        "erase-on-throw",
        "text/plain");
    REQUIRE(failed != nullptr);
    CHECK(failed->status == 500);
    CHECK(failed->get_header_value("Cache-Control") == "no-store");
    CHECK(failed->body.find("erase-on-throw") == std::string::npos);
    CHECK(failed->body.find("synthetic sensitive handler failure") ==
          std::string::npos);
    CHECK(nlohmann::json::parse(failed->body).at("error") ==
          "sensitive_request_failed");
    CHECK(handled.load(std::memory_order_relaxed) == 3U);
    CHECK(sensitive_request_body_wipe_count_for_testing() >= 1U);
    CHECK(reservations_created.load(std::memory_order_acquire) == 3U);
    CHECK(reservations_destroyed.load(std::memory_order_acquire) == 3U);
    CHECK(live_reservations_seen_by_handler.load(
              std::memory_order_relaxed) == 3U);
    throw_before_consume.store(false, std::memory_order_relaxed);

    reset_sensitive_request_body_wipe_count_for_testing();
    const auto oversized = client.Post(
        "/api/system/ndms/interfaces/import",
        session,
        std::string(33U, 'x'),
        "text/plain");
    REQUIRE(oversized != nullptr);
    CHECK(oversized->status == 413);
    CHECK(oversized->get_header_value("Cache-Control") == "no-store");
    CHECK(handled.load(std::memory_order_relaxed) == 3U);
    // cpp-httplib delivered this small request as one oversized chunk. The
    // route rejected it before copying even one byte into its own buffer, so
    // there is deliberately nothing owned here to wipe.
    CHECK(sensitive_request_body_wipe_count_for_testing() == 0U);
    CHECK(reservations_created.load(std::memory_order_acquire) == 4U);
    CHECK(reservations_destroyed.load(std::memory_order_acquire) == 4U);
    CHECK(live_reservations_seen_by_handler.load(
              std::memory_order_relaxed) == 3U);

    reset_sensitive_request_body_wipe_count_for_testing();
    const auto truncated = post_truncated_body(
        configured_port(config),
        "/api/system/ndms/interfaces/import",
        cookie);
    CHECK(truncated.response.find(" 400 ") != std::string::npos);
    CHECK(truncated.response.find(
              R"({"error":"sensitive_request_read_failed"})") !=
          std::string::npos);
    CHECK(truncated.peer_closed);
    CHECK(handled.load(std::memory_order_relaxed) == 3U);
    CHECK(sensitive_request_body_wipe_count_for_testing() >= 1U);
    CHECK(reservations_created.load(std::memory_order_acquire) == 5U);
    CHECK(reservations_destroyed.load(std::memory_order_acquire) == 5U);
    CHECK(live_reservations_seen_by_handler.load(
              std::memory_order_relaxed) == 3U);

    protected_transport.store(false, std::memory_order_relaxed);
    reset_sensitive_request_body_wipe_count_for_testing();
    const auto unprotected = client.Post(
        "/api/system/ndms/interfaces/import",
        session,
        "must-not-be-streamed",
        "text/plain");
    REQUIRE(unprotected != nullptr);
    CHECK(unprotected->status == 403);
    CHECK(unprotected->get_header_value("Cache-Control") == "no-store");
    CHECK(handled.load(std::memory_order_relaxed) == 3U);
    CHECK(sensitive_request_body_wipe_count_for_testing() == 0U);
    CHECK(reservations_created.load(std::memory_order_acquire) == 5U);
    CHECK(reservations_destroyed.load(std::memory_order_acquire) == 5U);
}

TEST_CASE("sing-box install requires a session but not a second password") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    TrustedLocalConnectionEvaluatorGuard trusted_local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    std::atomic<unsigned int> handled{0U};
    server.post(
        "/api/transports/sing-box/install",
        [&](const std::string&) {
            handled.fetch_add(1U, std::memory_order_relaxed);
            return nlohmann::json{{"installed", true}}.dump();
        });
    server.start();
    httplib::Client client("127.0.0.1", configured_port(config));
    const auto login = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(login != nullptr);
    REQUIRE(login->status == 200);
    const httplib::Headers session{{"Cookie", session_cookie(*login)}};

    const auto denied = client.Post(
        "/api/transports/sing-box/install",
        R"({"stop_running_transports":false})", "application/json");
    REQUIRE(denied != nullptr);
    CHECK(denied->status == 401);
    CHECK(handled.load(std::memory_order_relaxed) == 0U);

    const auto granted = client.Post(
        "/api/transports/sing-box/install", session,
        R"({"stop_running_transports":false})", "application/json");
    REQUIRE(granted != nullptr);
    CHECK(granted->status == 200);
    CHECK(handled.load(std::memory_order_relaxed) == 1U);
}

TEST_CASE("rate limiter atomically caps parallel attempts from one source") {
    using Clock = AuthLoginRateLimiter::Clock;
    const auto start = Clock::now();
    AuthLoginRateLimiter limiter({
        3,
        std::chrono::seconds{100},
        std::chrono::seconds{100},
        8,
    });

    constexpr int workers = 16;
    std::atomic<int> ready{0};
    std::atomic<int> attempted{0};
    std::atomic<int> admitted{0};
    std::atomic<bool> begin{false};
    std::atomic<bool> release{false};
    std::vector<std::thread> threads;
    threads.reserve(workers);
    for (int index = 0; index < workers; ++index) {
        threads.emplace_back([&]() {
            ready.fetch_add(1, std::memory_order_release);
            while (!begin.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            auto permit = limiter.reserve_attempt("192.0.2.10", start);
            if (permit) {
                admitted.fetch_add(1, std::memory_order_release);
            }
            attempted.fetch_add(1, std::memory_order_release);
            if (permit) {
                while (!release.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                permit->record_failure(start);
            }
        });
    }

    while (ready.load(std::memory_order_acquire) != workers) {
        std::this_thread::yield();
    }
    begin.store(true, std::memory_order_release);
    while (attempted.load(std::memory_order_acquire) != workers) {
        std::this_thread::yield();
    }
    // The old allow()/record_failure() split admitted all sixteen before any
    // worker could publish a failure. Reservations make the ceiling atomic.
    CHECK(admitted.load(std::memory_order_acquire) == 3);
    release.store(true, std::memory_order_release);
    for (auto& thread : threads) thread.join();

    CHECK_FALSE(limiter.reserve_attempt(
        "192.0.2.10", start + std::chrono::seconds{1}));
}

TEST_CASE("an abandoned login permit fails closed") {
    using Clock = AuthLoginRateLimiter::Clock;
    const auto start = Clock::now();
    AuthLoginRateLimiter limiter({
        1,
        std::chrono::seconds{100},
        std::chrono::seconds{100},
        8,
    });

    {
        auto permit = limiter.reserve_attempt("192.0.2.11", start);
        REQUIRE(permit.has_value());
        // Scope exit models parsing/verification throwing before a verdict.
    }
    CHECK_FALSE(limiter.reserve_attempt(
        "192.0.2.11", Clock::now()));
}

TEST_CASE("session registry enforces its cap and garbage collects expiry") {
    using Clock = AuthSessionRegistry::Clock;
    const auto start = Clock::time_point{std::chrono::seconds{100}};
    AuthSessionRegistry sessions(2);

    CHECK(sessions.insert("one", std::chrono::seconds{10}, start));
    CHECK_FALSE(sessions.insert(
        "one", std::chrono::seconds{30}, start));
    CHECK(sessions.insert("two", std::chrono::seconds{20}, start));
    CHECK_FALSE(sessions.insert(
        "three", std::chrono::seconds{30}, start));
    CHECK(sessions.contains(
        "one", start + std::chrono::seconds{9}));
    CHECK_FALSE(sessions.contains(
        "one", start + std::chrono::seconds{10}));
    CHECK(sessions.insert(
        "three", std::chrono::seconds{30},
        start + std::chrono::seconds{10}));
    CHECK(sessions.size(start + std::chrono::seconds{10}) == 2);
    CHECK(sessions.size(start + std::chrono::seconds{40}) == 0);
}

TEST_CASE("web login refuses to exceed the global session cap") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"admin","password":"secret"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    httplib::Client client("127.0.0.1", configured_port(config));
    std::unordered_set<std::string> cookies;
    for (std::size_t index = 0; index < kAuthSessionCapacity; ++index) {
        const auto response = client.Post(
            "/api/auth/login",
            R"({"username":"admin","password":"secret"})",
            "application/json");
        REQUIRE(response != nullptr);
        CAPTURE(index);
        REQUIRE(response->status == 200);
        const auto cookie =
            response->get_header_value("Set-Cookie");
        CHECK_FALSE(cookie.empty());
        CHECK(cookies.insert(cookie).second);
    }

    const auto overflow = client.Post(
        "/api/auth/login",
        R"({"username":"admin","password":"secret"})",
        "application/json");
    REQUIRE(overflow != nullptr);
    CHECK(overflow->status == 503);
    CHECK(nlohmann::json::parse(overflow->body).at("error") ==
          "session limit reached");
    CHECK(overflow->get_header_value("Set-Cookie").empty());
}

TEST_CASE("API requests never perform the router credential RCI read") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic",)"
        R"("keenetic_endpoint_mode":"manual",)"
        R"("keenetic_endpoint":"127.0.0.1:80"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    std::atomic<unsigned int> reads{0U};
    std::mutex read_mutex;
    std::condition_variable read_cv;
    httplib::Server ndms;
    ndms.Get("/rci/show/rc/user",
             [&](const httplib::Request&, httplib::Response& response) {
                 reads.fetch_add(1U, std::memory_order_relaxed);
                 read_cv.notify_all();
                 response.set_content(
                     R"({"admin":{"password":{"nt":{"hash":"aaaa"}},"tag":["http"]}})",
                     "application/json");
             });
    BoundHttpServer running_ndms(ndms);
    EnvironmentVariableGuard endpoint_override(
        "KEEN_PBR_TEST_NDMS_USER_ENDPOINT",
        "http://127.0.0.1:" + std::to_string(running_ndms.port()) +
            "/rci/show/rc/user");
    // The reviewed implementation used this override to make every request
    // due. Keeping it here makes the regression fail on that implementation;
    // the worker-based implementation intentionally ignores it.
    EnvironmentVariableGuard legacy_interval_override(
        "KEEN_PBR_TEST_NDMS_USER_INTERVAL_MS", "0");

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    {
        std::unique_lock lock(read_mutex);
        REQUIRE(read_cv.wait_for(
            lock,
            std::chrono::seconds{2},
            [&]() { return reads.load(std::memory_order_relaxed) != 0U; }));
    }
    httplib::Client client("127.0.0.1", configured_port(config));
    for (int request = 0; request < 8; ++request) {
        const auto response = client.Get("/api/auth/status");
        REQUIRE(response != nullptr);
        CHECK(response->status == 200);
    }
    server.stop();

    // The worker starts one background baseline read immediately and then
    // waits 30 seconds; the eight requests cannot wake it or perform RCI
    // inline.
    CHECK(reads.load(std::memory_order_relaxed) == 1U);
}

TEST_CASE(
    "a blocked startup credential poll does not stall the API control plane") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic",)"
        R"("keenetic_endpoint_mode":"manual",)"
        R"("keenetic_endpoint":"127.0.0.1:80"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    std::mutex read_mutex;
    std::condition_variable read_cv;
    bool entered = false;
    bool release = false;
    httplib::Server ndms;
    ndms.Get("/rci/show/rc/user",
             [&](const httplib::Request&, httplib::Response& response) {
                 {
                     std::unique_lock lock(read_mutex);
                     entered = true;
                     read_cv.notify_all();
                     read_cv.wait(lock, [&]() { return release; });
                 }
                 response.set_content(
                     R"({"admin":{"password":{"nt":{"hash":"aaaa"}},"tag":["http"]}})",
                     "application/json");
             });
    BoundHttpServer running_ndms(ndms);
    EnvironmentVariableGuard endpoint_override(
        "KEEN_PBR_TEST_NDMS_USER_ENDPOINT",
        "http://127.0.0.1:" + std::to_string(running_ndms.port()) +
            "/rci/show/rc/user");

    const auto config = auth_api_config();
    ApiServer server(config);
    struct CredentialReadRelease {
        std::mutex& mutex;
        std::condition_variable& cv;
        bool& release;

        void now() noexcept {
            {
                std::lock_guard lock(mutex);
                release = true;
            }
            cv.notify_all();
        }

        ~CredentialReadRelease() { now(); }
    } release_read{read_mutex, read_cv, release};

    const auto start_begin = std::chrono::steady_clock::now();
    server.start();
    const auto start_elapsed =
        std::chrono::steady_clock::now() - start_begin;
    CHECK(start_elapsed < std::chrono::milliseconds{750});

    bool first_poll_entered = false;
    {
        std::unique_lock lock(read_mutex);
        first_poll_entered = read_cv.wait_for(
            lock, std::chrono::seconds{2}, [&]() { return entered; });
    }
    REQUIRE(first_poll_entered);
    REQUIRE(server.listening());

    httplib::Client client("127.0.0.1", configured_port(config));
    client.set_connection_timeout(1, 0);
    client.set_read_timeout(1, 0);
    const auto heartbeat = client.Get("/api/auth/status");
    REQUIRE(heartbeat != nullptr);
    CHECK(heartbeat->status == 200);

    release_read.now();
    server.stop();
    CHECK_FALSE(server.listening());
}

TEST_CASE("concurrent router credential polls never queue another RCI read") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic",)"
        R"("keenetic_endpoint_mode":"manual",)"
        R"("keenetic_endpoint":"127.0.0.1:80"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    std::mutex read_mutex;
    std::condition_variable read_cv;
    bool entered = false;
    bool release = false;
    unsigned int reads = 0U;
    httplib::Server ndms;
    ndms.Get("/rci/show/rc/user",
             [&](const httplib::Request&, httplib::Response& response) {
                 std::unique_lock lock(read_mutex);
                 ++reads;
                 if (reads == 1U) {
                     response.set_content(
                         R"({"admin":{"password":{"nt":{"hash":"aaaa"}},"tag":["http"]}})",
                         "application/json");
                     read_cv.notify_all();
                     return;
                 }
                 entered = true;
                 read_cv.notify_all();
                 read_cv.wait(lock, [&]() { return release; });
                 response.set_content(
                     R"({"admin":{"password":{"nt":{"hash":"aaaa"}},"tag":["http"]}})",
                     "application/json");
             });
    BoundHttpServer running_ndms(ndms);
    EnvironmentVariableGuard endpoint_override(
        "KEEN_PBR_TEST_NDMS_USER_ENDPOINT",
        "http://127.0.0.1:" + std::to_string(running_ndms.port()) +
            "/rci/show/rc/user");

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    {
        std::unique_lock lock(read_mutex);
        REQUIRE(read_cv.wait_for(
            lock,
            std::chrono::seconds{5},
            [&]() { return reads >= 1U; }));
    }
    std::string first_outcome;
    std::thread first([&]() {
        do {
            first_outcome = server.poll_router_credentials_for_testing();
            if (first_outcome == "concurrent") {
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
        } while (first_outcome == "concurrent");
    });

    bool first_entered = false;
    {
        std::unique_lock lock(read_mutex);
        first_entered = read_cv.wait_for(
            lock, std::chrono::seconds{5}, [&]() { return entered; });
    }
    std::string concurrent_outcome;
    if (first_entered) {
        concurrent_outcome = server.poll_router_credentials_for_testing();
    }
    {
        std::lock_guard lock(read_mutex);
        release = true;
    }
    read_cv.notify_all();
    first.join();
    server.stop();

    REQUIRE(first_entered);
    CHECK(concurrent_outcome == "concurrent");
    CHECK(first_outcome == "unchanged");
}

TEST_CASE("an external router credential change revokes the session cohort") {
    // The revocation machinery already existed; what this pins is the trigger.
    // An inert revocation is the one kind nobody notices, because nothing
    // fails - it just never fires.
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"keenetic",)"
        R"("keenetic_endpoint_mode":"manual",)"
        R"("keenetic_endpoint":"127.0.0.1:80"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    // Stands in for the firmware RCI, which lives on a fixed loopback port a
    // test cannot occupy.
    std::mutex document_mutex;
    std::condition_variable document_cv;
    unsigned int document_reads = 0U;
    std::string document =
        R"({"admin":{"password":{"nt":{"hash":"aaaa"}},"tag":["http"]}})";
    bool serve = true;
    httplib::Server ndms;
    ndms.Get("/rci/show/rc/user",
             [&](const httplib::Request&, httplib::Response& response) {
                 {
                     std::lock_guard<std::mutex> lock(document_mutex);
                     ++document_reads;
                     if (!serve) {
                         response.status = 503;
                     } else {
                         response.set_content(document, "application/json");
                     }
                 }
                 document_cv.notify_all();
             });
    BoundHttpServer running_ndms(ndms);

    EnvironmentVariableGuard endpoint_override(
        "KEEN_PBR_TEST_NDMS_USER_ENDPOINT",
        "http://127.0.0.1:" + std::to_string(running_ndms.port()) +
            "/rci/show/rc/user");
    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    // The background baseline must start immediately. Once it releases the
    // credential poll lock, a repeat is unchanged rather than a second
    // baseline.
    {
        std::unique_lock lock(document_mutex);
        REQUIRE(document_cv.wait_for(
            lock,
            std::chrono::seconds{2},
            [&]() { return document_reads != 0U; }));
    }
    CHECK(poll_after_background_credential_read(server) == "unchanged");

    // The firmware becomes unreachable. That is not evidence of a change, and
    // it must not become the new baseline either.
    {
        std::lock_guard<std::mutex> lock(document_mutex);
        serve = false;
    }
    CHECK(server.poll_router_credentials_for_testing() == "unknown");

    // ...so a password changed while it was unreachable is still seen when it
    // comes back.
    {
        std::lock_guard<std::mutex> lock(document_mutex);
        serve = true;
        document =
            R"({"admin":{"password":{"nt":{"hash":"bbbb"}},"tag":["http"]}})";
    }
    CHECK(server.poll_router_credentials_for_testing() == "changed");
    // ...once. A change already acted on is not a change again.
    CHECK(server.poll_router_credentials_for_testing() == "unchanged");

    server.stop();
}

TEST_CASE(
    "external router credential change fences verified login publication") {
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";

    std::mutex document_mutex;
    std::condition_variable document_cv;
    unsigned int document_reads = 0U;
    std::string document =
        R"({"admin":{"password":{"nt":{"hash":"aaaa"}},"tag":["http"]}})";
    std::atomic<unsigned int> forwarded_credentials{0U};
    httplib::Server router;
    router.Get("/auth", [](const httplib::Request&,
                            httplib::Response& response) {
        response.status = 401;
        response.set_header("X-NDM-Realm", "Keenetic");
        response.set_header("X-NDM-Challenge", "challenge");
    });
    router.Post("/auth", [&forwarded_credentials](
                             const httplib::Request&,
                             httplib::Response& response) {
        forwarded_credentials.fetch_add(1U, std::memory_order_relaxed);
        response.status = 200;
    });
    router.Get("/rci/show/rc/user",
               [&](const httplib::Request&, httplib::Response& response) {
                   {
                       std::lock_guard lock(document_mutex);
                       ++document_reads;
                       response.set_content(document, "application/json");
                   }
                   document_cv.notify_all();
               });
    BoundHttpServer running_router(router);
    write_text(
        auth_path,
        nlohmann::json{
            {"enabled", true},
            {"provider", "keenetic"},
            {"keenetic_endpoint_mode", "manual"},
            {"keenetic_endpoint",
             "127.0.0.1:" + std::to_string(running_router.port())},
        }.dump());
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());
    EnvironmentVariableGuard endpoint_override(
        "KEEN_PBR_TEST_NDMS_USER_ENDPOINT",
        "http://127.0.0.1:" + std::to_string(running_router.port()) +
            "/rci/show/rc/user");
    TrustedLocalConnectionEvaluatorGuard local_transport(
        [](std::string_view, std::string_view, bool) { return true; });

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    {
        std::unique_lock lock(document_mutex);
        REQUIRE(document_cv.wait_for(
            lock,
            std::chrono::seconds{2},
            [&]() { return document_reads != 0U; }));
    }
    CHECK(poll_after_background_credential_read(server) == "unchanged");

    std::mutex barrier_mutex;
    std::condition_variable barrier_cv;
    bool login_verified = false;
    bool release_login = false;
    set_auth_login_verified_hook_for_testing([&]() {
        std::unique_lock lock(barrier_mutex);
        login_verified = true;
        barrier_cv.notify_all();
        barrier_cv.wait(lock, [&]() { return release_login; });
    });
    struct AuthLoginHookReset {
        ~AuthLoginHookReset() {
            reset_auth_login_verified_hook_for_testing();
        }
    } auth_login_hook_reset;

    int login_status = 0;
    std::string set_cookie;
    std::thread login([&]() {
        httplib::Client client("127.0.0.1", configured_port(config));
        const auto response = client.Post(
            "/api/auth/login",
            R"({"username":"admin","password":"router-secret"})",
            "application/json");
        if (response) {
            login_status = response->status;
            set_cookie = response->get_header_value("Set-Cookie");
        }
    });

    bool reached_verification = false;
    {
        std::unique_lock lock(barrier_mutex);
        reached_verification = barrier_cv.wait_for(
            lock,
            std::chrono::seconds{5},
            [&]() { return login_verified; });
    }
    std::string poll_outcome;
    if (reached_verification) {
        {
            std::lock_guard lock(document_mutex);
            document =
                R"({"admin":{"password":{"nt":{"hash":"bbbb"}},"tag":["http"]}})";
        }
        poll_outcome = server.poll_router_credentials_for_testing();
    }
    {
        std::lock_guard lock(barrier_mutex);
        release_login = true;
    }
    barrier_cv.notify_all();
    login.join();
    server.stop();

    REQUIRE(reached_verification);
    CHECK(poll_outcome == "changed");
    CHECK(forwarded_credentials.load(std::memory_order_relaxed) == 1U);
    CHECK(login_status == 409);
    CHECK(set_cookie.empty());
}

TEST_CASE("the local provider is not watched over RCI") {
    // A local password lives in auth.json, and changing it there already
    // advances the generation. Polling NDMS for it would be watching the
    // wrong file, and would spend an RCI read per request to do it.
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        R"({"enabled":true,"provider":"local","username":"a","password":"b"})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();
    CHECK(server.poll_router_credentials_for_testing() == "not_watched");
    server.stop();
}

TEST_CASE("concurrent local logins cannot multiply the key-stretch cost") {
    // The key stretch costs 475 ms of CPU by design. The login limiter that
    // was supposed to bound it is keyed per source, so 256 tracked sources
    // times three attempts is over three core-seconds per second on a
    // three-core router - a load generator, not a rate limit. Derivations are
    // serialised router-wide; a caller that arrives while one is running is
    // refused rather than queued, because queueing IS the exhaustion.
    AuthTempDir directory;
    const auto auth_path = directory.path / "auth.json";
    write_text(
        auth_path,
        std::string(R"({"enabled":true,"provider":"local",)") +
            R"("username":"admin","password":")" +
            encode_local_password_hash(
                "hunter2", std::string(32U, 0x61),
                kLocalPasswordHashMaximumIterations) +
            R"(","password_format":")" + kLocalPasswordHashFormat +
            R"("})");
    EnvironmentVariableGuard auth_file(
        "KEEN_PBR_AUTH_FILE", auth_path.string());

    const auto config = auth_api_config();
    ApiServer server(config);
    server.start();

    std::atomic<int> accepted{0};
    std::atomic<int> busy{0};
    std::vector<std::thread> callers;
    for (int index = 0; index < 6; ++index) {
        callers.emplace_back([&config, &accepted, &busy]() {
            httplib::Client client("127.0.0.1", configured_port(config));
            client.set_read_timeout(10, 0);
            const auto login = client.Post(
                "/api/auth/login",
                R"({"username":"admin","password":"hunter2"})",
                "application/json");
            if (login == nullptr) return;
            if (login->status == 200) accepted.fetch_add(1);
            if (login->status == 503) busy.fetch_add(1);
        });
    }
    for (auto& caller : callers) caller.join();
    server.stop();

    // The derivation is deliberately slow here, so six simultaneous callers
    // cannot all have had the lock to themselves. At least one must have been
    // refused outright - under a blocking lock that number is always zero,
    // because nobody is ever refused, they only wait.
    CHECK(accepted.load() >= 1);
    CHECK(busy.load() >= 1);
}

} // namespace keen_pbr3

#endif
