#include "../src/health/tunnel_probe_task.hpp"
#include "../src/daemon/tunnel_probe_route.hpp"
#include "../src/health/tunnel_probe_report.hpp"
#ifdef KEEN_PBR_PROBE_IP_PUBLIC_KEY
#include "../src/health/probe_ip_registry.hpp"
#include "../src/config/config_writer.hpp"
#include "../src/config/list_parser.hpp"
#include "../src/log/notification_state.hpp"
#endif
#include <sys/stat.h>
#include <unistd.h>

#include <doctest/doctest.h>

#include <cstdlib>
#include <ctime>
#include <sstream>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <thread>
#include <vector>

namespace keen_pbr3 {

namespace {

constexpr const char* kListFile = "/opt/etc/keen-pbr/found.lst";
constexpr const char* kLogFile = "/opt/var/log/nfqws2.log";

// The shape nfqws2 writes, positional with " : " between fields. Copied from
// the owner's router rather than invented, because the parser is positional
// and an invented line would prove nothing about the real one.
std::string retrans_line(const std::string& host) {
    return "28.08.2026 21:07:40 : " + host +
           " : profile 10 (noname) : client 192.168.1.117:38218 : proto tls : "
           "retrans threshold reached";
}

std::string log_for(const std::string& host) {
    return retrans_line(host) + "\n" + retrans_line(host) + "\n" +
           retrans_line(host) + "\n";
}

// "https://host/" back to "host", so a test can answer per host without
// repeating the URL the task builds.
std::string host_of(const std::string& url) {
    constexpr const char* kScheme = "https://";
    auto rest = url.compare(0, 8, kScheme) == 0 ? url.substr(8) : url;
    const auto slash = rest.find('/');
    return slash == std::string::npos ? rest : rest.substr(0, slash);
}

// A world the pass runs against: files it reads, the file it writes, and
// modelled answers for every host it probes.
struct World {
    std::vector<DifferentialProbeRequest> requests;
    std::vector<std::string> ensured;
    std::map<std::string, std::string> files;
    std::map<std::string, std::string> written;
    std::map<std::string, DifferentialVerdict> verdicts;
    std::map<std::string, bool> registry;
    std::vector<std::string> probed;
    int list_changed_calls{0};
    bool write_succeeds{true};
    TunnelProbeReviewState review_state;
    std::uint64_t now{1000000U};
    int review_writes{0};
    bool review_write_succeeds{true};
    std::function<void(const std::string&)> during_probe;

    TunnelProbeTask::Io io(bool reviews = false) {
        TunnelProbeTask::Io io;
        io.read_file = [this](const std::string& path) -> std::string {
            const auto it = files.find(path);
            return it == files.end() ? std::string{} : it->second;
        };
        io.read_limited_file = [this](const std::string& path, std::size_t limit)
            -> std::optional<std::string> {
            const auto it = files.find(path);
            if (it == files.end()) return std::string{};
            if (it->second.size() > limit) return std::nullopt;
            return it->second;
        };
        if (reviews) {
            io.clock_unix_ms = [this]() { return now; };
            io.load_review = [this](const std::string&, std::string&) {
                return review_state;
            };
            io.save_review = [this](const std::string&, const TunnelProbeReviewState& state,
                                    std::string&) {
                ++review_writes;
                if (!review_write_succeeds) return false;
                review_state = state;
                return true;
            };
        }
        io.write_file = [this](const std::string& path,
                               const std::string& contents) {
            if (!write_succeeds) return false;
            written[path] = contents;
            files[path] = contents;
            return true;
        };
        io.stat_log = [this](const std::string& path,
                             std::uint64_t& size,
                             std::string& fingerprint) {
            const auto it = files.find(path);
            if (it == files.end()) return false;
            size = it->second.size();
            fingerprint = it->second.substr(
                0, std::min<std::size_t>(kLogFingerprintBytes,
                                         it->second.size()));
            return true;
        };
        io.read_log_from = [this](const std::string& path,
                                  std::uint64_t offset,
                                  std::size_t budget) -> std::string {
            const auto it = files.find(path);
            if (it == files.end() || offset >= it->second.size()) return {};
            return it->second.substr(static_cast<std::size_t>(offset), budget);
        };
        io.ensure_file = [this](const std::string& path) {
            ensured.push_back(path);
            files.emplace(path, std::string{});
        };
        io.run_probe = [this](const DifferentialProbeRequest& request) {
            // The request carries the pinning the task chose; checking it here
            // is how the tests know the direct leg really is direct.
            requests.push_back(request);
            const auto host = host_of(request.url);
            probed.push_back(host);
            if (during_probe) during_probe(host);
            DifferentialProbeReport report;
            const auto it = verdicts.find(host);
            report.verdict = it == verdicts.end()
                                 ? DifferentialVerdict::inconclusive
                                 : it->second;
            return report;
        };
        io.registry_lookup =
            [this](const std::string& host) -> std::optional<bool> {
            const auto it = registry.find(host);
            if (it == registry.end()) return std::nullopt;
            return it->second;
        };
        io.on_list_changed = [this](const TunnelProbeSetup&) {
            ++list_changed_calls;
        };
        return io;
    }

    // nfqws2's configuration, as the parser expects to find it.
    void with_nfqws_config() {
        files[kNfqwsConfigPath] =
            "ISP_INTERFACE=\"eth3\"\n"
            "NFQWS_OPT=\"--hostlist-auto-debug=/opt/var/log/nfqws2.log\"\n";
    }
};

Config enabled_config() {
    Config config;
    Outbound tunnel;
    tunnel.tag = "tr_9786265a";
    tunnel.type = OutboundType::INTERFACE;
    tunnel.interface = std::string{"kpbr9786265a"};
    config.outbounds = std::vector<Outbound>{tunnel};

    ListConfig found;
    found.file = std::string{kListFile};
    config.lists = std::map<std::string, ListConfig>{{"found_blocked", found}};

    TunnelProbeConfig probe;
    probe.enabled = true;
    probe.outbound = std::string{"tr_9786265a"};
    probe.list = std::string{"found_blocked"};
    config.tunnel_probe = probe;
    return config;
}

}  // namespace

struct RegistryFixture final : HttpTransport {
    std::uint64_t now = 1797110670000ULL;
    std::string modified = "Sat, 12 Dec 2026 19:45:43 GMT";
    std::string data = "example.org\nfound.example\nzulu.example\n";
    int requests{};
    long code{200};
    bool bad_length{};
    std::filesystem::path dir;
    RegistryFixture() {
        std::string name = (std::filesystem::temp_directory_path() / "kpbr-reg-XXXXXX").string();
        if (!::mkdtemp(name.data())) throw std::runtime_error("mkdtemp");
        dir = name;
    }
    ~RegistryFixture() override {
        std::error_code ec;
        std::filesystem::remove(dir / "probe-registry-v1.idx", ec);
        std::filesystem::remove(dir, ec);
    }
    auto registry() {
        return std::make_shared<ProbeRegistry>(dir, [this]() { return now; }, 3);
    }
    HttpTransportResponse perform(const HttpTransportRequest& r) override {
        ++requests;
        CHECK(r.url == "https://antifilter.download/list/domains.lst");
        CHECK(r.https_only);
        CHECK_FALSE(r.follow_redirects);
        CHECK(r.headers.size() <= 1);
        for (const auto& h : r.headers) CHECK(h.find("If-Modified-Since: ") == 0);
        HttpTransportResponse out;
        out.status_code = code;
        out.headers["last-modified"] = modified;
        out.headers["content-length"] = std::to_string(data.size() + bad_length);
        if (code == 200) {
            for (std::size_t offset = 0; offset < data.size(); offset += 7) {
                r.body_sink(data.data() + offset, std::min<std::size_t>(7, data.size() - offset));
            }
        }
        return out;
    }
};

TEST_CASE("local registry: exact match, boundaries, restart, no query per host") {
    RegistryFixture feed;
    for (int i = 0; i < 200; ++i) feed.data += "zz" + std::to_string(1000 + i) + ".example\n";
    const auto index = feed.registry();
    index->maintain(feed);
    REQUIRE(index->status().state == "current");
    CHECK(index->lookup("EXAMPLE.ORG.") == true);
    CHECK(index->lookup("a.example.org") == false);
    CHECK(index->lookup("xexample.org") == false);
    CHECK(index->lookup("example.org.invalid") == false);
    CHECK_FALSE(index->lookup("192.0.2.1").has_value());
    const auto restored = feed.registry();
    restored->maintain(feed);
    for (int i = 0; i < 200; ++i) {
        const auto host = "zz" + std::to_string(1000 + i) + ".example";
        CHECK(restored->lookup(host) == true);
        CHECK(restored->lookup(host + "s") == false);
    }
    CHECK(feed.requests == 1);
}

TEST_CASE("registry refresh never promotes an incomplete, older or malformed feed") {
    RegistryFixture feed;
    auto index = feed.registry();
    index->maintain(feed);
    const auto before = index->status().source_ms;
    feed.now += 86400000;
    SUBCASE("short stream") { feed.bad_length = true; }
    SUBCASE("no final newline") { feed.data.pop_back(); }
    SUBCASE("inverted order") { feed.data += "apple.example\n"; }
    SUBCASE("too few records") { feed.data = "a.example\nb.example\n"; }
    SUBCASE("bad content") { feed.data += "<html>error</html>\n"; }
    SUBCASE("redirect") { feed.code = 302; }
    SUBCASE("older") { feed.modified = "Fri, 11 Dec 2026 19:45:43 GMT"; }
    SUBCASE("future") { feed.modified = "Sat, 19 Dec 2026 19:45:43 GMT"; }
    index->maintain(feed);
    CHECK(index->status().state == "cached");
    CHECK(index->status().source_ms == before);
    CHECK(index->lookup("found.example") == true);
    feed.now += 7 * 86400000ULL;
    feed.code = 304;
    index->maintain(feed);
    CHECK(index->status().state == "stale");
    CHECK_FALSE(index->lookup("found.example").has_value());
    CHECK(feed.requests == 3);
}

TEST_CASE("local registry: corrupt cache and failed refresh are not negative evidence") {
    RegistryFixture feed;
    auto index = feed.registry();
    index->maintain(feed);
    REQUIRE(index->lookup("example.org") == true);
    index.reset();
    std::ofstream(feed.dir / "probe-registry-v1.idx", std::ios::app) << "extra.example\n";
    auto next = feed.registry();
    feed.code = 503;
    next->maintain(feed);
    CHECK(next->status().state == "unavailable");
    CHECK_FALSE(next->lookup("extra.example").has_value());
    CHECK_FALSE(next->lookup("example.org").has_value());
    next->maintain(feed);
    CHECK(feed.requests == 2);
    feed.now += 3600001;
    feed.code = 200;
    next->maintain(feed);
    CHECK(next->lookup("example.org") == true);
    CHECK(next->lookup("extra.example") == false);
}

TEST_CASE("local registry: production adapter, deferred retry and negative answers") {
    RegistryFixture feed;
    auto registry = feed.registry();
    auto config = enabled_config();
    World w;
    w.with_nfqws_config();
    w.files[kLogFile] = log_for("found.example") + log_for("other.example");
    for (const auto& host : {"found.example", "other.example"}) {
        w.verdicts[host] = DifferentialVerdict::blocked_here;
    }
    auto io = w.io(true);
    io.use_local_registry(registry);
    TunnelProbeTask task(std::move(io));
    const auto pass = task.run(config);
    CHECK(pass.registry.state == "unavailable");
    CHECK(pass.registry_unknown.size() == 2);
    CHECK(pass.registry_pending == 2);
    CHECK(w.written.empty());
    w.files[kLogFile] += log_for("found.example");
    CHECK(task.run(config).probed == 0);
    CHECK(w.requests.size() == 2);
    SUBCASE("expired candidate") {
        w.now += 86400001;
        registry->maintain(feed);
        CHECK(task.run(config).registry_pending == 0);
        CHECK(w.written.empty());
        return;
    }
    SUBCASE("user excluded it while offline") {
        w.files[tunnel_probe_exclude_file(kListFile)] = "found.example\n";
        registry->maintain(feed);
        CHECK(task.run(config).registry_pending == 0);
        CHECK(w.written.empty());
        return;
    }
    SUBCASE("network repaired itself") {
        w.verdicts["found.example"] = DifferentialVerdict::works_without_help;
        registry->maintain(feed);
        task.run(config);
        task.run(config);
        CHECK(w.written.empty());
        return;
    }
    registry->maintain(feed);
    auto first = task.run(config);
    auto second = task.run(config);
    CHECK(first.probed == 1);
    CHECK(second.probed == 1);
    CHECK(second.registry_pending == 0);
    CHECK(first.registry_unknown.empty());
    CHECK(second.registry_unknown.empty());
    CHECK(first.unconfirmed.size() + second.unconfirmed.size() == 1);
    CHECK(w.written[kListFile] == "found.example\n");
    CHECK(w.list_changed_calls == 1);
    CHECK(task.run(config).probed == 0);
    CHECK(feed.requests == 1);
}

TEST_CASE("registry disabled: route by differential evidence, no pending queue") {
    auto config = enabled_config();
    config.tunnel_probe->require_registry_confirmation = false;
    RegistryFixture feed;
    World w;
    w.with_nfqws_config();
    w.files[kLogFile] = log_for("found.example");
    w.verdicts["found.example"] = DifferentialVerdict::blocked_here;
    auto io = w.io(true);
    io.use_local_registry(feed.registry());
    TunnelProbeTask task(std::move(io));
    const auto pass = task.run(config);
    CHECK(pass.registry.state == "disabled");
    CHECK(pass.registry_pending == 0);
    CHECK(w.list_changed_calls == 1);
    CHECK(feed.requests == 0);
}

static void apply_probe_group(Config& config, RuntimeStateSnapshot& runtime) {
    Outbound group;
    group.type = OutboundType::URLTEST;
    group.tag = "awg_bound";
    group.display_name = "AWG bound";
    config.outbounds->push_back(group);
    for (const auto* tag : {"primary", "reserve"}) {
        Outbound member;
        member.type = OutboundType::INTERFACE;
        member.tag = tag;
        member.interface = "dev_" + member.tag;
        config.outbounds->push_back(member);
    }
    RouteRule rule;
    rule.list = std::vector<std::string>{"found_blocked"};
    rule.outbound = group.tag;
    config.route.emplace().rules = std::vector<RouteRule>{rule};

    runtime.runtime_state = RuntimeState::running;
    RuleState state{};
    state.rule_index = 0;
    state.list_names = *rule.list;
    state.outbound_tag = group.tag;
    state.action_type = RuleActionType::Mark;
    state.fwmark = 11;
    auto& fw = runtime.firewall_state;
    fw.set_rules({state});
    fw.set_urltest_selection(group.tag, "primary");
    fw.set_outbound_marks({{"primary", 11}, {"reserve", 12}});
}

#ifdef KEEN_PBR_PROBE_IP_PUBLIC_KEY
// The fixture is generated by CTest with a disposable key. No HTTP request
// leaves this process, and the key is never embedded in a production build.
TEST_CASE("signed collector to applied list and unread notification" *
          doctest::skip(!std::getenv("KPBR_TEST_IP_FEED"))) {
    const auto* path = std::getenv("KPBR_TEST_IP_FEED");
    REQUIRE(path != nullptr);
    const std::filesystem::path dir(path);
    std::uint64_t stamp{};
    std::string pub;
    std::ifstream meta(dir / "source");
    REQUIRE(bool(meta >> stamp >> pub));
    World world;
    world.now = (stamp + 10) * 1000;
    world.files[kNfqwsConfigPath] = "ISP_INTERFACE=\"eth3\"\n";
    struct Transport final : HttpTransport {
        std::string bytes;
        int calls{};
        std::string expected_ip;
        HttpTransportResponse perform(const HttpTransportRequest& request) override {
            if (!expected_ip.empty()) {
                CHECK(request.url == "https://r1.googlevideo.com/");
                CHECK(request.max_redirects == 0);
                REQUIRE(request.destination_filter);
                CHECK(request.destination_filter(expected_ip));
                CHECK_FALSE(request.destination_filter("9.9.9.9"));
                const auto literal = expected_ip.find(':') == std::string::npos
                                       ? expected_ip : "[" + expected_ip + "]";
                REQUIRE(request.resolve_entries.size() == 1);
                CHECK(request.resolve_entries.front() == "r1.googlevideo.com:443:" + literal);
                if (request.bind_interface == "eth3")
                    throw HttpTransportError("timeout", HttpTransportError::Reason::timeout);
                CHECK(request.bind_interface == "dev_primary");
                HttpTransportResponse response;
                response.status_code = 200;
                return response;
            }
            CHECK(request.https_only);
            CHECK_FALSE(request.follow_redirects);
            CHECK(request.url == "https://raw.githubusercontent.com/blindtechnique/keen-pbr-sb/probe-ip-data/exact-v1.bin");
            ++calls;
            HttpTransportResponse result;
            result.status_code = 200;
            result.body = bytes;
            return result;
        }
    } feed;
    std::ifstream input(dir / "exact-v1.bin", std::ios::binary);
    feed.bytes.assign(std::istreambuf_iterator<char>(input), {});
    auto io = world.io(true);
    ProbeIpRegistry registry(dir, io.clock_unix_ms, pub);
    REQUIRE(registry.maintain(feed));
    CHECK(feed.calls == 1);
    CHECK_FALSE(registry.confirms("9.9.9.9", world.now));

    auto config = enabled_config();
    config.tunnel_probe->ip_enabled = true;
    RuntimeStateSnapshot runtime;
    apply_probe_group(config, runtime);
    const auto resolve = [&] { return resolve_applied_tunnel_probe_setup(config, runtime); };
    REQUIRE(resolve().setup);
    io.current_setup = [&] { return resolve().setup; };
    io.confirm_ip = [&](const auto& address, auto now) { return registry.confirms(address, now); };
    const auto notices = (dir / "notifications.json").string();
    auto pass = [&] (TunnelProbeTask& task) {
        const auto applied = resolve();
        auto result = task.run(config, applied);
        if (!result.appended.empty()) {
            std::string error;
            NotificationStateStore store(notices);
            REQUIRE(store.record_probe(applied.setup->notice_route, result.appended, error));
            CHECK(error.empty());
        }
        return result;
    };
    const auto list = dir / "found.lst";
    io.write_file = [&](const auto& file, const auto& text) {
        REQUIRE(file == kListFile);
        write_file_atomically(list.string(), text);
        world.files[file] = text;
        return true;
    };
    io.on_list_changed = [&](const TunnelProbeSetup& setup) {
        CHECK(setup.list_name == "found_blocked");
        CHECK(setup.outbound_tag == "primary");
        CHECK(setup.interface == "dev_primary");
        ++world.list_changed_calls;
    };
    std::string ip;
    bool expire = false;
    io.video_targets = [&](auto) {
        return std::vector<IpProbeTarget>{{"r1.googlevideo.com", ip}};
    };
    io.run_probe = [&](const DifferentialProbeRequest& request) {
        CHECK(request.pinned_ip == ip);
        feed.expected_ip = ip;
        const auto report = run_differential_probe(feed, request);
        if (expire) world.now = (stamp + 86400) * 1000;
        return report;
    };
    TunnelProbeTask task(io);
    const std::vector<std::string> expected{"8.8.8.8", "2607:f8b0::1234"};
    for (const auto& address : expected) {
        ip = address;
        REQUIRE(pass(task).appended.empty());
        world.now += 60001;
        REQUIRE(pass(task).appended == std::vector<std::string>{address});
    }
    ip = "8.8.8.9";
    world.now = (stamp + 86400 - 61) * 1000;
    REQUIRE(pass(task).appended.empty());
    world.now += 60001;
    REQUIRE(registry.confirms(ip, world.now));
    expire = true;
    auto stale = pass(task);
    REQUIRE(stale.ip_observations.size() == 1);
    CHECK(stale.ip_observations.front().status == "unconfirmed");
    CHECK(stale.appended.empty());
    CHECK_FALSE(registry.confirms(ip, world.now));
    CHECK(world.list_changed_calls == 2);
    std::ifstream saved(list);
    std::vector<std::string> entries;
    FunctionalVisitor visitor([&](EntryType kind, std::string_view value) {
        CHECK(kind == EntryType::Ip);
        entries.emplace_back(value);
    });
    ListParser::stream_parse(saved, visitor);
    CHECK(entries == expected);
    NotificationStateStore restored(notices);
    const auto batches = restored.snapshot().probe_batches;
    REQUIRE(batches.size() == 1);
    CHECK(batches[0].outbound == "AWG bound");
    CHECK(batches[0].ips == 2);
    CHECK(batches[0].domains == 0);
    std::string error;
    REQUIRE(restored.dismiss({}, {batches[0].id()}, error));
    CHECK(NotificationStateStore(notices).snapshot().probe_batches.empty());
}
#endif

TEST_CASE("probe follows applied list rule, never the stale provisioning outbound") {
    auto config = enabled_config();
    RuntimeStateSnapshot runtime;
    apply_probe_group(config, runtime);
    const auto& group = config.outbounds->at(1);
    auto& fw = runtime.firewall_state;
    auto state = fw.get_rules().front();
    auto rule = config.route->rules->front();
    auto resolve = [&] { return resolve_applied_tunnel_probe_setup(config, runtime); };
    REQUIRE(resolve().setup);
    CHECK(resolve().setup->interface == "dev_primary");
    CHECK(resolve().setup->notice_route == "AWG bound");
    CHECK(config.tunnel_probe->outbound.value() == "tr_9786265a");

    SUBCASE("day and night share the probe list, wait for the published switch") {
        constexpr std::time_t boundary = 4 * 86400 + 15 * 3600;
        config.route->rules->front().active_window = "1234567@09:00-18:00+03:00";
        rule.active_window = "1234567@18:00-09:00+03:00";
        rule.outbound = "reserve";
        config.route->rules->push_back(rule);
        auto night = state;
        night.rule_index = 1;
        night.outbound_tag = "reserve";
        night.action_type = RuleActionType::Skip;
        night.fwmark = 0;
        fw.set_rules({state, night});
        auto at = [&](auto when) { return resolve_applied_tunnel_probe_setup(config, runtime, when); };
        REQUIRE(at(boundary - 1).setup);
        CHECK(at(boundary - 1).setup->interface == "dev_primary");
        CHECK(at(boundary).refusal == TunnelProbeRefusal::route_unavailable);
        state.action_type = RuleActionType::Skip;
        state.fwmark = 0;
        fw.set_rules({state, night});
        CHECK(at(boundary).refusal == TunnelProbeRefusal::route_unavailable);
        night.action_type = RuleActionType::Mark;
        night.fwmark = 12;
        fw.set_rules({state, night});
        REQUIRE(at(boundary).setup);
        CHECK(at(boundary).setup->interface == "dev_reserve");
        config.route->rules->pop_back();
        fw.set_rules({state});
        CHECK(at(boundary).refusal == TunnelProbeRefusal::no_active_list_route);
    }

    SUBCASE("selected device changes in flight") {
        World world;
        world.with_nfqws_config();
        world.files[kLogFile] = log_for("blocked.example");
        world.verdicts["blocked.example"] = DifferentialVerdict::blocked_here;
        world.registry["blocked.example"] = true;
        auto io = world.io();
        io.current_setup = [&] { return resolve().setup; };
        world.during_probe = [&](const std::string&) {
            fw.set_urltest_selection(group.tag, "reserve");
            state.fwmark = 12;
            fw.set_rules({state});
        };
        TunnelProbeTask task(std::move(io));
        const auto result = task.run(config, resolve());
        REQUIRE(world.requests.size() == 1);
        CHECK(world.requests[0].tunnel.interface == "dev_primary");
        CHECK(result.target_changed);
        CHECK(world.written.empty());
        CHECK(world.list_changed_calls == 0);
        CHECK(resolve().setup->interface == "dev_reserve");
    }
    SUBCASE("a real fallback takes priority over a group winner") {
        state.effective_outbound_tag = "reserve";
        state.fwmark = 12;
        fw.set_rules({state});
        REQUIRE(resolve().setup);
        CHECK(resolve().setup->interface == "dev_reserve");
    }
    SUBCASE("no applied winner or stale mark") {
        fw.set_urltest_selections({});
        CHECK_FALSE(resolve().setup);
        fw.set_urltest_selection(group.tag, "reserve");
        CHECK_FALSE(resolve().setup);
    }
    SUBCASE("disabled or missing rule") {
        config.route->rules->front().enabled = false;
        CHECK(resolve().refusal == TunnelProbeRefusal::no_active_list_route);
        config.route.reset();
        CHECK_FALSE(resolve().setup);
    }
    SUBCASE("conflicting routes or families") {
        state.fwmark_ipv6 = 12;
        fw.set_rules({state});
        CHECK(resolve().refusal == TunnelProbeRefusal::ambiguous_list_route);
        state.fwmark_ipv6.reset();
        rule.outbound = "reserve";
        config.route->rules->push_back(rule);
        auto other = state;
        other.rule_index = 1;
        other.outbound_tag = "reserve";
        other.fwmark = 12;
        fw.set_rules({state, other});
        CHECK(resolve().refusal == TunnelProbeRefusal::ambiguous_list_route);
    }
    SUBCASE("disabled runtime, blocked or not yet committed") {
        runtime.runtime_state = RuntimeState::applying;
        CHECK_FALSE(resolve().setup);
        runtime.runtime_state = RuntimeState::running;
        runtime.routing_runtime_active = false;
        CHECK_FALSE(resolve().setup);
        runtime.routing_runtime_active = true;
        state.action_type = RuleActionType::Drop;
        fw.set_rules({state});
        CHECK_FALSE(resolve().setup);
    }
}

TEST_CASE("pass: switched off does nothing at all") {
    World world;
    TunnelProbeTask task(world.io());

    const auto outcome = task.run(Config{});

    CHECK_FALSE(outcome.ran);
    CHECK(outcome.refusal == TunnelProbeRefusal::disabled);
    CHECK(world.probed.empty());
    CHECK(world.written.empty());
}

TEST_CASE("pass: stops on nfqws2's configuration rather than guessing") {
    World world;  // no files at all
    TunnelProbeTask task(world.io());

    const auto outcome = task.run(enabled_config());

    CHECK_FALSE(outcome.ran);
    CHECK(outcome.source_error == NfqwsScanSourceError::config_unreadable);
    CHECK(world.probed.empty());
}

TEST_CASE("diagnostic responses do not turn HTTP errors into routing evidence") {
    IpObservation item{};
    DifferentialProbeReport report;
    report.direct = {PathOutcome::unreachable, 0, "private text", "timeout"};
    report.tunnel = {PathOutcome::reachable, 404, ""};
    for (int i = 0; i < 2; ++i)
        CHECK_FALSE(IpObservations::record(item, report, false, 100+i));
    CHECK(item.direct_result == "timeout");
    CHECK(item.tunnel_http == 404);
    CHECK(item.differences == 0);
    report.tunnel = {PathOutcome::unattributed, 0, ""};
    CHECK_FALSE(IpObservations::record(item, report, false, 102));
    CHECK_FALSE(item.tunnel_http);
    CHECK(item.tunnel_result == "unknown");
    for (const auto* failure : {"bind", "tls", "resolve"}) {
        report.tunnel.failure_kind = failure;
        CHECK_FALSE(IpObservations::record(item, report, false, 105));
        CHECK(item.tunnel_result == failure);
        CHECK(item.differences == 0);
    }
    report.tunnel = {PathOutcome::reachable, 200, ""};
    for (int i = 0; i < 2; ++i)
        CHECK_FALSE(IpObservations::record(item, report, true, 200+i));
    CHECK(item.status == "observing");
}

TEST_CASE("probe provenance survives restart but never crosses lists or revives removed entries") {
    char path[] = "/tmp/kpbr-probe-proof-XXXXXX";
    const auto fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    ::close(fd);
    configure_probe_evidence(path);
    TunnelProbeReport report;
    report.list_name = "auto";
    report.list_file = "/test/auto";
    report.outbound = "group1";
    report.registry_required = false;
    for (int i = 0; i < 300; ++i) report.routed.push_back(std::to_string(i) + ".example");
    CHECK(publish_tunnel_probe_report(report));
    configure_probe_evidence("");
    CHECK(recent_probe_additions("auto", "/test/auto").empty());
    configure_probe_evidence(path);
    auto rows = recent_probe_additions("auto", "/test/auto");
    REQUIRE(rows.size() == 300);
    CHECK(rows.front().outbound == "group1");
    CHECK_FALSE(rows.front().registry_required);
    CHECK(recent_probe_additions("new", "/test/auto").empty());
    CHECK(recent_probe_additions("auto", "/test/new").empty());
    CHECK(forget_probe_evidence("auto", "/test/auto", "0.example"));
    configure_probe_evidence(path);
    CHECK(recent_probe_additions("auto", "/test/auto").size() == 299);
    struct stat mode{};
    REQUIRE(::stat(path, &mode) == 0);
    CHECK((mode.st_mode & 0777) == 0600);
    std::ofstream(path) << "partial";
    configure_probe_evidence(path);
    CHECK(recent_probe_additions("auto", "/test/auto").empty());
    configure_probe_evidence("");
    publish_tunnel_probe_report({});
    ::unlink(path);
}

TEST_CASE("IP observation: require a recent unambiguous original TCP tuple") {
    std::tm time{};
    time.tm_year = 126;
    time.tm_mon = 7;
    time.tm_mday = 28;
    time.tm_hour = 21;
    time.tm_min = 7;
    time.tm_sec = 40;
    time.tm_isdst = -1;
    const auto now = static_cast<std::uint64_t>(std::mktime(&time)) * 1000;
    const auto line = retrans_line("site.example");
    const std::string flow = "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.117 dst=8.8.8.8 "
                             "sport=38218 dport=443 src=8.8.8.8 dst=192.168.1.117 sport=443 dport=38218\n";
    std::istringstream input(flow);
    const auto match = observed_https_target({line}, input, now);
    REQUIRE(match.has_value());
    CHECK(match->address == "8.8.8.8");
    CHECK(match->host == "site.example");
    for (const auto& data : {flow + flow, std::string("ipv4 2 udp 17") + flow.substr(12),
                             std::string("ipv4 2 tcp 6 src=192.168.1.117 dst=8.8.8.8 sport=38218 dport=80")}) {
        std::istringstream rejected(data);
        CHECK_FALSE(observed_https_target({line}, rejected, now));
    }
    std::istringstream stale(flow);
    CHECK_FALSE(observed_https_target({line}, stale, now + 90001));
    for (const auto* address : {"127.0.0.1", "10.0.0.1", "100.64.1.2", "169.254.169.254",
                                "192.0.2.1", "239.1.2.3", "::1", "fc00::1", "fe80::1",
                                "2001:db8::1", "::ffff:8.8.8.8", "8.8.8.8/24"})
        CHECK_FALSE(public_probe_ip(address));
    CHECK(public_probe_ip("2606:4700:4700::1111"));
}

TEST_CASE("IP confirmation accepts only fresh, exact public addresses; skip ineligible rows") {
    const auto now = 1797110670000ULL;
    const std::string data = "# verified\n8.8.8.8\t1797110670\n";
    CHECK(confirmed_in_ip_records(data, "8.8.8.8", now));
    CHECK_FALSE(confirmed_in_ip_records(data, "8.8.8.8", now - 1));
    CHECK_FALSE(confirmed_in_ip_records(data, "8.8.8.8", now + 86400001));
    CHECK_FALSE(confirmed_in_ip_records(data, "8.8.8.9", now));
    CHECK_FALSE(confirmed_in_ip_records(data + "untrusted.example\n", "8.8.8.8", now));
    CHECK_FALSE(confirmed_in_ip_records("8.8.8.8/24\t1797110670\n", "8.8.8.8", now));
    IpObservations rows;
    rows.observe({"excluded.example", "8.8.8.8"}, "wan", now);
    rows.observe({"next.example", "8.8.4.4"}, "wan", now);
    const auto* next = rows.next(now, [](const auto& row) { return row.address != "8.8.8.8"; });
    REQUIRE(next);
    CHECK(next->host == "next.example");
}

TEST_CASE("IP comparisons: strict independent evidence, observation only, exclusions and changes") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("site.example");
    auto config = enabled_config();
    auto io = world.io(true);
    int reads = 0;
    io.observe_flow = [&](const auto&, auto) -> std::optional<IpProbeTarget> {
        ++reads;
        return IpProbeTarget{"site.example", "8.8.8.8"};
    };
    bool proof = false;
    io.confirm_ip = [&](const auto& ip, auto) { return proof && ip == "8.8.8.8"; };
    io.run_probe = [&](const DifferentialProbeRequest& request) {
        DifferentialProbeReport report;
        if (request.pinned_ip.empty()) return report;
        CHECK(request.url == "https://site.example/");
        CHECK(request.direct.interface == "eth3");
        CHECK(request.tunnel.interface == "kpbr9786265a");
        CHECK(request.pinned_ip == "8.8.8.8");
        report.direct.outcome = PathOutcome::unreachable;
        report.tunnel.outcome = PathOutcome::reachable;
        report.tunnel.status_code = 200;
        report.verdict = DifferentialVerdict::blocked_here;
        return report;
    };
    {
        // Check the default on every branch. Returning from a SUBCASE
        // before the runner sees the other cases would skip them.
        TunnelProbeTask task(io);
        CHECK(task.run(config).ip_observations.empty());
        CHECK(reads == 0);
    }
    config.tunnel_probe->ip_enabled = true;
    config.tunnel_probe->require_registry_confirmation = false;
    auto current = resolve_tunnel_probe_setup(config).setup;
    io.current_setup = [&] { return current; };
    bool append = false;
    SUBCASE("strict without proof") {}
    SUBCASE("strict with separate IP confirmation") { proof = true; append = true; }
    SUBCASE("empirical never routes even confirmed IPs") {
        proof = true;
        config.tunnel_probe->ip_observe_only = true;
        current = resolve_tunnel_probe_setup(config).setup;
    }
    TunnelProbeTask task(io);
    const auto first = task.run(config);
    REQUIRE(first.ip_observations.size() == 1);
    CHECK(first.ip_observations.front().differences == 1);
    CHECK(world.written.empty());
    world.now += 60001;
    const auto second = task.run(config);
    REQUIRE(second.ip_observations.size() == 1);
    CHECK(second.ip_observations.front().differences == 2);
    CHECK(world.list_changed_calls == (append ? 1 : 0));
    if (append) CHECK(world.files[kListFile] == "8.8.8.8\n");
    else CHECK(world.written.empty());
    current->interface = "another";
    world.now += 60001;
    CHECK(task.run(config).target_changed);
    CHECK(world.list_changed_calls == (append ? 1 : 0));
}

TEST_CASE("IP proof and the notification source follow the committed list, not the second comparison") {
    World world;
    world.files[kNfqwsConfigPath] = "ISP_INTERFACE=\"eth3\"\n";
    auto config = enabled_config();
    config.tunnel_probe->ip_enabled = true;
    auto io = world.io(true);
    io.video_targets = [](auto) { return std::vector<IpProbeTarget>{{"r1.googlevideo.com", "8.8.8.8"}}; };
    int lookups = 0;
    bool proof = true;
    io.confirm_ip = [&](const auto&, auto now) {
        CHECK(now == world.now);
        ++lookups;
        return proof;
    };
    io.run_probe = [&](const DifferentialProbeRequest& request) {
        world.now += request.timeout_ms;
        DifferentialProbeReport report;
        report.direct.outcome = PathOutcome::unreachable;
        report.tunnel = {PathOutcome::reachable, 200, ""};
        return report;
    };
    TunnelProbeTask task(io);
    const auto start = world.now;
    CHECK(task.run(config).appended.empty());
    CHECK(lookups == 0);
    CHECK(world.now == start + 3000);
    world.now = start + 60000;
    SUBCASE("write fails") { world.write_succeeds = false; }
    SUBCASE("proof unavailable") { proof = false; }
    const auto second = task.run(config);
    REQUIRE(second.ip_observations.size() == 1);
    CHECK(second.ip_observations.front().status == (proof ? "observing" : "unconfirmed"));
    CHECK(second.write_failed == !world.write_succeeds);
    CHECK(second.appended.empty());
    CHECK(world.list_changed_calls == 0);
    CHECK(lookups == 1);
    world.now = start + 120000;
    world.write_succeeds = proof = true;
    const auto third = task.run(config);
    REQUIRE(third.ip_observations.size() == 1);
    CHECK(third.ip_observations.front().status == "confirmed");
    CHECK(third.appended == std::vector<std::string>{"8.8.8.8"});
    CHECK(world.list_changed_calls == 1);
    CHECK(lookups == 2);
    world.now += 60001;
    CHECK(task.run(config).appended.empty());
    CHECK(world.list_changed_calls == 1);
}

TEST_CASE("video candidates need distinct failed variants or a real timeout, never just silence") {
    const nlohmann::json one = {
        {"client","192.168.10.2"},{"server","8.8.8.8"},{"hostname","r1.googlevideo.com"},
        {"variant",1},{"protocol","tcp"},{"reason","unknown"},{"started",940},{"seen",999},
        {"sample",998},{"bytes",60},{"base",60},{"packets",0},{"retries",1},{"first32",-1}
    };
    auto two = one;
    two["variant"] = 2;
    const auto count = [&](const auto& other) { return observed_video_targets({one,other}, 1000000).size(); };
    CHECK(count(one) == 0);
    CHECK(count(two) == 1);
    auto pair = one;
    pair["reason"] = "retry_series";
    CHECK(observed_video_targets({pair,pair}, 1000000).empty());
    CHECK(observed_video_targets({pair,two}, 1000000).size() == 1);
    CHECK(observed_video_targets({one,two}, 1200000).empty());
    SUBCASE("different client") { two["client"] = "192.168.10.3"; }
    SUBCASE("different hostname") { two["hostname"] = "r2.googlevideo.com"; }
    SUBCASE("QUIC") { two["protocol"] = "udp"; }
    SUBCASE("missing counters") { two["sample"] = 0; }
    SUBCASE("private server") { two["server"] = "10.0.0.2"; }
    SUBCASE("successful playback supersedes silence") {
        auto success = one;
        success["reason"] = "growth";
        success["bytes"] = 40000;
        CHECK(observed_video_targets({one,two,success}, 1000000).empty());
        return;
    }
    CHECK(count(two) == 0);
}

TEST_CASE("video evidence uses the existing IP comparison without a domain log") {
    World world;
    world.files[kNfqwsConfigPath] = "ISP_INTERFACE=\"eth3\"\n";
    auto config = enabled_config();
    auto io = world.io(true);
    int reads = 0;
    io.video_targets = [&](auto now) {
        ++reads;
        return observed_video_targets(nlohmann::json::array({{
            {"client","192.168.10.2"},{"server","8.8.8.8"},{"hostname","r1.googlevideo.com"},
            {"variant",1},{"protocol","tcp"},{"reason","tls_timeout"},{"started",990},{"seen",999},
            {"sample",998},{"bytes",60},{"base",60},{"packets",9},{"retries",4},{"first32",-1}
        }}), now);
    };
    TunnelProbeTask task(io);
    CHECK(task.run(config).ip_observations.empty());
    CHECK(reads == 0);
    config.tunnel_probe->ip_enabled = true;
    SUBCASE("pinned without routing") {
        const auto result = task.run(config);
        REQUIRE(result.ip_observations.size() == 1);
        REQUIRE(world.requests.size() == 1);
        CHECK(world.requests.front().pinned_ip == "8.8.8.8");
        CHECK(world.requests.front().url == "https://r1.googlevideo.com/");
        CHECK(world.requests.front().tunnel.interface == "kpbr9786265a");
        CHECK(world.requests.front().direct.interface == "eth3");
    }
    SUBCASE("never wins") {
        world.files[tunnel_probe_exclude_file(kListFile)] = "googlevideo.com\n";
        CHECK(task.run(config).probed == 0);
    }
    CHECK(reads == 1);
    CHECK(world.written.empty());
}

TEST_CASE("IP queue shares the fixed budget even behind a busy domain queue") {
    World world;
    world.with_nfqws_config();
    for (int i = 0; i < 10; ++i)
        world.files[kLogFile] += log_for("edge" + std::to_string(i) + ".example");
    auto config = enabled_config();
    config.tunnel_probe->ip_enabled = true;
    config.tunnel_probe->ip_observe_only = true;
    auto io = world.io(true);
    io.observe_flow = [](const auto&, auto) -> std::optional<IpProbeTarget> {
        return IpProbeTarget{"edge0.example", "8.8.8.8"};
    };
    TunnelProbeTask task(io);
    SUBCASE("one slot alternates") {
        config.tunnel_probe->max_probes_per_pass = 1;
        CHECK(task.run(config).probed == 1);
        CHECK(task.run(config).probed == 1);
        REQUIRE(world.requests.size() == 2);
        CHECK(world.requests[0].pinned_ip.empty());
        CHECK(world.requests[1].pinned_ip == "8.8.8.8");
    }
    SUBCASE("reserve one slot only when a comparison is due") {
        config.tunnel_probe->max_probes_per_pass = 3;
        CHECK(task.run(config).probed == 3);
        CHECK(task.run(config).probed == 3);
        REQUIRE(world.requests.size() == 6);
        for (std::size_t i = 0; i < world.requests.size(); ++i)
            CHECK(world.requests[i].pinned_ip == (i == 2 ? "8.8.8.8" : ""));
    }
    CHECK(world.written.empty());
}

TEST_CASE("pass: an empty log is a reason to wait, not to act") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = "";
    TunnelProbeTask task(world.io());

    const auto outcome = task.run(enabled_config());

    CHECK_FALSE(outcome.ran);
    CHECK(outcome.log_empty);
    CHECK(world.probed.empty());
}

TEST_CASE("pass: a confirmed host is written and the caller is told") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("blocked.example");
    world.verdicts["blocked.example"] = DifferentialVerdict::blocked_here;
    world.registry["blocked.example"] = true;

    TunnelProbeTask task(world.io());
    const auto outcome = task.run(enabled_config());

    CHECK(outcome.ran);
    REQUIRE(outcome.appended.size() == 1);
    CHECK(outcome.appended[0] == "blocked.example");
    CHECK(world.written.at(kListFile) == "blocked.example\n");
    CHECK(world.list_changed_calls == 1);
}

TEST_CASE("pass: each leg is pinned to the device that makes it mean something") {
    // The direct leg has to leave through the provider's own device, taken
    // from nfqws2's configuration, and the tunnel leg through the configured
    // outbound's. Pinned to the same device, or to none, the two legs would
    // measure the same path and every verdict would be worthless.
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("blocked.example");
    world.verdicts["blocked.example"] = DifferentialVerdict::blocked_here;
    world.registry["blocked.example"] = true;

    TunnelProbeTask task(world.io());
    task.run(enabled_config());

    REQUIRE(world.requests.size() == 1);
    CHECK(world.requests[0].url == "https://blocked.example/");
    CHECK(world.requests[0].direct.interface == "eth3");
    CHECK(world.requests[0].tunnel.interface == "kpbr9786265a");
}

TEST_CASE("pass: a host the registry does not name is held back") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("ads.example");
    world.verdicts["ads.example"] = DifferentialVerdict::blocked_here;
    world.registry["ads.example"] = false;

    TunnelProbeTask task(world.io());
    const auto outcome = task.run(enabled_config());

    CHECK(outcome.ran);
    CHECK(outcome.appended.empty());
    CHECK(world.written.empty());
    CHECK(world.list_changed_calls == 0);
}

TEST_CASE("pass: a host already in the list file is not probed again") {
    // The file is coverage. Without this a restart would re-probe every host
    // the automation ever routed, and each of those is two requests to a host
    // that is no longer failing.
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("old.example");
    world.files[kListFile] = "old.example\n";
    world.verdicts["old.example"] = DifferentialVerdict::blocked_here;
    world.registry["old.example"] = true;

    TunnelProbeTask task(world.io());
    const auto outcome = task.run(enabled_config());

    CHECK(world.probed.empty());
    CHECK(outcome.appended.empty());
    CHECK(world.written.empty());
}

TEST_CASE("pass: a host on the never-list is not even probed") {
    // Refusing it only at the moment of writing would still cost two requests
    // a pass, forever, to re-answer a question a person already settled.
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("banned.example");
    world.files[std::string(kListFile) + ".excluded"] = "banned.example\n";
    world.verdicts["banned.example"] = DifferentialVerdict::blocked_here;
    world.registry["banned.example"] = true;

    TunnelProbeTask task(world.io());
    const auto outcome = task.run(enabled_config());

    CHECK(world.probed.empty());
    CHECK(outcome.appended.empty());
    CHECK(world.written.empty());
}

TEST_CASE("pass: a failed write is not reported as success") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("blocked.example");
    world.verdicts["blocked.example"] = DifferentialVerdict::blocked_here;
    world.registry["blocked.example"] = true;
    world.write_succeeds = false;

    TunnelProbeTask task(world.io());
    const auto outcome = task.run(enabled_config());

    CHECK(outcome.ran);
    CHECK(outcome.write_failed);
    CHECK(outcome.appended.empty());
    // Nothing may claim the host was routed, least of all the reload hook.
    CHECK(world.list_changed_calls == 0);
}

TEST_CASE("pass: a verdict other than blocked_here moves nothing") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("dead.example");
    world.verdicts["dead.example"] = DifferentialVerdict::down_everywhere;
    world.registry["dead.example"] = true;

    TunnelProbeTask task(world.io());
    const auto outcome = task.run(enabled_config());

    CHECK(outcome.ran);
    CHECK(outcome.probed == 1);
    CHECK(outcome.appended.empty());
    CHECK(world.written.empty());
}

TEST_CASE("pass: the queue advances instead of re-probing its own head") {
    // The defect this was written for, seen on the router: every pass fed the
    // whole log back in, so hosts that had just been answered were queued
    // again by the very lines that named them. Eight probed, "120 left for the
    // next pass", pass after pass, the same eight - and nothing behind them
    // ever reached.
    World world;
    world.with_nfqws_config();
    std::string log;
    for (int i = 0; i < 6; ++i) {
        const auto host = "host" + std::to_string(i) + ".example";
        log += log_for(host);
        world.verdicts[host] = DifferentialVerdict::down_everywhere;
    }
    world.files[kLogFile] = log;

    auto config = enabled_config();
    config.tunnel_probe->max_probes_per_pass = 2;

    TunnelProbeTask task(world.io());

    const auto first = task.run(config);
    REQUIRE(first.ran);
    CHECK(first.probed == 2);
    const auto after_first = world.probed;
    REQUIRE(after_first.size() == 2);

    const auto second = task.run(config);
    REQUIRE(second.ran);
    // Nothing was appended to the log between the two passes.
    CHECK(second.new_log_lines == 0);
    CHECK(second.probed == 2);
    REQUIRE(world.probed.size() == 4);

    // The decisive part: the second pass measured different hosts.
    for (const auto& host : after_first) {
        CHECK(world.probed[2] != host);
        CHECK(world.probed[3] != host);
    }
    CHECK(second.remaining < first.remaining);
}

TEST_CASE("pass: new lines are read, old ones are not read twice") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("first.example");
    world.verdicts["first.example"] = DifferentialVerdict::down_everywhere;
    world.verdicts["second.example"] = DifferentialVerdict::down_everywhere;

    TunnelProbeTask task(world.io());
    const auto first = task.run(enabled_config());
    CHECK(first.new_log_lines == 3);

    world.files[kLogFile] += log_for("second.example");
    const auto second = task.run(enabled_config());

    // Only the three lines that were added, not the six that are there.
    CHECK(second.new_log_lines == 3);
    CHECK_FALSE(second.log_restarted);
}

TEST_CASE("pass: a rotated log is re-read from the beginning") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("before.example");
    world.verdicts["before.example"] = DifferentialVerdict::down_everywhere;
    world.verdicts["after.example"] = DifferentialVerdict::down_everywhere;

    TunnelProbeTask task(world.io());
    task.run(enabled_config());

    // nfqws2 rotated its log: same path, different content, and shorter.
    world.files[kLogFile] = log_for("after.example");
    const auto second = task.run(enabled_config());

    CHECK(second.log_restarted);
    CHECK(second.new_log_lines == 3);
}

TEST_CASE("pass: the list file is created before anything can read it") {
    // A list whose file does not exist makes list streaming throw, and that
    // throw lands inside the firewall apply - so a missing file does not
    // disable one list, it stops routing being applied at all. The automation
    // owns the file, so it creates it.
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("any.example");
    world.verdicts["any.example"] = DifferentialVerdict::down_everywhere;

    TunnelProbeTask task(world.io());
    task.run(enabled_config());

    REQUIRE(world.ensured.size() == 1);
    CHECK(world.ensured[0] == kListFile);
}

TEST_CASE("pass: switched off creates nothing at all") {
    World world;
    TunnelProbeTask task(world.io());

    task.run(Config{});

    CHECK(world.ensured.empty());
}

TEST_CASE("review pass: an owned host is checked without new or available debug logs") {
    for (int log_case = 0; log_case < 3; ++log_case) {
        World world;
        world.with_nfqws_config();
        if (log_case == 0) world.files[kLogFile] = "";
        if (log_case == 2) world.files[kNfqwsConfigPath] = "ISP_INTERFACE=\"eth3\"\n";
        world.files[kListFile] = "old.example\n";
        world.verdicts["old.example"] = DifferentialVerdict::works_without_help;
        TunnelProbeTask task(world.io(true));

        const auto outcome = task.run(enabled_config());

        CHECK(outcome.ran);
        CHECK(outcome.reviewed == 1U);
        CHECK(outcome.probed == 1U);
        REQUIRE(world.requests.size() == 1U);
        CHECK(world.requests.front().direct.interface == "eth3");
        CHECK(world.requests.front().tunnel.interface == "kpbr9786265a");
        CHECK(world.written.empty());
        CHECK(world.list_changed_calls == 0);
        CHECK(world.files[kListFile] == "old.example\n");
        REQUIRE(world.review_state.entries.size() == 1U);
        CHECK(world.review_state.entries.front().record.direct_successes == 1U);
        CHECK_FALSE(world.review_state.entries.front().eligible);
        CHECK(TunnelProbeTask::describe(outcome).find("reviewed 1") != std::string::npos);
    }
}

TEST_CASE("review pass: disabled automation does not read, write or probe review history") {
    World world;
    world.files[kListFile] = "old.example\n";
    TunnelProbeTask task(world.io(true));
    task.run(Config{});
    CHECK(world.probed.empty());
    CHECK(world.ensured.empty());
    CHECK(world.review_writes == 0);
}

TEST_CASE("review pass: idle passes neither re-probe nor rewrite history before the due time") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old.example\n";
    world.verdicts["old.example"] = DifferentialVerdict::works_without_help;
    TunnelProbeTask task(world.io(true));
    task.run(enabled_config());
    REQUIRE(world.review_state.entries.size() == 1U);
    const auto due = world.review_state.entries.front().next_due_unix_ms;
    const auto writes = world.review_writes;
    world.now = due - 1U;
    const auto idle = task.run(enabled_config());
    CHECK(idle.probed == 0U);
    CHECK(world.review_writes == writes);
    world.now = due;
    const auto next = task.run(enabled_config());
    CHECK(next.reviewed == 1U);
    CHECK(world.review_state.entries.front().record.direct_successes == 2U);
    CHECK(world.list_changed_calls == 0);
}

TEST_CASE("review pass: reviews share the candidate budget without consuming its queued tail") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old.example\n";
    world.files[kLogFile] = log_for("a.example") + log_for("b.example") + log_for("c.example");
    auto config = enabled_config();
    config.tunnel_probe->max_probes_per_pass = 3;
    TunnelProbeTask task(world.io(true));

    const auto first = task.run(config);
    CHECK(first.probed == 3U);
    CHECK(first.reviewed == 1U);
    CHECK(first.remaining == 1U);
    const auto second = task.run(config);
    CHECK(second.probed == 1U);
    CHECK(second.reviewed == 0U);
    CHECK(second.remaining == 0U);
    REQUIRE(world.probed.size() == 4U);
    CHECK(world.probed[3] != world.probed[1]);
    CHECK(world.probed[3] != world.probed[2]);
}

TEST_CASE("review pass: a one-probe budget alternates due reviews and queued candidates") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old-a.example\nold-b.example\nold-c.example\n";
    world.files[kLogFile] = log_for("candidate-a.example") + log_for("candidate-b.example");
    auto config = enabled_config();
    config.tunnel_probe->max_probes_per_pass = 1;
    TunnelProbeTask task(world.io(true));
    for (int pass = 0; pass < 4; ++pass) {
        const auto outcome = task.run(config);
        CHECK(outcome.probed == 1U);
        CHECK(outcome.reviewed == (pass % 2 == 0 ? 1U : 0U));
    }
    REQUIRE(world.probed.size() == 4U);
    CHECK(world.probed[1].find("candidate-") == 0U);
    CHECK(world.probed[3].find("candidate-") == 0U);
    CHECK(world.probed[1] != world.probed[3]);
}

TEST_CASE("review pass: restored registry retries share a single slot with due reviews") {
    RegistryFixture feed;
    auto registry = feed.registry();
    World w;
    w.with_nfqws_config();
    w.files[kLogFile] = log_for("found.example");
    w.verdicts["found.example"] = DifferentialVerdict::blocked_here;
    auto config = enabled_config();
    config.tunnel_probe->max_probes_per_pass = 1;
    auto io = w.io(true);
    io.use_local_registry(registry);
    TunnelProbeTask task(std::move(io));
    REQUIRE(task.run(config).registry_pending == 1);
    w.files[kListFile] = "one.example\ntwo.example\nthree.example\nfour.example\n";
    // An unavailable snapshot must not steal an existing review's slot.
    CHECK(task.run(config).reviewed == 1);
    registry->maintain(feed);
    CHECK(task.run(config).reviewed == 1);
    const auto retry = task.run(config);
    CHECK(retry.reviewed == 0);
    CHECK(retry.probed == 1);
    CHECK(retry.registry_pending == 0);
    REQUIRE(retry.appended.size() == 1);
    CHECK(retry.appended.front() == "found.example");
    CHECK(w.list_changed_calls == 1);
}

TEST_CASE("review pass: neither failed path observations nor suggestions alter routing") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old.example\n";
    world.verdicts["old.example"] = DifferentialVerdict::works_without_help;
    TunnelProbeTask task(world.io(true));
    for (int pass = 0; pass < 3; ++pass) {
        task.run(enabled_config());
        REQUIRE(world.review_state.entries.size() == 1U);
        world.now = world.review_state.entries.front().next_due_unix_ms;
    }
    CHECK(world.review_state.entries.front().eligible);
    world.verdicts["old.example"] = DifferentialVerdict::down_everywhere;
    task.run(enabled_config());
    CHECK(world.review_state.entries.front().record.direct_successes == 3U);
    CHECK(world.review_state.entries.front().last_observation == DifferentialVerdict::down_everywhere);
    CHECK(world.written.empty());
    CHECK(world.list_changed_calls == 0);
}

TEST_CASE("review pass: a live target change during the network discards the old observation") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old.example\n";
    world.verdicts["old.example"] = DifferentialVerdict::works_without_help;
    auto current = resolve_tunnel_probe_setup(enabled_config()).setup;
    auto io = world.io(true);
    io.current_setup = [&]() { return current; };
    world.during_probe = [&](const std::string&) { current->interface = "different-tunnel"; };
    TunnelProbeTask task(std::move(io));
    const auto outcome = task.run(enabled_config());
    CHECK(outcome.target_changed);
    REQUIRE(world.review_state.entries.size() == 1U);
    CHECK(world.review_state.entries.front().record.direct_successes == 0U);
    CHECK(world.review_state.entries.front().last_checked_unix_ms == 0U);
    CHECK(world.written.empty());
}

TEST_CASE("review pass: a changed provider device cannot contribute to the old context") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old.example\n";
    world.verdicts["old.example"] = DifferentialVerdict::works_without_help;
    world.during_probe = [&](const std::string&) {
        world.files[kNfqwsConfigPath] = "ISP_INTERFACE=\"eth4\"\n";
    };
    TunnelProbeTask task(world.io(true));
    const auto outcome = task.run(enabled_config());
    CHECK(outcome.target_changed);
    REQUIRE(world.review_state.entries.size() == 1U);
    CHECK(world.review_state.entries.front().record.direct_successes == 0U);
}

TEST_CASE("review pass: disabled or changed target before a queued pass creates nothing") {
    World world;
    auto io = world.io(true);
    io.current_setup = []() -> std::optional<TunnelProbeSetup> { return std::nullopt; };
    TunnelProbeTask task(std::move(io));
    const auto outcome = task.run(enabled_config());
    CHECK(outcome.target_changed);
    CHECK(world.ensured.empty());
    CHECK(world.probed.empty());
    CHECK(world.review_writes == 0);
}

TEST_CASE("review pass: removing the current host while probing does not reactivate it") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old.example\n";
    world.verdicts["old.example"] = DifferentialVerdict::works_without_help;
    world.during_probe = [&](const std::string&) { world.files[kListFile] = "# removed in panel\n"; };
    TunnelProbeTask task(world.io(true));
    task.run(enabled_config());
    REQUIRE(world.review_state.entries.size() == 1U);
    CHECK_FALSE(world.review_state.entries.front().active);
    CHECK(world.review_state.entries.front().record.direct_successes == 0U);
    CHECK(world.files[kListFile] == "# removed in panel\n");
    CHECK(world.written.empty());
}

TEST_CASE("pass: appending a candidate retains intervening list edits and removed hosts") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("new.example");
    world.files[kListFile] = "removed.example\n";
    world.verdicts["new.example"] = DifferentialVerdict::blocked_here;
    world.registry["new.example"] = true;
    world.during_probe = [&](const std::string&) {
        world.files[kListFile] = "# changed in panel\nother.example\n";
    };
    TunnelProbeTask task(world.io());
    task.run(enabled_config());
    CHECK(world.files[kListFile] == "# changed in panel\nother.example\nnew.example\n");
    CHECK(world.list_changed_calls == 1);
}

TEST_CASE("pass: an exclusion added during a candidate probe prevents its append") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("new.example");
    world.verdicts["new.example"] = DifferentialVerdict::blocked_here;
    world.registry["new.example"] = true;
    world.during_probe = [&](const std::string&) {
        world.files[std::string(kListFile) + ".excluded"] = "new.example\n";
    };
    TunnelProbeTask task(world.io());
    task.run(enabled_config());
    CHECK(world.written.empty());
    CHECK(world.list_changed_calls == 0);
}

TEST_CASE("review pass: bounded file reads cannot turn a partial list into a replacement") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = std::string(TunnelProbeTask::kListReadBudget + 1U, 'x');
    TunnelProbeTask task(world.io(true));
    const auto outcome = task.run(enabled_config());
    CHECK(outcome.write_failed);
    CHECK(world.probed.empty());
    CHECK(world.written.empty());
    CHECK(world.review_writes == 0);
}

TEST_CASE("pass: network calls never hold the panel's short list I/O mutex") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old.example\n";
    world.files[kLogFile] = log_for("new.example");
    world.during_probe = [&](const std::string&) {
        bool available = false;
        std::thread panel([&]() {
            std::unique_lock<std::mutex> edit(tunnel_probe_list_io_mutex(), std::try_to_lock);
            available = edit.owns_lock();
        });
        panel.join();
        CHECK(available);
    };
    TunnelProbeTask task(world.io(true));
    const auto outcome = task.run(enabled_config());
    CHECK(outcome.probed == 2U);
}

TEST_CASE("pass: removing an owned host permits fresh evidence without resetting the log cursor") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "returned.example\n";
    world.files[kLogFile] = log_for("returned.example") + log_for("already-answered.example");
    TunnelProbeTask task(world.io());
    const auto first = task.run(enabled_config());
    REQUIRE(world.probed.size() == 1U);
    CHECK(world.probed.front() == "already-answered.example");
    CHECK(first.new_log_lines == 6U);

    world.files[kListFile] = "";
    world.files[kLogFile] += log_for("returned.example");
    const auto second = task.run(enabled_config());
    CHECK(second.new_log_lines == 3U);
    CHECK_FALSE(second.log_restarted);
    REQUIRE(world.probed.size() == 2U);
    CHECK(world.probed.back() == "returned.example");
}

TEST_CASE("pass: excluding a queued host drops it while retaining other evidence and the cursor") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("a.example") + log_for("b.example") + log_for("c.example");
    auto config = enabled_config();
    config.tunnel_probe->max_probes_per_pass = 1;
    TunnelProbeTask task(world.io());
    const auto first = task.run(config);
    REQUIRE(world.probed.size() == 1U);
    CHECK(world.probed.front() == "a.example");
    CHECK(first.remaining == 2U);

    world.files[std::string(kListFile) + ".excluded"] = "b.example\n";
    const auto second = task.run(config);
    CHECK(second.new_log_lines == 0U);
    CHECK_FALSE(second.log_restarted);
    CHECK(second.remaining == 0U);
    REQUIRE(world.probed.size() == 2U);
    CHECK(world.probed.back() == "c.example");
}

TEST_CASE("pass: an exclusion added during another probe skips the next network request") {
    World world;
    world.with_nfqws_config();
    world.files[kLogFile] = log_for("a.example") + log_for("sub.b.example");
    world.during_probe = [&](const std::string&) {
        world.files[std::string(kListFile) + ".excluded"] = "b.example\n";
    };
    TunnelProbeTask task(world.io());
    const auto outcome = task.run(enabled_config());
    CHECK(outcome.probed == 1U);
    CHECK(outcome.remaining == 0U);
    REQUIRE(world.probed.size() == 1U);
    CHECK(world.probed.front() == "a.example");
}

TEST_CASE("review pass: a just-excluded due host is not probed or counted as an observation") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "sub.old.example\n";
    auto io = world.io(true);
    const auto save = io.save_review;
    io.save_review = [&](const std::string& path, const TunnelProbeReviewState& state,
                         std::string& error) {
        const auto result = save(path, state, error);
        world.files[std::string(kListFile) + ".excluded"] = "old.example\n";
        return result;
    };
    TunnelProbeTask task(std::move(io));
    const auto outcome = task.run(enabled_config());
    CHECK(outcome.probed == 0U);
    CHECK(outcome.reviewed == 0U);
    CHECK(world.probed.empty());
    REQUIRE(world.review_state.entries.size() == 1U);
    CHECK_FALSE(world.review_state.entries.front().active);
    CHECK(world.review_state.entries.front().last_checked_unix_ms == 0U);
}

TEST_CASE("review pass: initial metadata write failure leaves the budget for candidates") {
    World world;
    world.with_nfqws_config();
    world.files[kListFile] = "old.example\n";
    world.files[kLogFile] = log_for("new.example");
    world.review_write_succeeds = false;
    auto config = enabled_config();
    config.tunnel_probe->max_probes_per_pass = 1;
    TunnelProbeTask task(world.io(true));
    const auto outcome = task.run(config);
    CHECK(outcome.review_write_failed);
    CHECK(outcome.reviewed == 0U);
    CHECK(outcome.probed == 1U);
    REQUIRE(world.probed.size() == 1U);
    CHECK(world.probed.front() == "new.example");
    CHECK(world.review_writes == 1);
}

TEST_CASE("describe: every early exit says which one it was") {
    TunnelProbeTask::PassOutcome disabled;
    disabled.refusal = TunnelProbeRefusal::disabled;
    CHECK(TunnelProbeTask::describe(disabled).find("switched off") !=
          std::string::npos);

    TunnelProbeTask::PassOutcome no_log;
    no_log.source_error = NfqwsScanSourceError::no_debug_log;
    CHECK(TunnelProbeTask::describe(no_log).find("auto-hostlist") !=
          std::string::npos);

    TunnelProbeTask::PassOutcome routed;
    routed.ran = true;
    routed.probed = 3;
    routed.appended = {"a.example"};
    const auto said = TunnelProbeTask::describe(routed);
    CHECK(said.find("probed 3") != std::string::npos);
    CHECK(said.find("a.example") != std::string::npos);
}

TEST_CASE("describe: hosts the registry held back are named, not counted") {
    // These are the ones worth a person deciding about: a tunnel fixes them
    // and the registry does not name them. "2 held back" tells that person
    // nothing at all.
    TunnelProbeTask::PassOutcome held;
    held.ran = true;
    held.unconfirmed = {"one.example", "two.example"};

    const auto said = TunnelProbeTask::describe(held);

    CHECK(said.find("one.example") != std::string::npos);
    CHECK(said.find("two.example") != std::string::npos);
}

TEST_CASE("describe: a long list of held-back hosts is cut, and says so") {
    // A pass can hold back more hosts than belong in one log line.
    TunnelProbeTask::PassOutcome held;
    held.ran = true;
    for (int i = 0; i < 12; ++i) {
        held.unconfirmed.push_back("host" + std::to_string(i) + ".example");
    }

    const auto said = TunnelProbeTask::describe(held);

    CHECK(said.find("host0.example") != std::string::npos);
    CHECK(said.find("host7.example") != std::string::npos);
    CHECK(said.find("host8.example") == std::string::npos);
    CHECK(said.find("and 4 more") != std::string::npos);
}

}  // namespace keen_pbr3
