#include <doctest/doctest.h>
#include "api/wan_ipv6_check.hpp"
#include "api/device_traffic.hpp"
#include "api/traffic_day.hpp"
#include "api/diagnostics_checkpoint.hpp"
#include <fstream>
#include <filesystem>
#include <sstream>

using namespace keen_pbr3;

TEST_CASE("Private checkpoint throttles writes, survives restart and never restores live flow baselines") {
    char tmp[] = "/tmp/kpbr-diag-XXXXXX";
    REQUIRE(::mkdtemp(tmp) != nullptr);
    const auto path = std::string(tmp) + "/summary";
    DiagnosticsCheckpoint store(path);
    ConfigHistory history;
    TrafficDay day;
    const auto t = std::time(nullptr);
    struct Row { bool observed_in_snapshot; std::string source; connection_detail::FlowBytes bytes; };
    std::map<std::string, Row> rows{{"private-flow",{true,"192.168.1.20",{100,200,true}}}};
    day.observe_devices(t, rows, true, false);
    const auto since = day.read(t).at("since");
    history.record(ConfigHistory::route);
    CHECK_FALSE(store.save(day, history));
    const auto later = std::chrono::steady_clock::now() + std::chrono::minutes(31);
    REQUIRE(store.save(day, history, false, later));
    struct stat st{};
    REQUIRE(::stat(path.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    CHECK_FALSE(store.save(day, history, false, later + std::chrono::hours(1)));
    history.record(ConfigHistory::transports);
    REQUIRE(store.save(day, history, true));
    std::ifstream in(path);
    std::string body;
    std::getline(in, body);
    CHECK(body.find("private-flow") == std::string::npos);
    ConfigHistory fresh;
    TrafficDay restored;
    store.load(restored, fresh);
    CHECK(fresh.snapshot() == history.snapshot());
    CHECK(restored.read(t).at("since") == since);
    CHECK(restored.read(t).at("partial") == true);
    CHECK_FALSE(restored.restore(day.checkpoint(t), t+86400));
    std::ofstream(path, std::ios::trunc) << "{broken";
    ConfigHistory empty;
    store.load(restored, empty);
    CHECK(empty.snapshot().empty());
    std::filesystem::remove(path);
    std::filesystem::remove(tmp);
}

TEST_CASE("IPv6 checks are interface-bound and have fixed targets") {
    using namespace wan_ipv6;
    CHECK(valid_interface("ppp0.2"));
    for (const auto& device : {"", "lo", "a b", "bad/name", "1234567890123456"})
        CHECK_FALSE(valid_interface(device));
    CHECK(eligible_address("2a00:1:2::7/56"));
    for (const auto& ip : {"fe80::a", "fc00::1/64", "2001:0db8::1", "3fff:200::1",
                           "2001:4860::1/129", "2a00:::7", "::1", "127.0.0.1"})
        CHECK_FALSE(eligible_address(ip));
    const auto probe = check("eth2", [](const std::string& dev, const std::string& target) {
        CHECK(dev == "eth2");
        return target == "2606:4700:4700::1111" ? outcome(ETIMEDOUT) : outcome(0);
    });
    REQUIRE(probe.at("attempts").size() == 2);
    CHECK(probe.at("attempts")[0].at("result") == "timeout");
    CHECK(probe.at("attempts")[1].at("result") == "connected");
    CHECK(std::string(outcome(ENETUNREACH)) == "unreachable");
    CHECK(std::string(outcome(ECONNREFUSED)) == "refused");
    CHECK(check("wan", [](auto,auto){ return "bind_failed"; }).at("attempts").size() == 1);
}

TEST_CASE("WAN checks distinguish encrypted DNS, TLS and unavailable HTTP3 without a fallback") {
    struct Fake final : HttpTransport {
        int calls{};
        HttpTransportResponse perform(const HttpTransportRequest& r) override {
            ++calls;
            CHECK(r.bind_interface == "eth2");
            CHECK_FALSE(r.follow_redirects);
            CHECK_FALSE(r.destination_filter("::1"));
            CHECK(r.https_only);
            if (r.http3_only) throw HttpTransportError("tls", HttpTransportError::Reason::tls);
            HttpTransportResponse out;
            out.status_code = 200;
            out.primary_ip = "2606:4700:4700::1111";
            CHECK(r.destination_filter(*out.primary_ip));
            const unsigned char answer[] = {
                0,0,129,128,0,1,0,1,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,28,0,1,
                192,12,0,28,0,1,0,0,0,10,0,16,32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1};
            if (calls == 1) out.body.assign(reinterpret_cast<const char*>(answer), sizeof(answer));
            return out;
        }
    } fake;
    const auto old = wan_ipv6::extended("eth2", fake, false).at("attempts");
    CHECK(fake.calls == 1);
    CHECK(old[1]["result"] == "unsupported");
    CHECK(old[0]["dns"] == true);
    const auto next = wan_ipv6::extended("eth2", fake, true).at("attempts");
    CHECK(next[0]["dns"] == false);
    CHECK(next[1]["tls"] == false);
    CHECK(fake.calls == 3);
}

TEST_CASE("Daily device counters use observed increments, not uptime values or historical rows") {
    TrafficDay day;
    const auto t = std::int64_t{1700049600};
    struct Row { bool observed_in_snapshot; std::string source; connection_detail::FlowBytes bytes; };
    std::map<std::string, Row> rows{{"tcp",{true,"192.168.1.20",{100,200,true}}}};
    day.observe_devices(t, rows, true, false);
    CHECK(day.read(t).at("devices").empty());
    rows.at("tcp").bytes = {107,290,true};
    rows["udp"] = {true,"192.168.1.20",{10,30,true}};
    day.observe_devices(t+15, rows, true, false);
    day.observe_devices(t+30, rows, true, false);
    const auto first = day.read(t+30);
    REQUIRE(first.at("devices").size() == 1);
    CHECK(first.at("devices")[0].at("tx_bytes") == "17");
    CHECK(first.at("devices")[0].at("rx_bytes") == "120");
    TrafficDay restored;
    REQUIRE(restored.restore(day.checkpoint(t+30), t+40));
    restored.observe_devices(t+41, rows, true, false);
    CHECK(restored.read(t+41).at("devices")[0].at("rx_bytes") == "120");
    rows["tcp"].bytes.received += 5;
    restored.observe_devices(t+56, rows, true, false);
    CHECK(restored.read(t+56).at("devices")[0].at("rx_bytes") == "125");
    rows["tcp"].bytes = {4,9,true};
    rows["udp"].observed_in_snapshot = false;
    day.observe_devices(t+45, rows, true, false);
    CHECK(day.read(t+45).at("devices")[0].at("tx_bytes") == "21");
    CHECK(day.read(t+45).at("partial") == true);
    day.observe_devices(t+60, rows, false, false);
    rows["tcp"].bytes = {900,1000,true};
    day.observe_devices(t+75, rows, true, true);
    CHECK(day.read(t+75).at("devices")[0].at("tx_bytes") == "21");
    day.observe_devices(t+86400, rows, true, false);
    CHECK(day.read(t+86400).at("devices").empty());
}

TEST_CASE("Daily totals add a short flow and only the unobserved tail of a sampled flow") {
    TrafficDay day;
    const auto t = std::int64_t{1700049600};
    struct Row { bool observed_in_snapshot; std::string source; connection_detail::FlowBytes bytes; };
    std::map<std::string, Row> rows{{"long",{true,"192.168.1.20",{100,200,true}}}};
    day.observe_devices(t, rows, true, false);
    rows.clear();
    FlowInterval closed;
    closed.started.insert("short");
    closed.closed["long"] = {"192.168.1.20",110,220};
    closed.closed["short"] = {"192.168.1.20",2,3};
    day.observe_devices(t+15, rows, true, false, closed);
    closed.started.clear();
    day.observe_devices(t+30, rows, true, false, closed);
    auto result = day.read(t+30);
    REQUIRE(result.at("devices").size() == 1);
    CHECK(result.at("devices")[0].at("tx_bytes") == "12");
    CHECK(result.at("devices")[0].at("rx_bytes") == "23");
    CHECK(result.at("partial") == true);
    day.observe_devices(t+86400, rows, true, false, closed);
    CHECK(day.read(t+86400).at("devices").empty());
}

TEST_CASE("Daily device, list and rule totals rotate together at router midnight") {
    std::tm midnight{};
    midnight.tm_year = 126;
    midnight.tm_mon = 11;
    midnight.tm_mday = 29;
    midnight.tm_isdst = -1;
    const auto t = std::mktime(&midnight);
    REQUIRE(t != std::time_t(-1));
    TrafficDay day;
    struct Row { bool observed_in_snapshot; std::string source; connection_detail::FlowBytes bytes; };
    std::map<std::string, Row> rows{{"flow",{true,"192.0.2.23",{100,200,true}}}};
    api::RuleCountersResponse shot{};
    api::RuleCounterEntry rule{};
    rule.name = "Video";
    rule.enabled = true;
    rule.list_names = std::vector<std::string>{"video"};
    rule.ipv4.status = api::RoutingTestFirewallCountersStatus::OBSERVED;
    rule.ipv6.status = api::RoutingTestFirewallCountersStatus::NOT_APPLICABLE;
    api::RoutingTestFirewallCounterElement row{};
    row.family = api::Family::IPV4;
    row.set_name = "kpbr4d_video";
    row.packets = "1";
    rule.ipv4.rules.push_back(row);
    shot.rules.push_back(rule);
    auto sample = [&](int seconds) {
        rows.at("flow").bytes.received += 10;
        day.observe_devices(t + seconds, rows, true, false);
        if (seconds % 60 == 0) {
            shot.rules[0].ipv4.rules[0].bytes = std::to_string(50000 + seconds);
            day.observe_rules(t + seconds, shot, {"stable-id"});
        }
    };
    for (int seconds = 0; seconds < 86400; seconds += 15) sample(seconds);
    const auto first = day.read(t + 86399);
    CHECK(first.at("date") == "2026-12-29");
    CHECK(first.at("devices").at(0).at("rx_bytes") == "57590");
    CHECK(first.at("lists").at(0).at("bytes") == "86340");
    CHECK(first.at("rules").at(0).at("bytes") == "86340");
    CHECK(first.at("partial") == false);
    CHECK(first.at("rules_partial") == false);

    sample(86400);
    const auto fresh = day.read(t + 86400);
    CHECK(fresh.at("date") == "2026-12-30");
    for (const auto* key : {"devices", "lists", "rules"}) CHECK(fresh.at(key).empty());
    for (int seconds = 86415; seconds <= 86460; seconds += 15) sample(seconds);
    const auto second = day.read(t + 86460);
    CHECK(second.at("devices").at(0).at("rx_bytes") == "40");
    CHECK(second.at("rules").at(0).at("bytes") == "60");
    CHECK(second.at("lists").at(0).at("bytes") == "60");
}

TEST_CASE("Daily firewall totals use stable rule ids and unambiguous per-list counters") {
    TrafficDay day;
    const auto t = std::int64_t{1700049600};
    api::RuleCountersResponse shot{};
    api::RuleCounterEntry rule{};
    rule.name = "test";
    rule.list_names = std::vector<std::string>{"a","b"};
    rule.enabled = true;
    rule.ipv4.status = api::RoutingTestFirewallCountersStatus::OBSERVED;
    rule.ipv6.status = api::RoutingTestFirewallCountersStatus::NOT_APPLICABLE;
    api::RoutingTestFirewallCounterElement row{};
    row.family = api::Family::IPV4;
    row.set_name = "kpbr4S_a";
    row.position = 2;
    row.bytes = "9007199254740993";
    row.packets = "4";
    rule.ipv4.rules.push_back(row);
    row.position = 3;
    row.set_name = "kpbr4d_b";
    rule.ipv4.rules.push_back(row);
    shot.rules.push_back(rule);
    day.observe_rules(t, shot, {"r"});
    CHECK(day.read(t).at("rules").empty());
    shot.rules[0].name = "renamed";
    shot.rules[0].ipv4.rules[0].bytes = "9007199254740997";
    shot.rules[0].ipv4.rules[1].bytes = "9007199254741002";
    day.observe_rules(t+60, shot, {"r"});
    const auto result = day.read(t+60);
    REQUIRE(result.at("rules").size() == 1);
    CHECK(result.at("rules")[0].at("bytes") == "13");
    CHECK(result.at("rules")[0].at("name") == "#1 renamed");
    REQUIRE(result.at("lists").size() == 2);
    CHECK(result.at("lists")[0].at("bytes") == "4");
    CHECK(result.at("lists")[1].at("bytes") == "9");
    TrafficDay restored;
    REQUIRE(restored.restore(day.checkpoint(t+60), t+90));
    restored.observe_rules(t+120, shot, {"r"});
    CHECK(restored.read(t+120).at("rules") == result.at("rules"));
    shot.rules.push_back(rule);
    day.observe_rules(t+120, shot, {"r","other"});
    CHECK(day.read(t+120).at("rules_partial") == true);
    CHECK(day.read(t+120).at("rules")[0].at("bytes") == "13");
    CHECK(day.read(t+86400).at("lists").empty());
}

TEST_CASE("Per-source snapshot accounts for each measured direction once") {
    using namespace connection_detail;
    auto read = [](std::string value) {
        ByteParser parser;
        std::istringstream input(value);
        for (std::string word; input >> word;) parser.token(word);
        return parser.finish();
    };
    for (const auto& line : {"src=a bytes=1 src=b", "src=a bytes=2 bytes=1 src=b",
            "bytes=1 src=a src=b bytes=2", "src=a bytes=-1 src=b bytes=0",
            "src=a bytes=2x src=b bytes=0", "src=a bytes=18446744073709551616 src=b bytes=1"})
        CHECK_FALSE(read(line).measured);
    struct Row { bool observed_in_snapshot; std::string source; FlowBytes bytes; };
    std::vector<std::pair<int,Row>> flows{
        {1,{true,"192.0.2.1",read("src=a dst=z bytes=9007199254740993 src=z dst=a bytes=20")}},
        {2,{true,"192.0.2.1",read("src=a bytes=5 src=b bytes=0")}},
        {3,{false,"192.0.2.1",read("src=x bytes=1 src=y bytes=10")}},
        {4,{true,"192.0.2.1",{}}},
        {5,{true,"fd00::2",{}}}
    };
    const auto rows = traffic_sources(flows);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].at("tx_bytes") == "9007199254740998");
    CHECK(rows[0].at("rx_bytes") == "20");
    CHECK(rows[0].at("flows") == 3);
    CHECK(rows[0].at("counted") == 2);
    CHECK_FALSE(rows[1].contains("rx_bytes"));
    CHECK_FALSE(rows[1].contains("tx_bytes"));
    flows[0].second.bytes.sent = UINT64_MAX;
    CHECK_FALSE(traffic_sources(flows)[0].contains("tx_bytes"));
}
