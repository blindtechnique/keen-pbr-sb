#include <doctest/doctest.h>
#include "cmd/doctor.hpp"

TEST_CASE("doctor reports counts, not arbitrary fields or labels") {
    using namespace keen_pbr3::doctor;
    auto reply = nlohmann::json::parse(R"({
        "ok":true, "result":{"runtime_state":"running","routing_runtime_active":true,
        "config":{"password":"secret-value"},"runtime_state_reason":"secret-detail",
        "routing_health":{"overall":"ok","firewall_backend":"iptables",
            "firewall":{"chain_present":true,"prerouting_hook_present":true},
            "firewall_rules":[{"status":"ok","detail":"secret-rule"}],
            "route_tables":[{"status":"ok","expected_gateway":"10.0.0.1"}],
            "policy_rules":[]}}})");
    auto& health = reply["result"]["routing_health"];
    int expected = 0;
    SUBCASE("normal") {}
    SUBCASE("runtime paused") { reply["result"]["routing_runtime_active"] = false; expected = 1; }
    SUBCASE("pending") { reply["result"]["runtime_state"] = "applying"; expected = 2; }
    SUBCASE("no chain") { health["firewall"]["chain_present"] = false; expected = 1; }
    SUBCASE("missing rule") { health["firewall_rules"][0]["status"] = "missing"; expected = 1; }
    SUBCASE("partial") { health.erase("route_tables"); expected = 2; }
    SUBCASE("unknown") { health["overall"] = "secret-overall"; expected = 2; }
    SUBCASE("unknown ttl") { health["ttl_bypass_state"] = "secret-ttl"; }
    SUBCASE("invalid") { health["policy_rules"] = nullptr; expected = 2; }
    SUBCASE("error") { reply = {{"ok",false},{"error","secret-text"}}; expected = 2; }
    const auto report = summarize(reply, "3.5.0");
    CHECK(report.exit_code == expected);
    CHECK(report.data.dump().find("secret") == std::string::npos);
    CHECK(report.data.dump().find("10.0.0.1") == std::string::npos);
    if (expected == 0) CHECK(report.data.at("firewall_rules").at("total") == 1);
}
