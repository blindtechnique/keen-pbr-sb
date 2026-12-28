#include <doctest/doctest.h>
#include "api/config_history.hpp"

using keen_pbr3::ConfigHistory;

TEST_CASE("History compares stable IDs without retaining IDs or values across restart") {
    ConfigHistory history, restored;
    ConfigHistory::Details delta{};
    const auto changed = ConfigHistory::changes(
        R"({"route":{"rules":[{"id":"private","outbound":"old"},{"id":"delete"}]},"lists":{"old":{}}})",
        R"({"route":{"rules":[{"id":"new"},{"id":"private","outbound":"secret"}]},"lists":{"new":{}}})", &delta);
    history.record(changed, delta);
    const auto report = history.snapshot();
    CHECK(report.dump().find("private") == std::string::npos);
    CHECK(report.dump().find("secret") == std::string::npos);
    CHECK(report[0]["details"][0].at("modified") == 1);
    CHECK(report[0]["details"][0].at("removed") == 1);
    CHECK(report[0]["details"][0].at("added") == 1);
    CHECK(report[0]["details"][1].at("removed") == 1);
    REQUIRE(restored.restore(report));
    CHECK(restored.snapshot() == report);
}

TEST_CASE("History includes only allowlisted sections, excludes equal saves") {
    ConfigHistory history;
    history.record(ConfigHistory::changes(R"({"route":1})", R"({ "route": 1 })"));
    CHECK(history.snapshot().empty());
    history.record(ConfigHistory::changes(
        R"({"dns":"x","route":[1],"private-key":"sensitive"})",
        R"({"dns":"y","lists":{"private-host":"secret"}})"));
    const auto report = history.snapshot();
    REQUIRE(report.size() == 1);
    CHECK(report.at(0).at("sections") == nlohmann::json::array({"route","dns","lists","other"}));
    CHECK(report.dump().find("private") == std::string::npos);
    CHECK(report.dump().find("secret") == std::string::npos);
    CHECK(ConfigHistory::changes("?", "{}") == ConfigHistory::other);
    CHECK(ConfigHistory::changes(std::string(131073, ' '), "{}") == ConfigHistory::other);
}

TEST_CASE("History is bounded, newest first and private to a daemon") {
    ConfigHistory history;
    for (int i = 0; i < 40; ++i) history.record(ConfigHistory::route);
    history.record(ConfigHistory::transports);
    const auto report = history.snapshot();
    REQUIRE(report.size() == 32);
    CHECK(report.at(0).at("sections") == nlohmann::json::array({"transports"}));
    CHECK(report.at(31).at("sections") == nlohmann::json::array({"route"}));
    CHECK(ConfigHistory{}.snapshot().empty());
}
