#include <doctest/doctest.h>
#include "config/rule_edit.hpp"
#include "daemon/runtime_rule_edit_plan.hpp"
#include "daemon/runtime_transition_cleanup.hpp"

using namespace keen_pbr3;

TEST_CASE("transition covers each addition removal change and truncation once") {
    AppliedListContentState old;
    old.static_destinations = {{"a", {"1"}}, {"c", {"3"}}, {"d", {"4"}}, {"z", {}}};
    old.domain_entry_lists = {"same", "a", "removed"};
    auto next = old;
    CHECK(changed_list_coverage(old, next).empty());
    next.static_destinations = {{"b", {}}, {"c", {"3"}}, {"d", {"new"}}};
    next.domain_entry_lists = {"same", "a", "added"};
    next.truncated_static_destination_lists = {"b", "limit"};
    const std::set<std::string> expected{"a", "b", "d", "z", "removed", "added", "limit"};
    CHECK(changed_list_coverage(old, next) == expected);
    CHECK(changed_list_coverage(next, old) == expected);
}

TEST_CASE("resolver reuse requires ordinary save without rebase or bootstrap") {
    ResolverGenerationSnapshot last{};
    for (unsigned flags = 0; flags < 8; ++flags) {
        RuleEditAdmission save{bool(flags & 1), bool(flags & 2), bool(flags & 4)};
        CHECK(save.base(&last) == (flags == 1 ? &last : nullptr));
        CHECK(save.base(nullptr) == nullptr);
    }
}

namespace {
Config switch_fixture() {
    Config config{};
    config.outbounds.emplace(2);
    config.outbounds->at(0).tag = "wan";
    config.outbounds->at(1).tag = "vpn";
    config.lists.emplace()["sites"].domains = std::vector<std::string>{"one.example"};
    auto& rules = config.route.emplace().rules.emplace(2);
    for (auto& rule : rules) {
        rule.outbound = "wan";
        rule.list = std::vector<std::string>{"sites"};
    }
    rules.front().id = "one";
    rules.back().id = "two";
    return config;
}
} // namespace

TEST_CASE("routing schedule respects weekdays, UTC offsets and overnight edges") {
    constexpr std::time_t monday = 4 * 86400;
    auto config = switch_fixture();
    auto& rule = config.route->rules->front();
    REQUIRE(route_rule_active(rule, monday));
    CHECK_FALSE(route_window_changed(config, monday, monday + 86400));
    rule.active_window = "12345@09:00-18:00+03:00";
    CHECK_FALSE(route_rule_active(rule, monday + 6*3600 - 1));
    CHECK(route_rule_active(rule, monday + 6*3600));
    CHECK(route_window_changed(config, monday + 6*3600 - 2, monday + 6*3600 + 1));
    CHECK_FALSE(route_window_changed(config, monday + 6*3600, monday + 6*3600 + 120));
    CHECK_FALSE(route_rule_active(rule, monday + 15*3600));
    CHECK_FALSE(route_rule_active(rule, monday + 5*86400 + 6*3600));
    rule.active_window = "7@23:30-01:30-02:00";
    CHECK_FALSE(route_rule_active(rule, monday + 5399));
    CHECK(route_rule_active(rule, monday + 5400));
    CHECK(route_rule_active(rule, monday + 10800));
    CHECK_FALSE(route_rule_active(rule, monday + 12600));
    CHECK(route_window_changed(config, monday + 12600, monday + 12500));
    rule.enabled = false;
    CHECK_FALSE(route_rule_active(rule, monday + 10800));
    CHECK_FALSE(route_window_changed(config, monday + 5400, monday + 12600));
    for (const auto* invalid : {"", "0@00:00-01:00+03:00", "11@00:00-01:00+03:00",
         "1@10:00-10:00+02:00", "1@24:00-18:00+00:00", "1@10:00-22:60+00:00",
         "1@10:00-12:00+14:01", "1@10:00-12:00-12:01", "1@10:00-12:00+03:00x"})
        CHECK_FALSE(RouteWindow::parse(invalid).has_value());
}

TEST_CASE("draftless batch reuses DNS only for independent existing list exits") {
    auto base = switch_fixture();
    base.lists->emplace("second", base.lists->at("sites"));
    base.route->rules->back().list = std::vector<std::string>{"second"};
    auto next = base;
    for (auto& rule : *next.route->rules) rule.outbound = "vpn";
    CHECK(rule_edit::switched_list_count(base, next) == 2);
    CHECK(rule_edit::switched_list_count(next, base) == 2);
    CHECK_FALSE(rule_edit::single_list_switch(base, next));
    auto& first = next.route->rules->front();
    SUBCASE("identity") { first.id = "new"; }
    SUBCASE("unknown exit") { first.outbound = "unknown"; }
    SUBCASE("second list") { first.list->push_back("second"); }
    SUBCASE("source") { next.lists->at("second").domains->emplace_back("changed.example"); }
    SUBCASE("scope") { first.src_addr = "192.0.2.1"; }
    SUBCASE("reorder") { std::swap(first, next.route->rules->back()); }
    SUBCASE("resolvers") { next.dns.emplace(); }
    CHECK(rule_edit::switched_list_count(base, next) == 0);
}

TEST_CASE("single exit shortcut rejects an extra field on either rule") {
    const auto base = switch_fixture();
    auto switched = base;
    switched.route->rules->back().outbound = "vpn";
    REQUIRE(rule_edit::single_list_switch(base, switched));
    CHECK(rule_edit::single_list_switch(switched, base));
    CHECK_FALSE(rule_edit::single_list_switch(base, base));
    const auto changes = nlohmann::json::parse(R"({
        "active_window":"123@08:00-17:00+03:00",
        "dest_addr":"192.0.2.1","dest_port":"443","display_name":"new",
        "dscp":2,"enabled":true,"failure_policy":"block","fallback_outbound":"wan",
        "id":"different","list":[],"proto":"tcp","src_addr":"192.0.2.2",
        "src_port":"80","new_extension":{"one":true}
    })");
    for (const auto& [key, value] : changes.items()) {
        for (const std::size_t index : {0U, 1U}) {
            CAPTURE(key);
            CAPTURE(index);
            auto copy = switched;
            auto& rule = copy.route->rules->at(index);
            auto encoded = nlohmann::json(rule);
            encoded[key] = value;
            rule = encoded.get<RouteRule>();
            CHECK_FALSE(rule_edit::single_list_switch(base, copy));
        }
    }
}

TEST_CASE("rule shortcuts retain non-rule and unknown-field guards") {
    const auto base = switch_fixture();
    auto next = base;
    next.route->rules->front().outbound = "vpn";
    SUBCASE("list") { next.lists->at("sites").domains->push_back("two.example"); }
    SUBCASE("dns") { next.dns.emplace(); }
    SUBCASE("unknown root") { next._config_unknown_fields = {{"test", true}}; }
    SUBCASE("unknown route") { next.route->_config_unknown_fields = {{"test", true}}; }
    SUBCASE("binding") { next.route->rules->back().list.reset(); }
    SUBCASE("enablement") { next.route->rules->front().enabled = false; }
    CHECK_FALSE(rule_edit::single_list_switch(base, next));
    CHECK_FALSE(rule_edit::only_existing_rules_changed(base, next));
}
