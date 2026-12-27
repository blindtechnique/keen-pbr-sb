#include <doctest/doctest.h>

#include "../src/daemon/runtime_resolver_generation_snapshot.hpp"
#include "../src/dns/device_dns_policy.hpp"
#include "../src/daemon/runtime_rule_edit_plan.hpp"
#include "../src/runtime/runtime_state_machine.hpp"

#include <memory>
#include <sstream>
#include <string>
#include <vector>

using namespace keen_pbr3;

namespace {

std::shared_ptr<const ResolverGenerationSnapshot> stream_generation(
    std::uint64_t generation,
    std::uint64_t stream_epoch) {
    auto snapshot = std::make_shared<ResolverGenerationSnapshot>();
    snapshot->generation = generation;
    snapshot->stream_epoch = stream_epoch;
    snapshot->list_cache_snapshot =
        std::make_shared<ListCacheGenerationSnapshot>();
    return snapshot;
}

} // namespace

TEST_CASE("resolver hash and dnsmasq stream use the same reserved DNS port") {
    RuntimeResolverGenerationInput input;
    input.config.dns = nlohmann::json::parse(R"({
      "servers":[{"tag":"a","address":"192.0.2.1"},{"tag":"b","address":"192.0.2.2"}],
      "fallback":["a","b"],"rules":[{"list":["sites"],"servers":["a","b"]}]
    })").get<DnsConfig>();
    ListConfig sites;
    sites.domains = std::vector<std::string>{"site.example"};
    input.config.lists = std::map<std::string, ListConfig>{{"sites", sites}};
    input.list_cache_snapshot = std::make_shared<ListCacheGenerationSnapshot>();
    input.list_max_file_size_bytes = 4096;
    // Simulate another owner occupying the normally preferred pair.
    DnsProxyPorts other;
    const auto occupied = other.reserve(0);
    DnsProxyPorts ports;
    const auto pinned = std::make_shared<const DnsServerRegistry>(
        *input.config.dns, std::nullopt, [&](std::size_t i) { return ports.reserve(i); });
    const auto port = pinned->proxy_groups().at(0).port;
    REQUIRE(port != occupied->number());
    const auto snapshot = build_runtime_resolver_generation_snapshot(input, pinned);
    REQUIRE(snapshot.dns_registry == pinned);
    CHECK(snapshot.expected_hash != build_runtime_resolver_generation_snapshot(input).expected_hash);
    ListStreamer streamer(input.list_max_file_size_bytes, snapshot.list_cache_snapshot);
    RouteConfig route;
    DnsmasqGenerator gen(*snapshot.dns_registry, streamer, route, *input.config.dns,
        *input.config.lists, snapshot.resolver_type, KEEN_PBR3_VERSION_FULL_STRING,
        snapshot.ipv6_policy, snapshot.trusted_dns_interfaces);
    std::ostringstream output;
    gen.generate(output);
    const std::string endpoint = std::string(kDnsProxyListenIp) + "#" + std::to_string(port) + "\n";
    CHECK(output.str().find("server=" + endpoint) != std::string::npos);
    CHECK(output.str().find("server=/site.example/" + endpoint) != std::string::npos);
    CHECK(gen.compute_config_hash() == snapshot.expected_hash);
}

TEST_CASE("device DNS shares dnsmasq domain sources and preserves the previous generation") {
    auto dns = nlohmann::json::parse(R"({
        "servers":[{"tag":"primary","address":"192.0.2.53","domains":["forced.test"]}],
        "fallback":["primary"],"system_resolver":{"address":"127.0.0.1"},
        "rules":[{"list":["special"],"servers":["primary"]}],
        "dns_test_server":{"listen":"127.0.0.88:12153"}
    })").get<DnsConfig>();
    auto route = nlohmann::json::parse(R"({"rules":[
        {"list":["found","special"],"outbound":"vpn"},
        {"list":["disabled"],"outbound":"wan","enabled":false}]})").get<RouteConfig>();
    std::map<std::string,ListConfig> lists;
    lists["special"].domains = std::vector<std::string>{"stream.test"};
    lists["found"].domains = std::vector<std::string>{"*.video.test", "image.test"};
    lists["found"].ttl_ms = 90000;
    lists["disabled"].domains = std::vector<std::string>{"disabled.test"};
    auto cache = std::make_shared<ListCacheGenerationSnapshot>();
    ListStreamer streamer(4096, cache);
    DnsServerRegistry registry(dns);
    for (const auto backend : {ResolverType::DNSMASQ_IPSET, ResolverType::DNSMASQ_NFTSET}) {
        DnsmasqGenerator gen(registry, streamer, route, dns, lists, backend);
        std::shared_ptr<const DeviceDnsPolicy> policy;
        const auto hash = gen.compute_config_hash(&policy);
        std::ostringstream rendered;
        gen.generate(rendered);
        CHECK(rendered.str().find(hash) != std::string::npos);
        REQUIRE(policy);
        CHECK(policy->use_router("api.forced.test"));
        CHECK(policy->use_router("m.stream.test"));
        CHECK(policy->use_router("hello.check.keen.pbr"));
        CHECK(policy->use_router("use-application-dns.net"));
        CHECK_FALSE(policy->use_router("notstream.test"));
        CHECK_FALSE(policy->use_router("cdn.video.test"));
        dns_wire::ParsedResponse answer;
        answer.qname = "cdn.video.test";
        answer.addresses.push_back({4,{192,0,2,42},30});
        std::vector<nfnl::SetAdd> adds;
        REQUIRE(policy->collect(answer, adds));
        REQUIRE(adds.size() == 1);
        CHECK(adds.front().set_name == "kpbr4d_found");
        CHECK(adds.front().timeout_s == 90);
        CHECK(rendered.str().find(adds.front().set_name) != std::string::npos);
        auto later = lists;
        later["found"].domains = std::vector<std::string>{"new.test"};
        later["special"].domains = std::vector<std::string>{"changed.test"};
        std::shared_ptr<const DeviceDnsPolicy> changed;
        DnsmasqGenerator next(registry, streamer, route, dns, later, backend);
        CHECK(next.compute_config_hash(&changed) != hash);
        REQUIRE(changed);
        adds.clear();
        REQUIRE(changed->collect(answer, adds));
        CHECK(adds.empty());
        CHECK_FALSE(changed->use_router("m.stream.test"));
        CHECK(changed->use_router("changed.test"));
        CHECK(policy->use_router("m.stream.test"));
        REQUIRE(policy->collect(answer, adds));
        CHECK(adds.size() == 1);
        answer.qname = "disabled.test";
        adds.clear();
        CHECK(policy->collect(answer, adds));
        CHECK(adds.empty());
    }
}

TEST_CASE("runtime resolver stream selects a private generation only for the exact active attempt") {
    const auto committed = stream_generation(41U, 9U);
    const auto candidate = stream_generation(42U, 10U);
    const std::string exact_attempt(32U, 'a');

    const auto selection = select_runtime_resolver_stream_generation(
        exact_attempt,
        exact_attempt,
        committed,
        candidate);

    REQUIRE(selection);
    CHECK(selection.correlated_attempt);
    CHECK(selection.generation.get() == candidate.get());
    CHECK(selection.generation.get() != committed.get());
    CHECK(selection.stream_epoch == 10U);
    CHECK(runtime_resolver_stream_selection_error_code(selection.error)
              .empty());
}

TEST_CASE("manual resolver stream never observes an active private generation") {
    const auto committed = stream_generation(50U, 20U);
    const auto candidate = stream_generation(51U, 21U);
    const std::string active_attempt(32U, 'b');

    const auto busy = select_runtime_resolver_stream_generation(
        {}, active_attempt, committed, candidate);
    CHECK_FALSE(busy);
    CHECK_FALSE(busy.correlated_attempt);
    CHECK_FALSE(busy.generation);
    CHECK(busy.error == RuntimeResolverStreamSelectionError::stream_busy);
    CHECK(runtime_resolver_stream_selection_error_code(busy.error) ==
          "resolver_stream_busy");

    // Even if an active pointer is left behind after its authority is
    // retired, the absence of an active id makes the committed pointer the
    // sole manual/stale-token source.
    const auto manual = select_runtime_resolver_stream_generation(
        {}, {}, committed, candidate);
    REQUIRE(manual);
    CHECK_FALSE(manual.correlated_attempt);
    CHECK(manual.generation.get() == committed.get());

    const std::string stale_valid_attempt(32U, 'c');
    const auto stale = select_runtime_resolver_stream_generation(
        stale_valid_attempt, {}, committed, candidate);
    REQUIRE(stale);
    CHECK_FALSE(stale.correlated_attempt);
    CHECK(stale.generation.get() == committed.get());
}

TEST_CASE("runtime resolver stream rejects mismatched or unprepared active attempts") {
    const auto committed = stream_generation(60U, 30U);
    const auto candidate = stream_generation(61U, 31U);
    const auto unprepared = stream_generation(61U, 0U);
    const std::string active_attempt(32U, 'd');
    const std::string other_attempt(32U, 'e');

    const auto mismatch = select_runtime_resolver_stream_generation(
        other_attempt, active_attempt, committed, candidate);
    CHECK_FALSE(mismatch);
    CHECK(mismatch.error ==
          RuntimeResolverStreamSelectionError::attempt_mismatch);
    CHECK(runtime_resolver_stream_selection_error_code(mismatch.error) ==
          "resolver_attempt_mismatch");

    const auto missing = select_runtime_resolver_stream_generation(
        active_attempt, active_attempt, committed, nullptr);
    CHECK_FALSE(missing);
    CHECK(missing.error ==
          RuntimeResolverStreamSelectionError::generation_unavailable);

    const auto epoch_zero = select_runtime_resolver_stream_generation(
        active_attempt, active_attempt, committed, unprepared);
    CHECK_FALSE(epoch_zero);
    CHECK(epoch_zero.error ==
          RuntimeResolverStreamSelectionError::generation_unavailable);
}

TEST_CASE("active routing admits only an exact complete private resolver selection") {
    const auto candidate = stream_generation(62U, 32U);
    const std::string exact_attempt(32U, '1');

    const auto exact_private = select_runtime_resolver_stream_generation(
        exact_attempt, exact_attempt, nullptr, candidate);
    REQUIRE(exact_private);
    CHECK(exact_private.correlated_attempt);
    CHECK(runtime_resolver_stream_selection_available(
        RuntimeState::running,
        /*routing_runtime_active=*/true,
        exact_private,
        nullptr,
        nullptr));

    const auto manual_without_committed =
        select_runtime_resolver_stream_generation(
            {}, {}, nullptr, candidate);
    CHECK_FALSE(manual_without_committed);
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::running,
        /*routing_runtime_active=*/true,
        manual_without_committed,
        nullptr,
        nullptr));

    const auto mismatch = select_runtime_resolver_stream_generation(
        std::string(32U, '2'),
        exact_attempt,
        nullptr,
        candidate);
    CHECK_FALSE(mismatch);
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::running,
        /*routing_runtime_active=*/true,
        mismatch,
        nullptr,
        nullptr));

    auto incomplete =
        std::make_shared<ResolverGenerationSnapshot>(*candidate);
    incomplete->list_cache_snapshot.reset();
    const auto incomplete_private =
        select_runtime_resolver_stream_generation(
            exact_attempt, exact_attempt, nullptr, incomplete);
    REQUIRE(incomplete_private);
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::running,
        /*routing_runtime_active=*/true,
        incomplete_private,
        nullptr,
        nullptr));
}

TEST_CASE("resolver availability preserves exact inactive activation boundary") {
    const auto committed = stream_generation(70U, 40U);
    const auto private_candidate = stream_generation(71U, 41U);
    const std::string exact_attempt(32U, '3');

    const auto committed_activation =
        select_runtime_resolver_stream_generation(
            exact_attempt,
            exact_attempt,
            committed,
            committed);
    REQUIRE(committed_activation);
    CHECK(runtime_resolver_stream_selection_available(
        RuntimeState::starting,
        /*routing_runtime_active=*/false,
        committed_activation,
        committed,
        committed));
    CHECK(runtime_resolver_stream_selection_available(
        RuntimeState::applying,
        /*routing_runtime_active=*/false,
        committed_activation,
        committed,
        committed));
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::stopped,
        /*routing_runtime_active=*/false,
        committed_activation,
        committed,
        committed));
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::shutting_down,
        /*routing_runtime_active=*/false,
        committed_activation,
        committed,
        committed));

    const auto manual = select_runtime_resolver_stream_generation(
        {}, {}, committed, nullptr);
    REQUIRE(manual);
    CHECK(runtime_resolver_stream_selection_available(
        RuntimeState::running,
        /*routing_runtime_active=*/true,
        manual,
        committed,
        nullptr));
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::stopped,
        /*routing_runtime_active=*/true,
        manual,
        committed,
        nullptr));
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::starting,
        /*routing_runtime_active=*/false,
        manual,
        committed,
        committed));

    const auto private_activation =
        select_runtime_resolver_stream_generation(
            exact_attempt,
            exact_attempt,
            nullptr,
            private_candidate);
    REQUIRE(private_activation);
    CHECK(runtime_resolver_stream_selection_available(
        RuntimeState::starting,
        /*routing_runtime_active=*/false,
        private_activation,
        nullptr,
        private_candidate));
    CHECK(runtime_resolver_stream_selection_available(
        RuntimeState::applying,
        /*routing_runtime_active=*/false,
        private_activation,
        nullptr,
        private_candidate));
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::stopped,
        /*routing_runtime_active=*/false,
        private_activation,
        nullptr,
        private_candidate));
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::shutting_down,
        /*routing_runtime_active=*/false,
        private_activation,
        nullptr,
        private_candidate));
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::starting,
        /*routing_runtime_active=*/false,
        private_activation,
        nullptr,
        nullptr));

    const auto mismatched_inactive = stream_generation(72U, 42U);
    CHECK_FALSE(runtime_resolver_stream_selection_available(
        RuntimeState::starting,
        /*routing_runtime_active=*/false,
        private_activation,
        nullptr,
        mismatched_inactive));
}

TEST_CASE("runtime resolver completion stays bound to attempt pointer and stream epoch") {
    const auto candidate = stream_generation(71U, 41U);
    const auto replacement = stream_generation(71U, 42U);
    const std::string exact_attempt(32U, 'f');

    CHECK(runtime_resolver_stream_completion_is_exact(
        exact_attempt,
        41U,
        candidate,
        exact_attempt,
        candidate));
    CHECK_FALSE(runtime_resolver_stream_completion_is_exact(
        exact_attempt,
        41U,
        candidate,
        std::string(32U, '0'),
        candidate));
    CHECK_FALSE(runtime_resolver_stream_completion_is_exact(
        exact_attempt,
        41U,
        candidate,
        exact_attempt,
        replacement));
    CHECK_FALSE(runtime_resolver_stream_completion_is_exact(
        exact_attempt,
        42U,
        candidate,
        exact_attempt,
        candidate));
}

TEST_CASE("only a rule edit reuses a complete DNS generation with the new config") {
    RuntimeResolverGenerationInput input;
    input.generation = 41;
    input.list_max_file_size_bytes = 1024U * 1024U;
    input.list_cache_snapshot = std::make_shared<ListCacheGenerationSnapshot>();
    input.config.dns = nlohmann::json::parse(R"({
        "servers":[{"tag":"primary","address":"192.0.2.53"}],
        "fallback":["primary"],"system_resolver":{"address":"127.0.0.1"}
    })").get<DnsConfig>();
    RouteRule rule;
    rule.outbound = "wan";
    rule.dest_addr = "192.0.2.0/24";
    input.config.route.emplace().rules = std::vector<RouteRule>{rule};
    auto old = build_runtime_resolver_generation_snapshot(input);
    old.stream_epoch = 27;
    ++input.generation;
    input.list_cache_snapshot = std::make_shared<ListCacheGenerationSnapshot>();
    CHECK_FALSE(reuse_rule_edit_generation(old, input));
    input.config.route->rules->front().outbound = "vpn";
    input.config.route->rules->front().enabled = true;
    input.config.route->rules->front().list = std::vector<std::string>{};
    const auto fresh = build_runtime_resolver_generation_snapshot(input);
    // A failed fast path must retain the private candidate for a full build.
    auto rejected = input;
    ++rejected.generation;
    CHECK_FALSE(try_take_rule_edit_generation(old, rejected, true));
    CHECK(rejected.list_cache_snapshot == input.list_cache_snapshot);
    CHECK(build_runtime_resolver_generation_snapshot(std::move(rejected)).expected_hash ==
          fresh.expected_hash);

    auto pending = input;
    const auto* owned_rules = pending.config.route->rules->data();
    const auto reused = try_take_rule_edit_generation(old, pending, true);
    REQUIRE(reused);
    CHECK(reused->config.route->rules->data() == owned_rules);
    CHECK_FALSE(pending.list_cache_snapshot);
    CHECK(reused->expected_hash == fresh.expected_hash);
    CHECK(reused->generation == 42);
    CHECK(reused->stream_epoch == 0);
    CHECK(reused->config.route->rules->front().outbound == "vpn");
    CHECK(old.config.route->rules->front().outbound == "wan");
    CHECK(reused->dns_registry == old.dns_registry);
    CHECK(reused->list_cache_snapshot == input.list_cache_snapshot);

    SUBCASE("different generation") { ++input.generation; }
    SUBCASE("missing pinned snapshot") { input.list_cache_snapshot.reset(); }
    SUBCASE("unprepared previous resolver") { old.dns_registry.reset(); }
    SUBCASE("DNS upstream") { input.config.dns->servers->front().address = "192.0.2.54"; }
    SUBCASE("Keenetic DNS changed") {
        old.keenetic_dns.snapshot.emplace().addresses = {"192.0.2.53"};
        input.keenetic_dns.snapshot.emplace().addresses = {"192.0.2.54"};
    }
    SUBCASE("trusted VPN interfaces") { input.trusted_dns_interfaces = {"Wireguard1"}; }
    SUBCASE("different IPv6 policy") { input.ipv6_policy.targets_enabled = false; }
    SUBCASE("firewall backend") { input.resolver_type = ResolverType::DNSMASQ_NFTSET; }
    SUBCASE("set schema") { input.config.daemon.emplace().ipset_maxelem = 16384; }
    SUBCASE("new rule") { input.config.route->rules->push_back(rule); }
    SUBCASE("different list binding") {
        input.config.route->rules->front().list = std::vector<std::string>{"added"};
    }
    SUBCASE("disabled rule") { input.config.route->rules->front().enabled = false; }
    SUBCASE("resolver and firewall reuse are gated independently") {
        // Neither a rebase (no eligible base) nor a forced clear may borrow
        // the old DNS plan. Missing fingerprints only forbid set reuse.
        for (int path = 0; path < 4; ++path) {
            auto candidate = input;
            FirewallConfigApplyPolicy policy;
            policy.force_clear_dynamic_sets = path == 1;
            unsigned full_builds = 0;
            auto plan = plan_rule_edit_generation(
                std::move(candidate), path ? &old : nullptr, policy, true, path != 2,
                [&](auto&& original) {
                    ++full_builds;
                    CHECK(original.list_cache_snapshot == input.list_cache_snapshot);
                    return build_runtime_resolver_generation_snapshot(std::move(original));
                });
            CHECK(plan.verify_unchanged_dns == (path >= 2));
            CHECK(full_builds == (path < 2 ? 1U : 0U));
            CHECK(plan.mode == (path == 3 ? FirewallApplyMode::RulesOnly
                                         : FirewallApplyMode::PreserveSets));
            REQUIRE(plan.resolver);
            CHECK(plan.resolver->expected_hash == fresh.expected_hash);
        }
        return;
    }
    CHECK_FALSE(reuse_rule_edit_generation(old, input));
}

TEST_CASE("runtime resolver generation is built only from its candidate input") {
    const auto pinned_lists =
        std::make_shared<ListCacheGenerationSnapshot>();

    DnsServer keenetic_server;
    keenetic_server.tag = "keenetic";
    keenetic_server.type = api::DnsServerType::KEENETIC;
    DnsConfig dns;
    dns.servers = std::vector<DnsServer>{keenetic_server};
    dns.fallback = std::vector<std::string>{"keenetic"};

    RuntimeResolverGenerationInput candidate;
    candidate.config.dns = dns;
    candidate.keenetic_dns.snapshot = KeeneticDnsSnapshot{
        {"192.0.2.53"},
        {},
        {},
        {{"candidate.example", "192.0.2.80"}}};
    candidate.keenetic_dns.status = KeeneticDnsCacheStatus::fresh;
    candidate.keenetic_dns.generation = 41U;
    candidate.list_cache_snapshot = pinned_lists;
    candidate.list_max_file_size_bytes = 1024U * 1024U;
    candidate.resolver_type = ResolverType::DNSMASQ_NFTSET;
    candidate.ipv6_policy =
        ResolverIpv6Policy::explicitly_disabled();
    candidate.trusted_dns_interfaces = {"Wireguard9"};
    candidate.generation = 77U;

    const auto prepared =
        build_runtime_resolver_generation_snapshot(candidate);

    REQUIRE(prepared.config.dns.has_value());
    REQUIRE(prepared.keenetic_dns.snapshot.has_value());
    CHECK(prepared.keenetic_dns.snapshot->addresses ==
          std::vector<std::string>{"192.0.2.53"});
    CHECK(prepared.keenetic_dns.generation == 41U);
    CHECK(prepared.list_cache_snapshot.get() == pinned_lists.get());
    CHECK(prepared.resolver_type == ResolverType::DNSMASQ_NFTSET);
    CHECK_FALSE(prepared.ipv6_policy.targets_enabled);
    CHECK(prepared.ipv6_policy.suppress_aaaa);
    CHECK(prepared.trusted_dns_interfaces ==
          std::vector<std::string>{"Wireguard9"});
    CHECK(prepared.generation == 77U);
    CHECK(prepared.stream_epoch == 0U);
    CHECK(prepared.expected_hash.size() == 32U);

    auto other_candidate = candidate;
    other_candidate.keenetic_dns.snapshot->addresses = {"198.51.100.53"};
    other_candidate.trusted_dns_interfaces = {"Wireguard10"};
    other_candidate.generation = 88U;
    const auto other_prepared =
        build_runtime_resolver_generation_snapshot(other_candidate);

    CHECK(other_prepared.generation == 88U);
    CHECK(other_prepared.keenetic_dns.snapshot->addresses ==
          std::vector<std::string>{"198.51.100.53"});
    CHECK(other_prepared.expected_hash != prepared.expected_hash);
    CHECK(prepared.keenetic_dns.snapshot->addresses ==
          std::vector<std::string>{"192.0.2.53"});
    CHECK(prepared.trusted_dns_interfaces ==
          std::vector<std::string>{"Wireguard9"});
}
