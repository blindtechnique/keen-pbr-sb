#include <cstdlib>
#include <doctest/doctest.h>

#include "../src/config/rule_edit.hpp"
#include "../src/daemon/runtime_firewall_backend_transaction.hpp"
#include "../src/daemon/runtime_resolver_generation_snapshot.hpp"
#include "../src/log/apply_timings.hpp"
#include "../src/lists/list_entry_visitor.hpp"

#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace keen_pbr3;

namespace {

class BackendTransactionTempDirectory final {
public:
    BackendTransactionTempDirectory() {
        char pattern[] = "/tmp/keen-pbr-backend-transaction-XXXXXX";
        const char* value = ::mkdtemp(pattern);
        if (!value) throw std::runtime_error("mkdtemp failed");
        path_ = value;
    }

    ~BackendTransactionTempDirectory() {
        std::filesystem::remove_all(path_);
    }

    const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
};

class BackendTransactionFirewall final : public Firewall {
public:
    explicit BackendTransactionFirewall(
        std::vector<std::string>* call_order = nullptr)
        : call_order_(call_order) {}

    std::vector<FirewallApplyMode> prepared_modes;
    std::vector<FirewallApplyMode> applied_modes;
    std::optional<FirewallApplyMode> transient_stage_mode;
    bool refuse_rules_only_stage{false};
    bool refuse_rules_only_commit{false};
    bool refuse_preserve_sets_commit{false};
    bool refusal_is_external_repair{false};
    std::size_t loaded_entries{0};
    std::function<void()> on_rules_only;

    void prepare_apply(FirewallApplyMode mode) override {
        record("stage", mode);
        prepared_modes.push_back(mode);
        if (mode == FirewallApplyMode::RulesOnly && on_rules_only) on_rules_only();
        if (mode == FirewallApplyMode::RulesOnly &&
            refuse_rules_only_stage) {
            throw FirewallRulesOnlyError(
                "recorded stage refusal",
                refusal_is_external_repair);
        }
        if (transient_stage_mode == mode) {
            throw TransientFirewallError("recorded transient stage failure");
        }
    }

    void create_ipset(const std::string&, int, std::uint32_t) override {}
    void create_udp_peer_set(
        const std::string&, int, std::uint32_t) override {}
    FirewallUdpPeerMutationResult add_udp_peer(
        const std::string&,
        const std::string&,
        std::uint16_t,
        const std::string&) override {
        return {true, true, false, false};
    }
    void create_mark_rule(
        std::uint32_t, const FirewallRuleCriteria&) override {}
    void create_output_mark_rule(
        std::uint32_t, const FirewallRuleCriteria&) override {}
    void create_drop_rule(const FirewallRuleCriteria&) override {}
    void create_forward_udp_reject_rule(
        std::uint32_t, const std::string&, std::uint16_t) override {}
    void create_dns_redirect_rules() override {}
    void create_tunnel_snat_rules(
        const std::vector<std::string>&) override {}
    void create_source_egress_snat_rules(
        const std::vector<FirewallSourceEgressSnatSelector>&) override {}
    OwnedSnatState inspect_owned_snat_state() const override {
        return OwnedSnatState::healthy;
    }
    OwnedForwardUdpRejectState
    inspect_forward_udp_reject_state() const override {
        return OwnedForwardUdpRejectState::healthy;
    }
    void create_pass_rule(const FirewallRuleCriteria&) override {}
    std::unique_ptr<ListEntryVisitor> create_batch_loader(
        const std::string&) override {
        return std::make_unique<FunctionalVisitor>(
            [this](EntryType, std::string_view) { ++loaded_entries; });
    }

    void apply(FirewallApplyMode mode) override {
        record("commit", mode);
        applied_modes.push_back(mode);
        const bool refuse =
            (mode == FirewallApplyMode::RulesOnly &&
             refuse_rules_only_commit) ||
            (mode == FirewallApplyMode::PreserveSets &&
             refuse_preserve_sets_commit);
        if (refuse) {
            throw FirewallRulesOnlyError(
                "recorded commit refusal",
                refusal_is_external_repair);
        }
    }

    void cleanup() override {}
    FirewallBackend backend() const override {
        return FirewallBackend::nftables;
    }

private:
    static const char* mode_name(FirewallApplyMode mode) noexcept {
        switch (mode) {
        case FirewallApplyMode::Destructive:
            return "destructive";
        case FirewallApplyMode::PreserveSets:
            return "preserve-sets";
        case FirewallApplyMode::RulesOnly:
            return "rules-only";
        }
        return "unknown";
    }

    void record(const char* action, FirewallApplyMode mode) {
        if (call_order_ != nullptr) {
            call_order_->push_back(
                std::string{action} + ":" + mode_name(mode));
        }
    }

    std::vector<std::string>* call_order_{nullptr};
};

class BackendTransactionMetaServices final
    : public MetaUdp443ActivationBackendServices {
public:
    explicit BackendTransactionMetaServices(
        std::vector<std::string>* call_order = nullptr)
        : call_order_(call_order) {}

    std::size_t fastnat_calls{0U};
    std::size_t fail_fastnat_on_call{0U};

    bool fastnat_is_disabled_or_unavailable() override {
        record("meta:fastnat");
        ++fastnat_calls;
        return fail_fastnat_on_call == 0U ||
               fastnat_calls != fail_fastnat_on_call;
    }

    ConntrackCleanupResult probe_exact_cleanup_capability(
        bool) override {
        record("meta:capability");
        return ConntrackCleanupResult::Succeeded;
    }

    std::vector<DumpedInterface> dump_interfaces() override {
        record("meta:interfaces");
        DumpedInterface interface;
        interface.name = "br0";
        interface.ipv4_addresses = {"192.168.1.1/24"};
        return {std::move(interface)};
    }

    ConntrackFlowObservation observe_forwarded_destination_flows(
        const std::vector<std::string>&,
        const std::vector<std::string>&,
        std::uint32_t,
        const ConntrackFlowObservationOptions&,
        const std::vector<std::string>&,
        const std::vector<std::string>&,
        const std::set<std::uint32_t>&) override {
        record("meta:observation");
        return {};
    }

private:
    void record(const char* event) {
        if (call_order_ != nullptr) {
            call_order_->push_back(event);
        }
    }

    std::vector<std::string>* call_order_{nullptr};
};

Config direct_transaction_config() {
    return parse_config(R"json({
      "daemon": {"ipv6_enabled": false},
      "outbounds": [
        {"tag": "vpn", "type": "interface", "interface": "nwg0"}
      ],
      "route": {
        "rules": [
          {"dest_addr": "198.51.100.0/24", "outbound": "vpn"}
        ]
      }
    })json");
}

Config list_transaction_config() {
    return parse_config(R"json({
      "daemon": {"ipv6_enabled": false},
      "outbounds": [
        {"tag": "vpn", "type": "interface", "interface": "nwg0"}
      ],
      "lists": {
        "seam": {"ip_cidrs": ["198.51.100.0/24"]}
      },
      "route": {
        "rules": [
          {"list": ["seam"], "outbound": "vpn"}
        ]
      }
    })json");
}

Config meta_transaction_config() {
    return parse_config(R"json({
      "daemon": {
        "ipv6_enabled": false,
        "meta_udp443_policy": "messages_first"
      },
      "fwmark": {"mask": "0x00FF0000"},
      "outbounds": [
        {"tag": "vpn", "type": "interface", "interface": "nwg0"}
      ],
      "lists": {
        "companion": {
          "catalog_identity":
            "0475c85d06ea258343fdda22ee85bfd0a3e1fb2fa88751ab39ee0ffb64efedbe",
          "ip_cidrs": ["31.13.64.0/18"]
        }
      },
      "route": {
        "rules": [
          {"list": ["companion"], "outbound": "vpn"}
        ]
      }
    })json");
}

RuntimeFirewallBackendTransactionInput transaction_input(
    const std::filesystem::path& cache_path,
    Config config,
    FirewallApplyMode mode,
    std::vector<std::string> captured_lists = {}) {
    CacheManager cache{cache_path, 4096};
    cache.ensure_dir();

    RuntimeFirewallBackendTransactionInput input;
    input.operation_serial = 17U;
    input.runtime_generation = 23U;
    input.config = std::move(config);
    input.outbound_marks = {{"vpn", 0x00070000U}};
    input.list_max_file_size_bytes = cache.max_file_size();
    input.list_cache_snapshot =
        cache.capture_generation(captured_lists);
    input.requested_mode = mode;
    if (mode == FirewallApplyMode::RulesOnly) {
        input.requested_list_fingerprints = {{"seam", "same"}};
        input.previous_list_fingerprints = {{"seam", "same"}};
    }
    return input;
}

RuntimeFirewallBackendTransactionInput meta_transaction_input(
    const std::filesystem::path& cache_path,
    FirewallApplyMode mode) {
    auto input = transaction_input(
        cache_path,
        meta_transaction_config(),
        mode,
        {"companion"});
    input.requested_list_fingerprints = {{"companion", "same"}};
    input.previous_list_fingerprints = {{"companion", "same"}};

    RuleState previous_rule;
    previous_rule.rule_index = 0U;
    previous_rule.list_names = {"companion"};
    previous_rule.action_type = RuleActionType::Mark;
    previous_rule.fwmark = 0x00070000U;
    input.previous_rules = {std::move(previous_rule)};

    ListSetUsage previous_usage;
    previous_usage.has_static_entries = true;
    previous_usage.has_static_ipv4_entries = true;
    previous_usage.static_destinations = {"31.13.64.0/18"};
    input.previous_list_usage = {
        {"companion", std::move(previous_usage)}};
    input.previous_list_content_state.static_destinations["companion"] = {
        "31.13.64.0/18"};
    input.forwarded_scope_allows_unmarked_cleanup = true;
    return input;
}

} // namespace

TEST_CASE("runtime, config and rollback share the same forwarded scope") {
    Config config;
    CHECK_FALSE(config_forwarded_scope_restricted(config, {}, {}));
    config.route.emplace();
    config.route->inbound_interfaces.emplace();
    CHECK_FALSE(config_forwarded_scope_restricted(config, {}, {}));
    config.route->inbound_interfaces->emplace_back("br0");
    CHECK(config_forwarded_scope_restricted(config, {}, {}));
    config.route->inbound_interfaces.reset();
    InternalVpnServer vpn{};
    vpn.process_clients = false;
    CHECK(config_forwarded_scope_restricted(config, {vpn}, {}));
    vpn.process_clients = true;
    CHECK_FALSE(config_forwarded_scope_restricted(config, {vpn}, {}));
}

TEST_CASE("rule reuse rejects unpinned sources and changes to a remote list") {
    struct LocalTransport final : HttpTransport {
        std::string body = "first.example\n";
        HttpTransportResponse perform(const HttpTransportRequest&) override {
            HttpTransportResponse response;
            response.status_code = 200;
            response.body = body;
            return response;
        }
    };
    BackendTransactionTempDirectory temp;
    auto transport = std::make_shared<LocalTransport>();
    CacheManager cache(temp.path(), kDefaultMaxFileSizeBytes, transport);
    cache.ensure_dir();
    const std::string url = "https://example.test/addresses.txt";
    REQUIRE(cache.download("seam", url).updated());
    RuntimeResolverGenerationInput desired;
    desired.config = list_transaction_config();
    desired.config.dns = nlohmann::json::parse(R"({
        "servers":[{"tag":"primary","address":"192.0.2.53"}],
        "fallback":["primary"],"system_resolver":{"address":"127.0.0.1"}
    })").get<DnsConfig>();
    auto& list = desired.config.lists->at("seam");
    list.ip_cidrs.reset();
    list.url = url;
    desired.list_max_file_size_bytes = cache.max_file_size();
    desired.list_cache_snapshot = cache.capture_generation({"seam"});
    desired.generation = 1;
    auto live = build_runtime_resolver_generation_snapshot(desired);
    ++desired.generation;
    desired.config.route->rules->front().dest_port = "8443";
    desired.list_cache_snapshot = cache.capture_generation({"seam"});
    REQUIRE(reuse_rule_edit_generation(live, desired));
    SUBCASE("changed pinned body") {
        transport->body = "second.example\n";
        REQUIRE(cache.download("seam", url).updated());
        desired.list_cache_snapshot = cache.capture_generation({"seam"});
    }
    SUBCASE("incomplete snapshots") {
        live.list_cache_snapshot = desired.list_cache_snapshot = cache.capture_generation({});
    }
    SUBCASE("body belongs to an old URL in both snapshots") {
        list.url = "https://example.test/replacement.txt";
        live.config.lists->at("seam") = list;
    }
    SUBCASE("identical paths are not proof of file content") {
        list.url.reset();
        list.file = "/tmp/local.txt";
        live.config.lists->at("seam") = list;
    }
    SUBCASE("inline list edit") {
        list.domains = std::vector<std::string>{"added.example"};
    }
    CHECK_FALSE(reuse_rule_edit_generation(live, desired));
}

TEST_CASE("direct rule reuse is limited to one existing list and one exit switch") {
    const auto base = parse_config(R"json({
        "outbounds": [
          {"tag":"vpn","type":"interface","interface":"nwg0"},
          {"tag":"wan","type":"table","table":254}
        ],
        "lists": {
          "apple":{"domains":["one.example"]},
          "other":{"domains":["two.example"]}
        },
        "route":{"rules":[
          {"id":"first","list":["apple"],"outbound":"vpn"},
          {"id":"second","list":["other"],"outbound":"wan"}
        ]}
    })json");
    auto next = base;
    auto& first = next.route->rules->front();
    first.outbound = "wan";
    REQUIRE(rule_edit::single_list_switch(base, next));
    CHECK(rule_edit::single_list_switch(next, base));
    SUBCASE("no change") { first.outbound = "vpn"; }
    SUBCASE("another rule moved") { next.route->rules->back().outbound = "vpn"; }
    SUBCASE("port also changed") { first.dest_port = "443"; }
    SUBCASE("new exit") { first.outbound = "unknown"; }
    SUBCASE("changed exit definition") { next.outbounds->back().table = 123; }
    SUBCASE("different rule identity") { first.id = "replacement"; }
    SUBCASE("disabled rule") { first.enabled = false; }
    SUBCASE("two lists") { first.list->push_back("other"); }
    CHECK_FALSE(rule_edit::single_list_switch(base, next));
}

TEST_CASE("shared list loads once without losing later rule selectors") {
    BackendTransactionTempDirectory temp;
    auto config = list_transaction_config();
    const auto base = config.route->rules->front();
    auto input = transaction_input(temp.path() / "cache", std::move(config),
        FirewallApplyMode::PreserveSets, {"seam"});
    BackendTransactionFirewall single, shared;
    BackendTransactionMetaServices meta;
    const auto first = execute_runtime_firewall_backend_transaction(input, single, meta);
    REQUIRE(first.committed());
    REQUIRE(single.loaded_entries > 0);
    input.config.route->rules->push_back(base);
    const auto second = execute_runtime_firewall_backend_transaction(input, shared, meta);
    REQUIRE(second.committed());
    CHECK(shared.loaded_entries == single.loaded_entries);
    const auto& rules = second.committed_firewall->rule_states;
    REQUIRE(rules.size() == 2);
    CHECK_FALSE(rules[0].set_names.empty());
    CHECK(rules[0].set_names == rules[1].set_names);
    CHECK(first.committed_firewall->list_content_state.static_destinations ==
          second.committed_firewall->list_content_state.static_destinations);
}

TEST_CASE("port edit reuses a complete DNS and firewall plan for ten thousand addresses") {
    BackendTransactionTempDirectory temp;
    auto config = list_transaction_config();
    bool switch_exit = false;
    bool staged = true;
    bool batch = false;
    SUBCASE("staged port") {}
    SUBCASE("batch exits without a draft") { batch = switch_exit = true; staged = false; }
    SUBCASE("one list exit via panel") { switch_exit = true; }
    SUBCASE("one list exit without a draft") { switch_exit = true; staged = false; }
    if (switch_exit) {
        config.route->rules->front().id = "catalog_seam";
        if (batch) {
            RouteRule other = config.route->rules->front();
            other.id = "another";
            other.dest_port = "8443";
            config.route->rules->push_back(std::move(other));
        }
        Outbound wan;
        wan.type = OutboundType::TABLE;
        wan.table = 254;
        wan.tag = "wan";
        config.outbounds->push_back(wan);
    }
    config.dns = nlohmann::json::parse(R"({
        "servers":[{"tag":"primary","address":"192.0.2.53"}],
        "fallback":["primary"],"system_resolver":{"address":"127.0.0.1"}
    })").get<DnsConfig>();
    auto& ips = *config.lists->at("seam").ip_cidrs;
    ips.clear();
    for (unsigned i = 0; i < 10000; ++i) {
        ips.emplace_back("198.18." + std::to_string(i / 256) + "." +
                         std::to_string(i % 256));
    }
    auto input = transaction_input(temp.path() / "cache", std::move(config),
        FirewallApplyMode::PreserveSets, {"seam"});
    input.list_max_file_size_bytes = 1024U * 1024U;
    if (switch_exit) input.outbound_marks["wan"] = 0x00080000U;
    RuntimeResolverGenerationInput desired;
    desired.config = input.config;
    desired.generation = input.runtime_generation;
    desired.list_cache_snapshot = input.list_cache_snapshot;
    desired.list_max_file_size_bytes = input.list_max_file_size_bytes;
    const auto live = build_runtime_resolver_generation_snapshot(desired);
    BackendTransactionFirewall firewall;
    BackendTransactionMetaServices meta;
    const auto initial = execute_runtime_firewall_backend_transaction(input, firewall, meta);
    REQUIRE(initial.committed());
    REQUIRE(firewall.loaded_entries > 0);

    ++desired.generation;
    if (switch_exit) {
        desired.config.route->rules->front().outbound = "wan";
        if (batch) desired.config.route->rules->back().outbound = "wan";
    } else {
        desired.config.route->rules->front().dest_port = "8443";
        CHECK_FALSE(reuse_rule_edit_generation(live, desired, false));
    }
    input.config = desired.config;
    input.runtime_generation = desired.generation;
    input.previous_rules = initial.committed_firewall->rule_states;
    input.previous_list_usage = initial.committed_firewall->list_usage;
    input.previous_list_content_state = initial.committed_firewall->list_content_state;
    input.previous_list_fingerprints = input.requested_list_fingerprints =
        input.list_cache_snapshot->fingerprints();
    REQUIRE_FALSE(input.previous_list_fingerprints.empty());

    auto full = ApplyTimings::create();
    auto reuse = ApplyTimings::create();
    REQUIRE(full);
    REQUIRE(reuse);
    const ApplyTimingScope full_scope(full);
    ApplyTimer full_plan(ApplyStage::dns_plan);
    const auto fresh = build_runtime_resolver_generation_snapshot(desired);
    full_plan.finish();
    const auto reference = execute_runtime_firewall_backend_transaction(input, firewall, meta);
    REQUIRE(reference.committed());
    const auto before = firewall.loaded_entries;

    const ApplyTimingScope reuse_scope(reuse);
    ApplyTimer reuse_plan(ApplyStage::dns_plan);
    const auto next = reuse_rule_edit_generation(live, desired, staged);
    reuse_plan.finish();
    REQUIRE(next);
    CHECK(next->expected_hash == fresh.expected_hash);
    input.requested_mode = FirewallApplyMode::RulesOnly;
    const auto result = execute_runtime_firewall_backend_transaction(input, firewall, meta);
    REQUIRE(result.committed());
    if (std::getenv("KEEN_PBR_TEST_REPORT_TIMINGS")) {
        MESSAGE("full=", full->server_timing(), " reuse=", reuse->server_timing());
    }
    CAPTURE(full->server_timing());
    CAPTURE(reuse->server_timing());
    CHECK(result.committed_firewall->mode == FirewallApplyMode::RulesOnly);
    CHECK_FALSE(result.rules_only_fallback);
    CHECK(firewall.loaded_entries == before);
    CHECK_FALSE(result.meta_activation_plan.has_value());
    CHECK(meta.fastnat_calls == 0U);
    const auto expected_count = batch ? 2U : 1U;
    REQUIRE(result.committed_firewall->rule_states.size() == expected_count);
    REQUIRE(reference.committed_firewall->rule_states.size() == expected_count);
    for (std::size_t i = 0; i < expected_count; ++i) {
        const auto mark = result.committed_firewall->rule_states[i].fwmark;
        CHECK(mark == reference.committed_firewall->rule_states[i].fwmark);
        if (switch_exit) CHECK(mark == 0x00080000U);
    }
    CHECK(result.committed_firewall->list_content_state.static_destinations ==
          reference.committed_firewall->list_content_state.static_destinations);
    CHECK(reuse->server_timing().find("firewall_reuse;dur=") != std::string::npos);
    CHECK(reuse->server_timing().find("firewall_stage") == std::string::npos);
}

TEST_CASE("Apple switch with active file-backed probe list: reuse only unchanged bytes") {
    BackendTransactionTempDirectory temp;
    const auto path = temp.path() / "found-by-probe.lst";
    std::ofstream(path).close();
    auto config = parse_config(R"json({
        "outbounds": [
          {"tag":"vpn","type":"interface","interface":"nwg0"},
          {"tag":"wan","type":"table","table":254}
        ],
        "lists": {
          "apple":{"domains":["apple.example"],"ip_cidrs":["192.0.2.1"]},
          "learned":{"domains":["previous.example"]}
        },
        "route":{"rules":[
          {"id":"catalog_apple","list":["apple"],"outbound":"vpn"},
          {"id":"probe","list":["learned"],"outbound":"vpn"}
        ]},
        "dns":{"servers":[{"tag":"primary","address":"192.0.2.53"}],
               "fallback":["primary"],"system_resolver":{"address":"127.0.0.1"}}
    })json");
    config.lists->at("learned").file = path.string();
    auto input = transaction_input(temp.path() / "cache", config, FirewallApplyMode::PreserveSets);
    CacheManager cache(temp.path() / "cache", input.list_max_file_size_bytes);
    const auto capture = [&] {
        return cache.capture_generation({"apple","learned"}, &*input.config.lists);
    };
    input.outbound_marks["wan"] = 0x00080000U;
    input.list_cache_snapshot = capture();
    RuntimeResolverGenerationInput desired;
    desired.config = config;
    desired.generation = input.runtime_generation;
    desired.list_cache_snapshot = input.list_cache_snapshot;
    desired.list_max_file_size_bytes = input.list_max_file_size_bytes;
    const auto live = build_runtime_resolver_generation_snapshot(desired);
    BackendTransactionFirewall fw;
    BackendTransactionMetaServices meta;
    const auto initial = execute_runtime_firewall_backend_transaction(input, fw, meta);
    REQUIRE(initial.committed());
    input.previous_rules = initial.committed_firewall->rule_states;
    input.previous_list_usage = initial.committed_firewall->list_usage;
    input.previous_list_content_state = initial.committed_firewall->list_content_state;
    input.previous_list_fingerprints = input.list_cache_snapshot->fingerprints();

    input.config.route->rules->front().outbound = "wan";
    desired.config = input.config;
    ++desired.generation;
    input.runtime_generation = desired.generation;
    desired.list_cache_snapshot = input.list_cache_snapshot = capture();
    input.requested_list_fingerprints = input.list_cache_snapshot->fingerprints();
    const auto reused = reuse_rule_edit_generation(live, desired, false);
    REQUIRE(reused);
    const auto full = build_runtime_resolver_generation_snapshot(desired);
    CHECK(reused->expected_hash == full.expected_hash);
    const auto reference = execute_runtime_firewall_backend_transaction(input, fw, meta);
    REQUIRE(reference.committed());
    auto before = fw.loaded_entries;
    input.requested_mode = FirewallApplyMode::RulesOnly;
    bool drift = false;
    const auto change = [&]() { std::ofstream(path) << "new.example\n"; };
    SUBCASE("no other change") {}
    SUBCASE("changed after DNS planning") {
        change();
        drift = true;
    }
    SUBCASE("changed during staging") {
        fw.on_rules_only = change;
        drift = true;
    }
    SUBCASE("atomic replacement by the probe during staging") {
        fw.on_rules_only = [&]() {
            const auto temp_list = temp.path() / "probe-next.lst";
            std::ofstream(temp_list) << "new.example\n";
            std::filesystem::rename(temp_list, path);
        };
        drift = true;
    }
    SUBCASE("uncaptured local list cannot authorize reuse") {
        desired.list_cache_snapshot = cache.capture_generation({"apple","learned"});
        CHECK_FALSE(reuse_rule_edit_generation(live, desired, false));
        return;
    }
    SUBCASE("symlink is not a trusted file snapshot") {
        const auto target = temp.path() / "target.lst";
        std::filesystem::rename(path, target);
        std::filesystem::create_symlink(target, path);
        CHECK_FALSE(capture()->local_files_current());
        CHECK_FALSE(reuse_rule_edit_generation(live, desired, false));
        return;
    }
    SUBCASE("removed file") {
        std::filesystem::remove(path);
        CHECK_FALSE(reuse_rule_edit_generation(live, desired, false));
        CHECK_FALSE(capture()->local_files_current());
        return;
    }
    SUBCASE("new bytes of same length") {
        change();
        desired.list_cache_snapshot = capture();
        std::ofstream(path) << "alt.example\n";
        CHECK(desired.list_cache_snapshot->fingerprints() != capture()->fingerprints());
        return;
    }
    const auto result = execute_runtime_firewall_backend_transaction(input, fw, meta);
    REQUIRE(result.committed());
    if (drift) {
        CHECK_FALSE(reuse_rule_edit_generation(live, desired, false));
        CHECK_FALSE(result.rules_only_fallback);
        CHECK(result.committed_firewall->mode == FirewallApplyMode::PreserveSets);
        CHECK(fw.loaded_entries > before);
    } else {
        CHECK(result.committed_firewall->mode == FirewallApplyMode::RulesOnly);
        CHECK(fw.loaded_entries == before);
        REQUIRE(result.committed_firewall->rule_states.size() == 2);
        REQUIRE(reference.committed_firewall->rule_states.size() == 2);
        for (std::size_t i = 0; i < 2; ++i) {
            CHECK(result.committed_firewall->rule_states[i].fwmark ==
                  reference.committed_firewall->rule_states[i].fwmark);
        }
        CHECK(result.committed_firewall->rule_states[0].fwmark == 0x00080000U);
        CHECK(result.committed_firewall->rule_states[1].fwmark == 0x00070000U);
    }
}

TEST_CASE("backend transaction runs Meta preflight before initial commit") {
    BackendTransactionTempDirectory temp;
    auto input = meta_transaction_input(
        temp.path() / "cache",
        FirewallApplyMode::PreserveSets);
    std::vector<std::string> call_order;
    BackendTransactionFirewall firewall{&call_order};
    BackendTransactionMetaServices meta_services{&call_order};

    const auto result = execute_runtime_firewall_backend_transaction(
        input, firewall, meta_services);

    CHECK(result.committed());
    CHECK(result.commit_entered);
    CHECK(result.commit_returned);
    REQUIRE(result.meta_activation_plan.has_value());
    CHECK(result.meta_activation_plan->expected_fwmark == 0x00070000U);
    CHECK(call_order == std::vector<std::string>{
        "stage:preserve-sets",
        "meta:fastnat",
        "meta:capability",
        "meta:interfaces",
        "meta:observation",
        "commit:preserve-sets",
    });
}

TEST_CASE("initial Meta preflight failure never enters commit") {
    BackendTransactionTempDirectory temp;
    auto input = meta_transaction_input(
        temp.path() / "cache",
        FirewallApplyMode::PreserveSets);
    std::vector<std::string> call_order;
    BackendTransactionFirewall firewall{&call_order};
    BackendTransactionMetaServices meta_services{&call_order};
    meta_services.fail_fastnat_on_call = 1U;

    const auto result = execute_runtime_firewall_backend_transaction(
        input, firewall, meta_services);

    CHECK_FALSE(result.committed());
    CHECK_FALSE(result.commit_entered);
    CHECK_FALSE(result.commit_returned);
    CHECK_FALSE(result.meta_activation_plan.has_value());
    CHECK_FALSE(result.rules_only_fallback.has_value());
    REQUIRE(result.failure.has_value());
    CHECK(result.failure->phase ==
          RuntimeFirewallBackendTransactionPhase::initial_meta_preflight);
    CHECK(result.failure->kind ==
          RuntimeFirewallBackendFailureKind::meta_preflight);
    CHECK(call_order == std::vector<std::string>{
        "stage:preserve-sets",
        "meta:fastnat",
    });
    CHECK(firewall.applied_modes.empty());
}

TEST_CASE("RulesOnly commit fallback repeats Meta preflight before commit") {
    BackendTransactionTempDirectory temp;
    auto input = meta_transaction_input(
        temp.path() / "cache",
        FirewallApplyMode::RulesOnly);
    std::vector<std::string> call_order;
    BackendTransactionFirewall firewall{&call_order};
    BackendTransactionMetaServices meta_services{&call_order};
    firewall.refuse_rules_only_commit = true;

    const auto result = execute_runtime_firewall_backend_transaction(
        input, firewall, meta_services);

    INFO((result.failure ? result.failure->message : "no transaction failure"));
    CHECK(result.committed());
    CHECK(result.commit_entered);
    CHECK(result.commit_returned);
    REQUIRE(result.rules_only_fallback.has_value());
    REQUIRE(result.meta_activation_plan.has_value());
    CHECK(result.meta_activation_plan->expected_fwmark == 0x00070000U);
    CHECK(meta_services.fastnat_calls == 2U);
    CHECK(call_order == std::vector<std::string>{
        "stage:rules-only",
        "meta:fastnat",
        "meta:capability",
        "meta:interfaces",
        "meta:observation",
        "commit:rules-only",
        "stage:preserve-sets",
        "meta:fastnat",
        "meta:capability",
        "meta:interfaces",
        "meta:observation",
        "commit:preserve-sets",
    });
}

TEST_CASE("RulesOnly stage fallback runs Meta preflight before commit") {
    BackendTransactionTempDirectory temp;
    auto input = meta_transaction_input(
        temp.path() / "cache",
        FirewallApplyMode::RulesOnly);
    std::vector<std::string> call_order;
    BackendTransactionFirewall firewall{&call_order};
    BackendTransactionMetaServices meta_services{&call_order};
    firewall.refuse_rules_only_stage = true;

    const auto result = execute_runtime_firewall_backend_transaction(
        input, firewall, meta_services);

    INFO((result.failure ? result.failure->message : "no transaction failure"));
    CHECK(result.committed());
    CHECK(result.commit_entered);
    CHECK(result.commit_returned);
    REQUIRE(result.rules_only_fallback.has_value());
    CHECK(result.rules_only_fallback->refused_phase ==
          RuntimeFirewallBackendTransactionPhase::initial_stage);
    REQUIRE(result.meta_activation_plan.has_value());
    CHECK(meta_services.fastnat_calls == 1U);
    CHECK(call_order == std::vector<std::string>{
        "stage:rules-only",
        "stage:preserve-sets",
        "meta:fastnat",
        "meta:capability",
        "meta:interfaces",
        "meta:observation",
        "commit:preserve-sets",
    });
}

TEST_CASE("fallback Meta failure does not enter fallback commit") {
    BackendTransactionTempDirectory temp;
    auto input = meta_transaction_input(
        temp.path() / "cache",
        FirewallApplyMode::RulesOnly);
    std::vector<std::string> call_order;
    BackendTransactionFirewall firewall{&call_order};
    BackendTransactionMetaServices meta_services{&call_order};
    firewall.refuse_rules_only_commit = true;
    meta_services.fail_fastnat_on_call = 2U;

    const auto result = execute_runtime_firewall_backend_transaction(
        input, firewall, meta_services);

    INFO((result.failure ? result.failure->message : "no transaction failure"));
    CHECK_FALSE(result.committed());
    CHECK(result.commit_entered);
    CHECK_FALSE(result.commit_returned);
    CHECK_FALSE(result.meta_activation_plan.has_value());
    REQUIRE(result.rules_only_fallback.has_value());
    REQUIRE(result.failure.has_value());
    CHECK(result.failure->phase ==
          RuntimeFirewallBackendTransactionPhase::fallback_meta_preflight);
    CHECK(result.failure->kind ==
          RuntimeFirewallBackendFailureKind::meta_preflight);
    CHECK(firewall.applied_modes ==
          std::vector<FirewallApplyMode>{FirewallApplyMode::RulesOnly});
    CHECK(call_order == std::vector<std::string>{
        "stage:rules-only",
        "meta:fastnat",
        "meta:capability",
        "meta:interfaces",
        "meta:observation",
        "commit:rules-only",
        "stage:preserve-sets",
        "meta:fastnat",
    });
}

TEST_CASE("backend transaction returns one owned committed value") {
    auto timings = ApplyTimings::create();
    REQUIRE(timings);
    const ApplyTimingScope scope(timings);
    BackendTransactionTempDirectory temp;
    auto input = transaction_input(
        temp.path() / "cache",
        direct_transaction_config(),
        FirewallApplyMode::PreserveSets);
    BackendTransactionFirewall firewall;
    BackendTransactionMetaServices meta_services;

    const auto result =
        execute_runtime_firewall_backend_transaction(
            input, firewall, meta_services);

    CHECK(result.committed());
    CHECK(timings->server_timing().find("firewall_stage;dur=") == 0);
    CHECK(timings->server_timing().find(", firewall_commit;dur=") != std::string::npos);
    CHECK(result.operation_serial == 17U);
    CHECK(result.runtime_generation == 23U);
    CHECK(result.commit_entered);
    CHECK(result.commit_returned);
    CHECK_FALSE(result.failure.has_value());
    CHECK_FALSE(result.rules_only_fallback.has_value());
    REQUIRE(result.committed_firewall.has_value());
    CHECK(result.committed_firewall->mode ==
          FirewallApplyMode::PreserveSets);
    CHECK(firewall.prepared_modes ==
          std::vector<FirewallApplyMode>{FirewallApplyMode::PreserveSets});
    CHECK(firewall.applied_modes ==
          std::vector<FirewallApplyMode>{FirewallApplyMode::PreserveSets});
}

TEST_CASE("backend transaction repairs one RulesOnly staging refusal") {
    BackendTransactionTempDirectory temp;
    auto input = transaction_input(
        temp.path() / "cache",
        list_transaction_config(),
        FirewallApplyMode::RulesOnly,
        {"seam"});
    BackendTransactionFirewall firewall;
    BackendTransactionMetaServices meta_services;

    const auto result =
        execute_runtime_firewall_backend_transaction(
            input, firewall, meta_services);

    CHECK(result.committed());
    REQUIRE(result.rules_only_fallback.has_value());
    CHECK(result.rules_only_fallback->refused_phase ==
          RuntimeFirewallBackendTransactionPhase::initial_stage);
    REQUIRE(result.committed_firewall.has_value());
    CHECK(result.committed_firewall->mode ==
          FirewallApplyMode::PreserveSets);
    CHECK(firewall.prepared_modes ==
          std::vector<FirewallApplyMode>{
              FirewallApplyMode::RulesOnly,
              FirewallApplyMode::PreserveSets});
    CHECK(firewall.applied_modes ==
          std::vector<FirewallApplyMode>{FirewallApplyMode::PreserveSets});
}

TEST_CASE("backend transaction streams a changed pinned list generation") {
    BackendTransactionTempDirectory temp;
    auto input = transaction_input(
        temp.path() / "cache",
        list_transaction_config(),
        FirewallApplyMode::RulesOnly,
        {"seam"});
    input.requested_list_fingerprints = {{"seam", "new"}};
    input.previous_list_fingerprints = {{"seam", "old"}};
    BackendTransactionFirewall firewall;
    BackendTransactionMetaServices meta_services;

    const auto result =
        execute_runtime_firewall_backend_transaction(
            input, firewall, meta_services);

    CHECK(result.committed());
    CHECK_FALSE(result.rules_only_fallback.has_value());
    REQUIRE(result.committed_firewall.has_value());
    CHECK(result.committed_firewall->mode ==
          FirewallApplyMode::PreserveSets);
    CHECK(firewall.prepared_modes ==
          std::vector<FirewallApplyMode>{FirewallApplyMode::PreserveSets});
}

TEST_CASE("backend transaction repairs one RulesOnly commit refusal") {
    BackendTransactionTempDirectory temp;
    auto input = transaction_input(
        temp.path() / "cache",
        direct_transaction_config(),
        FirewallApplyMode::RulesOnly);
    BackendTransactionFirewall firewall;
    BackendTransactionMetaServices meta_services;
    firewall.refuse_rules_only_commit = true;
    firewall.refusal_is_external_repair = true;

    const auto result =
        execute_runtime_firewall_backend_transaction(
            input, firewall, meta_services);

    CHECK(result.committed());
    REQUIRE(result.rules_only_fallback.has_value());
    CHECK(result.rules_only_fallback->refused_phase ==
          RuntimeFirewallBackendTransactionPhase::initial_commit);
    CHECK(result.rules_only_fallback->external_repair);
    REQUIRE(result.committed_firewall.has_value());
    CHECK(result.committed_firewall->mode ==
          FirewallApplyMode::PreserveSets);
    CHECK(firewall.applied_modes ==
          std::vector<FirewallApplyMode>{
              FirewallApplyMode::RulesOnly,
              FirewallApplyMode::PreserveSets});
}

TEST_CASE("backend transaction never retries a failed fallback commit") {
    BackendTransactionTempDirectory temp;
    auto input = transaction_input(
        temp.path() / "cache",
        direct_transaction_config(),
        FirewallApplyMode::RulesOnly);
    BackendTransactionFirewall firewall;
    BackendTransactionMetaServices meta_services;
    firewall.refuse_rules_only_commit = true;
    firewall.refuse_preserve_sets_commit = true;

    const auto result =
        execute_runtime_firewall_backend_transaction(
            input, firewall, meta_services);

    CHECK_FALSE(result.committed());
    REQUIRE(result.rules_only_fallback.has_value());
    REQUIRE(result.failure.has_value());
    CHECK(result.failure->phase ==
          RuntimeFirewallBackendTransactionPhase::fallback_commit);
    CHECK(result.failure->kind ==
          RuntimeFirewallBackendFailureKind::rules_only_refusal);
    CHECK(result.commit_entered);
    CHECK_FALSE(result.commit_returned);
    CHECK(firewall.applied_modes ==
          std::vector<FirewallApplyMode>{
              FirewallApplyMode::RulesOnly,
              FirewallApplyMode::PreserveSets});
}

TEST_CASE("backend transaction reports the exact stage failure phase") {
    auto timings = ApplyTimings::create();
    REQUIRE(timings);
    const ApplyTimingScope scope(timings);
    BackendTransactionTempDirectory temp;
    auto input = transaction_input(
        temp.path() / "cache",
        direct_transaction_config(),
        FirewallApplyMode::PreserveSets);
    BackendTransactionFirewall firewall;
    BackendTransactionMetaServices meta_services;
    firewall.transient_stage_mode = FirewallApplyMode::PreserveSets;

    const auto result =
        execute_runtime_firewall_backend_transaction(
            input, firewall, meta_services);

    CHECK_FALSE(result.committed());
    CHECK(timings->server_timing().find("firewall_stage;dur=") == 0);
    CHECK(timings->server_timing().find("firewall_commit") == std::string::npos);
    CHECK_FALSE(result.committed_firewall.has_value());
    REQUIRE(result.failure.has_value());
    CHECK(result.failure->phase ==
          RuntimeFirewallBackendTransactionPhase::initial_stage);
    CHECK(result.failure->kind ==
          RuntimeFirewallBackendFailureKind::transient_firewall);
    CHECK_FALSE(result.commit_entered);
    CHECK_FALSE(result.commit_returned);
    CHECK(firewall.applied_modes.empty());
}
