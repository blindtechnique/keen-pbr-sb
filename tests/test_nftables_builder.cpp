#include <doctest/doctest.h>

#include "../src/config/config.hpp"
#include "../src/config/routing_state.hpp"
#include "../src/firewall/nft_batch_pipe.hpp"
#include "../src/firewall/nftables.hpp"
#include "../src/firewall/interception_scope.hpp"

#include <nlohmann/json.hpp>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

// NftablesBuilderTest must be in the same namespace as the friend declaration
// (keen_pbr3::NftablesBuilderTest matches the friend class NftablesBuilderTest
// declared inside namespace keen_pbr3).
namespace keen_pbr3 {

namespace {

L4Proto parse_test_proto(const std::string& proto) {
  if (proto.empty()) return L4Proto::Any;
  if (proto == "tcp") return L4Proto::Tcp;
  if (proto == "udp") return L4Proto::Udp;
  if (proto == "tcp/udp") return L4Proto::TcpUdp;
  throw std::invalid_argument("unexpected proto in test: " + proto);
}

} // namespace

// Friend class with test access to NftablesFirewall private methods.
// Helper methods take plain parameters and build the private structs
// internally, because friend access applies inside member function bodies, not
// at class scope.
class NftablesBuilderTest {
public:
  static nlohmann::json build_interception_document(bool enabled, bool previous) {
    NftablesFirewall fw;
    fw.set_ipv6_enabled(false);
    FirewallGlobalPrefilter scope;
    scope.inbound_interfaces = {"br0"};
    fw.set_interception_hooks({enabled, enabled, {"br0"}, interception_client_scope(scope, {}, false)});
    NftablesFirewall::LiveTableState live;
    live.table_exists = true;
    live.intercept_dns_chain_exists = previous;
    live.intercept_l7_chain_exists = previous;
    return fw.build_apply_document(live, false, false, false);
  }
  // set helpers
  static nlohmann::json build_table_json() {
    return NftablesFirewall::build_table_json();
  }

  static nlohmann::json build_set_json(const std::string &name,
                                       const std::string &type,
                                       uint32_t timeout,
                                       bool source_udp_peer = false) {
    NftablesFirewall::PendingSet ps;
    ps.name = name;
    ps.type = type;
    ps.timeout = timeout;
    ps.source_udp_peer = source_udp_peer;
    return NftablesFirewall::build_set_json(ps);
  }

  static nlohmann::json build_udp_peer_update_document(
      const std::string &name, const std::string &source,
      std::uint16_t destination_port,
      const std::string &destination, bool already_present) {
    return NftablesFirewall::build_udp_peer_update_document(
        name, source, destination_port, destination, already_present);
  }

  static bool udp_peer_classifier_document_matches(
      const nlohmann::json& document,
      const std::string& set_name,
      int family,
      uint32_t timeout,
      const nlohmann::json& expected_expr) {
    return NftablesFirewall::udp_peer_classifier_document_matches(
        document.dump(),
        set_name,
        NftablesFirewall::PublishedUdpPeerClassifier{
            family, timeout, expected_expr});
  }

  static nlohmann::json build_chain_json() {
    return NftablesFirewall::build_chain_json();
  }

  static nlohmann::json build_delete_chain_json() {
    return NftablesFirewall::build_delete_chain_json();
  }

  static nlohmann::json build_forward_udp_reject_chain_json() {
    return NftablesFirewall::build_forward_udp_reject_chain_json();
  }

  static nlohmann::json build_forward_udp_reject_rule_json(
      int family, uint32_t expected_fwmark, uint32_t fwmark_mask,
      const std::string& dst_set_name, std::uint16_t destination_port) {
    return NftablesFirewall::build_forward_udp_reject_rule_json(
        NftablesFirewall::PendingForwardUdpReject{
            family, expected_fwmark, fwmark_mask, dst_set_name,
            destination_port});
  }

  static OwnedForwardUdpRejectState parse_forward_udp_reject_state(
      const nlohmann::json& document, bool expected) {
    std::vector<NftablesFirewall::PendingForwardUdpReject> rules;
    if (expected) {
      rules.push_back(NftablesFirewall::PendingForwardUdpReject{
          AF_INET, 0x00030000U, 0x00FF0000U,
          "kpbr4s_meta_whatsapp_ip", 443U});
    }
    return NftablesFirewall::parse_forward_udp_reject_state(
        document.dump(), rules);
  }

  static OwnedForwardUdpRejectState classify_forward_udp_reject_inspection(
      const std::string& output, int exit_code, bool timed_out,
      bool truncated, bool expected) {
    std::vector<NftablesFirewall::PendingForwardUdpReject> rules;
    if (expected) {
      rules.push_back(NftablesFirewall::PendingForwardUdpReject{
          AF_INET, 0x00030000U, 0x00FF0000U,
          "kpbr4s_meta_whatsapp_ip", 443U});
    }
    return NftablesFirewall::classify_forward_udp_reject_inspection(
        output, exit_code, timed_out, truncated, rules);
  }

  static nlohmann::json build_forward_udp_reject_document(
      bool queue_rule, bool live_forward_chain, int family = AF_INET,
      const std::string& dst_set_name = "kpbr4s_meta_whatsapp_ip",
      uint32_t expected_fwmark = 0x00030000U,
      uint32_t fwmark_mask = 0x00FF0000U,
      std::uint16_t destination_port = 443U) {
    NftablesFirewall fw;
    fw.pending_sets_.push_back(NftablesFirewall::PendingSet{
        dst_set_name,
        family == AF_INET6 ? "ipv6_addr" : "ipv4_addr",
        0U});
    fw.created_sets_[dst_set_name] = family;
    fw.set_fwmark_mask(fwmark_mask);
    if (queue_rule) {
      fw.create_forward_udp_reject_rule(
          expected_fwmark, dst_set_name, destination_port);
    }

    NftablesFirewall::LiveTableState live;
    live.table_exists = true;
    live.chain_exists = true;
    live.output_chain_exists = true;
    live.forward_udp_reject_chain_exists = live_forward_chain;
    live.set_names.insert(dst_set_name);
    live.set_schemas[dst_set_name] =
        std::string(family == AF_INET6 ? "ipv6_addr" : "ipv4_addr") +
        ":0";
    return fw.build_apply_document(
        live,
        /*emit_full_table=*/false,
        /*destructive_apply=*/false,
        /*clear_dynamic_sets=*/false,
        NftablesFirewall::MarkMergeMode::LegacyConstant);
  }

  static nlohmann::json build_forward_udp_reject_disable_after_prepare() {
    NftablesFirewall fw;
    constexpr const char* set_name = "kpbr4s_meta_whatsapp_ip";
    fw.pending_sets_.push_back(NftablesFirewall::PendingSet{
        set_name, "ipv4_addr", 0U});
    fw.created_sets_[set_name] = AF_INET;
    fw.set_fwmark_mask(0x00FF0000U);
    fw.create_forward_udp_reject_rule(0x00030000U, set_name, 443U);
    fw.prepare_apply(FirewallApplyMode::PreserveSets);

    NftablesFirewall::LiveTableState live;
    live.table_exists = true;
    live.chain_exists = true;
    live.output_chain_exists = true;
    live.forward_udp_reject_chain_exists = true;
    live.set_names.insert(set_name);
    live.set_schemas[set_name] = "ipv4_addr:0";
    return fw.build_apply_document(
        live,
        /*emit_full_table=*/false,
        /*destructive_apply=*/false,
        /*clear_dynamic_sets=*/false,
        NftablesFirewall::MarkMergeMode::LegacyConstant);
  }

  static void validate_forward_udp_reject_request(
      int family, uint32_t expected_fwmark, uint32_t fwmark_mask,
      const std::string& declared_set_name,
      const std::string& requested_set_name,
      std::uint16_t destination_port) {
    NftablesFirewall fw;
    fw.created_sets_[declared_set_name] = family;
    fw.set_fwmark_mask(fwmark_mask);
    fw.create_forward_udp_reject_rule(
        expected_fwmark, requested_set_name, destination_port);
  }

  static nlohmann::json build_refresh_document(bool destructive_apply,
                                                bool clear_dynamic_sets) {
    NftablesFirewall fw;
    fw.pending_sets_.push_back(
        NftablesFirewall::PendingSet{"kpbr4_static", "ipv4_addr", 0});
    fw.pending_sets_.push_back(
        NftablesFirewall::PendingSet{"kpbr4d_dynamic", "ipv4_addr", 300});
    fw.pending_elements_["kpbr4_static"] =
        nlohmann::json::array({"203.0.113.10"});

    NftablesFirewall::LiveTableState live;
    live.table_exists = true;
    live.chain_exists = true;
    live.output_chain_exists = true;
    live.set_names = {
        "kpbr4_static",
        "kpbr4d_dynamic",
        "kpbr4s_orphan",
        "kpbr4d_orphan",
    };
    live.set_schemas["kpbr4_static"] = "ipv4_addr:0";
    live.set_schemas["kpbr4d_dynamic"] = "ipv4_addr:300";
    return fw.build_apply_document(
        live, /*emit_full_table=*/false,
        destructive_apply, clear_dynamic_sets);
  }

  // The refresh document under RulesOnly, with the same live table as
  // build_refresh_document: the rules flip, the sets must stay untouched.
  static nlohmann::json build_rules_only_refresh_document(
      nlohmann::json snapshot = nullptr, bool add_rules = false, bool nat = false) {
    NftablesFirewall fw;
    fw.pending_sets_.push_back(
        NftablesFirewall::PendingSet{"kpbr4_static", "ipv4_addr", 0});
    fw.pending_sets_.push_back(
        NftablesFirewall::PendingSet{"kpbr4d_dynamic", "ipv4_addr", 300});

    NftablesFirewall::LiveTableState live;
    live.table_exists = true;
    live.chain_exists = true;
    live.output_chain_exists = true;
    live.set_names = {"kpbr4_static", "kpbr4d_dynamic"};
    live.set_schemas["kpbr4_static"] = "ipv4_addr:0";
    live.set_schemas["kpbr4d_dynamic"] = "ipv4_addr:300";
    if (add_rules) {
      FirewallRuleCriteria c;
      c.family = AF_INET;
      fw.create_mark_rule(0x100, c);
      fw.create_mark_rule(0x200, c);
    }
    if (nat) {
      live.dns_nat_chain_exists = fw.dns_redirect_requested_ = true;
      live.snat_chain_exists = fw.router_origin_snat_requested_ = true;
    }
    live.rule_snapshot = std::move(snapshot);
    fw.preflight_reused_sets(live);
    return fw.build_apply_document(
        live, /*emit_full_table=*/false,
        /*destructive_apply=*/false,
        /*clear_dynamic_sets=*/false,
        NftablesFirewall::MarkMergeMode::LegacyConstant,
        /*rules_only=*/true);
  }

  static void preflight_reused_sets_with(
      const std::set<std::string>& live_names,
      const std::map<std::string, std::string>& live_schemas,
      bool table_exists = true) {
    NftablesFirewall fw;
    fw.pending_sets_.push_back(
        NftablesFirewall::PendingSet{"kpbr4_static", "ipv4_addr", 0});
    NftablesFirewall::LiveTableState live;
    live.table_exists = table_exists;
    live.set_names = live_names;
    live.set_schemas = live_schemas;
    fw.preflight_reused_sets(live);
  }

  static bool rules_only_loader_refused() {
    NftablesFirewall fw;
    fw.prepare_apply(FirewallApplyMode::RulesOnly);
    try {
      (void)fw.create_batch_loader("kpbr4_static");
    } catch (const FirewallRulesOnlyError&) {
      return true;
    }
    return false;
  }

  static nlohmann::json build_bridge_filter_document(
      FirewallGlobalPrefilter prefilter) {
    NftablesFirewall fw;
    fw.global_prefilter_ = std::move(prefilter);
    fw.dns_redirect_requested_ = true;

    NftablesFirewall::PendingRule route_rule;
    route_rule.family = AF_INET;
    route_rule.action = NftablesFirewall::PendingRule::Mark;
    route_rule.fwmark = 0x00120000;
    route_rule.criteria.dst_set_name = "sstp_test";
    fw.pending_rules_.push_back(std::move(route_rule));

    NftablesFirewall::LiveTableState live;
    live.table_exists = true;
    live.chain_exists = true;
    live.output_chain_exists = true;
    live.dns_nat_chain_exists = true;
    return fw.build_apply_document(
        live,
        /*emit_full_table=*/false,
        /*destructive_apply=*/false,
        /*clear_dynamic_sets=*/false,
        NftablesFirewall::MarkMergeMode::LegacyConstant);
  }

  struct RuleDesc {
    std::string set_name;
    int family;
    bool direct = false;
    bool output = false;
    enum Action { Mark, Drop, Pass } action;
    uint32_t fwmark;
    ProtoPortFilter filter;
  };

  static nlohmann::json build_rule_add_commands(
      FirewallGlobalPrefilter prefilter,
      const std::vector<RuleDesc> &descs,
      bool register_merge = false) {
    std::vector<NftablesFirewall::PendingRule> rules;
    rules.reserve(descs.size());
    for (const auto &d : descs) {
      NftablesFirewall::PendingRule pr;
      pr.family = d.family;
      if (d.action == RuleDesc::Mark) {
        pr.action = NftablesFirewall::PendingRule::Mark;
      } else if (d.action == RuleDesc::Drop) {
        pr.action = NftablesFirewall::PendingRule::Drop;
      } else {
        pr.action = NftablesFirewall::PendingRule::Pass;
      }
      pr.fwmark = d.fwmark;
      pr.output = d.output;
      pr.criteria = d.filter;
      if (!d.set_name.empty()) {
        pr.criteria.dst_set_name = d.set_name;
      }
      rules.push_back(std::move(pr));
    }
    return NftablesFirewall::build_rule_add_commands(
        prefilter, rules,
        register_merge
            ? NftablesFirewall::MarkMergeMode::RegisterMerge
            : NftablesFirewall::MarkMergeMode::LegacyConstant);
  }

  static nlohmann::json build_dns_redirect_rules_json(
      const FirewallGlobalPrefilter& prefilter,
      const std::map<std::string, std::pair<int, uint32_t>>&
          udp_peer_sets = {}) {
    return NftablesFirewall::build_dns_redirect_rules_json(
        prefilter, udp_peer_sets);
  }

  static nlohmann::json build_interface_snat_rule_json(
      const std::string& interface,
      uint32_t fwmark_mask) {
    return NftablesFirewall::build_interface_snat_rule_json(
        interface, fwmark_mask);
  }

  static nlohmann::json build_source_egress_snat_rule_json(
      const FirewallSourceEgressSnatSelector& selector) {
    return NftablesFirewall::build_source_egress_snat_rule_json(selector);
  }

  static std::vector<FirewallSourceEgressSnatSelector>
  source_egress_snat_selectors(
      const std::vector<FirewallSourceEgressSnatSelector>& selectors) {
    NftablesFirewall fw;
    fw.create_source_egress_snat_rules(selectors);
    return fw.source_egress_snat_selectors_;
  }

  static bool source_egress_snat_requested(
      const std::vector<FirewallSourceEgressSnatSelector>& selectors) {
    NftablesFirewall fw;
    fw.create_source_egress_snat_rules(selectors);
    return fw.router_origin_snat_requested_;
  }

  static OwnedSnatState parse_owned_snat_state(
      const nlohmann::json& document,
      bool expected = false,
      const std::vector<std::string>& expected_interfaces = {},
      uint32_t expected_fwmark_mask = 0xFFFFFFFFu,
      const std::vector<FirewallSourceEgressSnatSelector>
          &expected_source_egress_selectors = {}) {
    return NftablesFirewall::parse_owned_snat_state(
        document.dump(),
        expected,
        expected_interfaces,
        expected_source_egress_selectors,
        expected_fwmark_mask);
  }

  static std::pair<std::chrono::milliseconds, std::chrono::milliseconds>
  owned_snat_inspect_timeouts() {
    return {
        NftablesFirewall::owned_snat_inspect_timeout(),
        NftablesFirewall::owned_snat_inspect_kill_grace(),
    };
  }

  static nlohmann::json build_rule_add_commands_for_rule(
      int family, RuleDesc::Action action, uint32_t fwmark,
      FirewallRuleCriteria criteria, bool list_backed,
      FirewallGlobalPrefilter prefilter = {}) {
    NftablesFirewall fw;
    if (list_backed) {
      criteria.dst_set_name = "pairwise_set";
      fw.created_sets_["pairwise_set"] = family;
    }

    NftablesFirewall::PendingRule::Action mapped_action =
        NftablesFirewall::PendingRule::Mark;
    if (action == RuleDesc::Drop) {
      mapped_action = NftablesFirewall::PendingRule::Drop;
    } else if (action == RuleDesc::Pass) {
      mapped_action = NftablesFirewall::PendingRule::Pass;
    }

    fw.append_rules_for_family(family, mapped_action, fwmark, criteria);
    return NftablesFirewall::build_rule_add_commands(prefilter, fw.pending_rules_);
  }

  static nlohmann::json build_rule_add_commands_via_create_mark_rule(
      uint32_t fwmark, const FirewallRuleCriteria &criteria,
      uint32_t fwmark_mask = 0xFFFFFFFFu,
      FirewallGlobalPrefilter prefilter = {}) {
    NftablesFirewall fw;
    fw.set_fwmark_mask(fwmark_mask);
    fw.create_mark_rule(fwmark, criteria);
    return NftablesFirewall::build_rule_add_commands(prefilter, fw.pending_rules_);
  }

  static nlohmann::json build_mark_rule_json(const std::string &set_name,
                                             int family, uint32_t fwmark,
                                             ProtoPortFilter filter = {},
                                             uint32_t fwmark_mask = 0xFFFFFFFFu,
                                             bool direct = false,
                                             uint32_t conntrack_mark_mask = 0,
                                             bool register_merge = false) {
    NftablesFirewall::PendingRule pr;
    pr.family = family;
    pr.action = NftablesFirewall::PendingRule::Mark;
    pr.fwmark = fwmark;
    pr.fwmark_mask = fwmark_mask;
    pr.criteria = filter;
    if (!direct && !set_name.empty()) {
      pr.criteria.dst_set_name = set_name;
    }
    return NftablesFirewall::build_mark_rule_json(
        pr, conntrack_mark_mask,
        register_merge
            ? NftablesFirewall::MarkMergeMode::RegisterMerge
            : NftablesFirewall::MarkMergeMode::LegacyConstant);
  }

  static nlohmann::json build_drop_rule_json(const std::string &set_name,
                                             int family,
                                             ProtoPortFilter filter = {}) {
    NftablesFirewall::PendingRule pr;
    pr.family = family;
    pr.action = NftablesFirewall::PendingRule::Drop;
    pr.fwmark = 0;
    pr.criteria = filter;
    if (!set_name.empty()) {
      pr.criteria.dst_set_name = set_name;
    }
    return NftablesFirewall::build_drop_rule_json(pr);
  }

  static nlohmann::json build_pass_rule_json(const std::string &set_name,
                                             int family,
                                             ProtoPortFilter filter = {}) {
    NftablesFirewall::PendingRule pr;
    pr.family = family;
    pr.action = NftablesFirewall::PendingRule::Pass;
    pr.fwmark = 0;
    pr.criteria = filter;
    if (!set_name.empty()) {
      pr.criteria.dst_set_name = set_name;
    }
    return NftablesFirewall::build_pass_rule_json(pr);
  }

  static nlohmann::json build_port_match_exprs(const std::string &proto,
                                               const std::string &src_port,
                                               const std::string &dst_port,
                                               bool negate_src = false,
                                               bool negate_dst = false) {
    return NftablesFirewall::build_port_match_exprs(parse_test_proto(proto),
                                                    PortSpec(src_port),
                                                    PortSpec(dst_port),
                                                    negate_src, negate_dst);
  }

  static nlohmann::json
  build_addr_match_exprs(const std::string &ip_proto,
                         const std::vector<std::string> &src_addr,
                         const std::vector<std::string> &dst_addr,
                         bool negate_src = false, bool negate_dst = false) {
    return NftablesFirewall::build_addr_match_exprs(
        ip_proto, src_addr, dst_addr, negate_src, negate_dst);
  }

  static nlohmann::json build_elements_json(const std::string &set_name,
                                            const nlohmann::json &elems) {
    return NftablesFirewall::build_elements_json(set_name, elems);
  }

  static nlohmann::json build_register_merge_probe_document() {
    return NftablesFirewall::build_register_merge_probe_document();
  }

  static bool resolve_register_merge_mode(
      const std::function<bool()> &probe,
      size_t repetitions) {
    std::optional<NftablesFirewall::MarkMergeMode> cached;
    NftablesFirewall::MarkMergeMode resolved =
        NftablesFirewall::MarkMergeMode::LegacyConstant;
    for (size_t i = 0; i < repetitions; ++i) {
      resolved = NftablesFirewall::resolve_mark_merge_mode(cached, probe);
    }
    return resolved == NftablesFirewall::MarkMergeMode::RegisterMerge;
  }
};

} // namespace keen_pbr3

TEST_CASE("nft passive capture is added and retired in the same rules transaction") {
  const auto enabled = keen_pbr3::NftablesBuilderTest::build_interception_document(true, false).dump();
  CHECK(enabled.find("KeenPbrDnsTap") != std::string::npos);
  CHECK(enabled.find("KeenPbrL7Tap") != std::string::npos);
  CHECK(enabled.find("bypass") != std::string::npos);
  const auto disabled = keen_pbr3::NftablesBuilderTest::build_interception_document(false, true);
  int removed = 0;
  for (const auto& command : disabled.at("nftables")) {
    if (command.contains("delete") && command["delete"].contains("chain")) {
      const auto name = command["delete"]["chain"].value("name", "");
      if (name == "KeenPbrDnsTap" || name == "KeenPbrL7Tap") ++removed;
    }
  }
  CHECK(removed == 2);
  CHECK(disabled.dump().find("\"queue\"") == std::string::npos);
}

TEST_CASE("nft live refresh flushes static set but preserves dynamic entries") {
  const auto doc =
      keen_pbr3::NftablesBuilderTest::build_refresh_document(false, false);
  const std::string serialized = doc.dump();
  CHECK(serialized.find("\"flush\":{\"set\":{\"family\":\"inet\",\"name\":\"kpbr4_static\"") !=
        std::string::npos);
  CHECK(serialized.find("\"name\":\"kpbr4d_dynamic\"") == std::string::npos);
  CHECK(serialized.find("203.0.113.10") != std::string::npos);
}

TEST_CASE("nft RulesOnly retains DNS, SNAT and both mark chains when already correct") {
  using T = keen_pbr3::NftablesBuilderTest;
  using Json = nlohmann::json;
  auto full = T::build_rules_only_refresh_document(nullptr, true, true);
  Json snapshot = Json::array();
  std::uint64_t handle = 100;
  for (const auto& cmd : full.at("nftables")) {
    if (!cmd.contains("add")) continue;
    auto item = cmd.at("add");
    if (item.contains("chain")) item["chain"]["handle"] = handle++;
    if (item.contains("rule")) item["rule"]["handle"] = handle++;
    snapshot.push_back(std::move(item));
  }
  const auto compact = T::build_rules_only_refresh_document(snapshot, true, true);
  for (const auto& cmd : compact.at("nftables")) {
    // An empty output chain is rebuilt rather than inferring an exact match.
    if (cmd.contains("metainfo")) continue;
    const auto& op = cmd.contains("add") ? cmd.at("add") : cmd.at("delete");
    CHECK(op.at("chain").at("name") == "output");
  }
}

TEST_CASE("nft RulesOnly changes one live slot without flushing its neighbors") {
  using T = keen_pbr3::NftablesBuilderTest;
  using Json = nlohmann::json;
  auto full = T::build_rules_only_refresh_document(nullptr, true);
  Json snapshot = Json::array();
  std::uint64_t handle = 100;
  for (const auto& cmd : full.at("nftables")) {
    if (!cmd.contains("add")) continue;
    auto item = cmd.at("add");
    if (item.contains("chain")) item["chain"]["handle"] = handle++;
    if (item.contains("rule")) {
      auto& rule = item["rule"];
      rule["handle"] = handle++;
      for (auto& statement : rule["expr"]) {
        if (statement.contains("counter"))
          statement["counter"] = {{"packets", 31U}, {"bytes", 100U}};
      }
    }
    snapshot.push_back(std::move(item));
  }
  auto& previous = snapshot.back().at("rule");
  auto expected = full.at("nftables").back().at("add").at("rule");
  expected["handle"] = previous.at("handle");
  previous["expr"] = Json::array({{{"drop", nullptr}}});
  SUBCASE("wrong hook") {
    snapshot.at(0)["chain"]["prio"] = -90;
  }
  SUBCASE("missing rule") { snapshot.erase(snapshot.end() - 1); }
  SUBCASE("missing handle") { previous.erase("handle"); }
  SUBCASE("duplicate handle") { previous["handle"] = snapshot.at(snapshot.size()-2).at("rule").at("handle"); }
  SUBCASE("normal replacement") {
    const auto commands = T::build_rules_only_refresh_document(snapshot, true).at("nftables");
    CHECK(std::count_if(commands.begin(), commands.end(),
        [](const auto& cmd) { return cmd.contains("replace"); }) == 1);
    CHECK(commands.back().at("replace").at("rule") == expected);
    return;
  }
  const auto commands = T::build_rules_only_refresh_document(snapshot, true).at("nftables");
  for (const auto& cmd : commands) CHECK_FALSE(cmd.contains("replace"));
  CHECK(commands.back().contains("add"));
}

TEST_CASE("nft RulesOnly refresh emits no set command at all") {
  const auto doc =
      keen_pbr3::NftablesBuilderTest::build_rules_only_refresh_document();
  const std::string serialized = doc.dump();
  // The rule chains are still replaced...
  CHECK(serialized.find("\"chain\"") != std::string::npos);
  // ...but no set is created, flushed, deleted or populated: the whole point
  // of the mode is that the live sets are the ones the rules keep using.
  CHECK(serialized.find("\"flush\":{\"set\"") == std::string::npos);
  CHECK(serialized.find("\"delete\":{\"set\"") == std::string::npos);
  CHECK(serialized.find("\"add\":{\"set\"") == std::string::npos);
  CHECK(serialized.find("\"element\"") == std::string::npos);
}

TEST_CASE("nft RulesOnly preflight demands every reused set, live and exact") {
  using T = keen_pbr3::NftablesBuilderTest;
  CHECK_NOTHROW(T::preflight_reused_sets_with(
      {"kpbr4_static"}, {{"kpbr4_static", "ipv4_addr:0"}}));
  // Missing set: reusing it would let nft reject the rule transaction.
  CHECK_THROWS_AS(
      T::preflight_reused_sets_with({}, {}), keen_pbr3::FirewallRulesOnlyError);
  // Schema drift (a timeout the rules do not expect): not the same set.
  CHECK_THROWS_AS(
      T::preflight_reused_sets_with(
          {"kpbr4_static"}, {{"kpbr4_static", "ipv4_addr:300"}}),
      keen_pbr3::FirewallRulesOnlyError);
  // No owned table at all: nothing to reuse, whatever the names say.
  CHECK_THROWS_AS(
      T::preflight_reused_sets_with(
          {"kpbr4_static"}, {{"kpbr4_static", "ipv4_addr:0"}},
          /*table_exists=*/false),
      keen_pbr3::FirewallRulesOnlyError);
}

TEST_CASE("nft RulesOnly refuses a batch loader") {
  // The loader is the one way elements reach a set; refusing it makes the
  // no-modification guarantee a property of the backend.
  CHECK(keen_pbr3::NftablesBuilderTest::rules_only_loader_refused());
}

TEST_CASE("nft destructive refresh also flushes dynamic entries atomically") {
  const auto doc =
      keen_pbr3::NftablesBuilderTest::build_refresh_document(true, true);
  const std::string serialized = doc.dump();
  CHECK(serialized.find("\"flush\":{\"set\":{\"family\":\"inet\",\"name\":\"kpbr4d_dynamic\"") !=
        std::string::npos);
  CHECK(serialized.find("\"delete\":{\"set\":{\"family\":\"inet\",\"name\":\"kpbr4d_orphan\"") !=
        std::string::npos);
}

TEST_CASE("nft destructive refresh can preserve dnsmasq dynamic sets") {
  const auto doc =
      keen_pbr3::NftablesBuilderTest::build_refresh_document(true, false);
  const std::string serialized = doc.dump();
  CHECK(serialized.find("\"flush\":{\"set\":{\"family\":\"inet\",\"name\":\"kpbr4d_dynamic\"") ==
        std::string::npos);
  CHECK(serialized.find("\"name\":\"kpbr4d_orphan\"") == std::string::npos);
  CHECK(serialized.find("\"delete\":{\"set\":{\"family\":\"inet\",\"name\":\"kpbr4s_orphan\"") !=
        std::string::npos);
}

using namespace keen_pbr3;
using T = NftablesBuilderTest;
using Rule = NftablesBuilderTest::RuleDesc;

namespace {

Config parse_valid_config(const std::string& json) {
  Config cfg = parse_config(json);
  if (!cfg.dns.has_value()) {
    cfg.dns = DnsConfig{};
  }
  if (!cfg.dns->servers.has_value()) {
    DnsServer fallback_server;
    fallback_server.tag = "default_dns";
    fallback_server.address = "127.0.0.1";
    cfg.dns->servers = std::vector<DnsServer>{fallback_server};
  }
  if (!cfg.dns->fallback.has_value()) {
    cfg.dns->fallback = std::vector<std::string>{"default_dns"};
  }
  if (!cfg.dns->system_resolver.has_value()) {
    api::SystemResolver resolver;
    resolver.address = "127.0.0.1";
    cfg.dns->system_resolver = resolver;
  }
  validate_config(cfg);
  return cfg;
}

} // namespace

static Rule mark_rule(const std::string &set_name, int family, uint32_t fwmark,
                      ProtoPortFilter filter = {}) {
  Rule r;
  r.set_name = set_name;
  r.family = family;
  r.direct = false;
  r.action = Rule::Mark;
  r.fwmark = fwmark;
  r.filter = filter;
  return r;
}

static FirewallGlobalPrefilter prefilter_with_interfaces(
    std::vector<std::string> interfaces,
    bool skip_established_or_dnat = true) {
  FirewallGlobalPrefilter prefilter;
  prefilter.skip_established_or_dnat = skip_established_or_dnat;
  prefilter.skip_marked_packets = true;
  prefilter.inbound_interfaces = std::move(interfaces);
  return prefilter;
}

// =============================================================================
// build_set_json tests
// =============================================================================

TEST_CASE("build_set_json: IPv4 without timeout") {
  auto j = T::build_set_json("myset", "ipv4_addr", 0);
  const auto &set = j["add"]["set"];
  CHECK(set["type"] == "ipv4_addr");
  CHECK(set["flags"].is_array());
  CHECK(set["flags"].size() == 1);
  CHECK(set["flags"][0] == "interval");
  CHECK(set["auto-merge"] == true);
  CHECK_FALSE(set.contains("timeout"));
}

TEST_CASE("build_set_json: IPv4 with timeout") {
  auto j = T::build_set_json("timeset", "ipv4_addr", 60);
  const auto &set = j["add"]["set"];
  CHECK(set["flags"].is_array());
  CHECK(set["flags"].size() == 2);
  CHECK(set["flags"][0] == "interval");
  CHECK(set["flags"][1] == "timeout");
  CHECK(set["auto-merge"] == true);
  CHECK(set.contains("timeout"));
  CHECK(set["timeout"] == 60);
}

TEST_CASE("build_set_json: IPv6 set") {
  auto j = T::build_set_json("v6set", "ipv6_addr", 0);
  CHECK(j["add"]["set"]["type"] == "ipv6_addr");
}

// =============================================================================
// build_chain_json tests
// =============================================================================

TEST_CASE("build_chain_json: correct fields") {
  auto j = T::build_chain_json();
  const auto &chain = j["add"]["chain"];
  CHECK(chain["family"] == "inet");
  CHECK(chain["table"] == "KeenPbrTable");
  CHECK(chain["name"] == "prerouting");
  CHECK(chain["hook"] == "prerouting");
  CHECK(chain["prio"] == -150);
  CHECK(chain["policy"] == "accept");
}

TEST_CASE("nft Meta UDP reject uses an early owned forward hook") {
  const auto command = T::build_forward_udp_reject_chain_json();
  const auto& chain = command.at("add").at("chain");
  CHECK(chain.at("family") == "inet");
  CHECK(chain.at("table") == "KeenPbrTable");
  CHECK(chain.at("name") == "meta_udp_443");
  CHECK(chain.at("type") == "filter");
  CHECK(chain.at("hook") == "forward");
  CHECK(chain.at("prio") == -150);
  CHECK(chain.at("policy") == "accept");
}

TEST_CASE("nft Meta IPv4 UDP reject is exact by set mark mask and port") {
  const auto command = T::build_forward_udp_reject_rule_json(
      AF_INET, 0x00030000U, 0x00FF0000U,
      "kpbr4s_meta_whatsapp_ip", 443U);
  const auto& rule = command.at("add").at("rule");
  CHECK(rule.at("chain") == "meta_udp_443");

  const auto& expr = rule.at("expr");
  REQUIRE(expr.size() == 6U);
  CHECK(expr[0]["match"]["left"]["payload"]["protocol"] == "ip");
  CHECK(expr[0]["match"]["left"]["payload"]["field"] == "daddr");
  CHECK(expr[0]["match"]["right"] == "@kpbr4s_meta_whatsapp_ip");

  CHECK(expr[1]["match"]["left"]["&"][0]["meta"]["key"] == "mark");
  CHECK(expr[1]["match"]["left"]["&"][1] == 0x00FF0000U);
  CHECK(expr[1]["match"]["right"] == 0x00030000U);

  CHECK(expr[2]["match"]["left"]["meta"]["key"] == "l4proto");
  CHECK(expr[2]["match"]["right"] == "udp");
  CHECK(expr[3]["match"]["left"]["payload"]["protocol"] == "udp");
  CHECK(expr[3]["match"]["left"]["payload"]["field"] == "dport");
  CHECK(expr[3]["match"]["right"] == 443U);
  CHECK(expr[4].contains("counter"));
  CHECK(expr[5]["reject"]["type"] == "icmpx");
  CHECK(expr[5]["reject"]["expr"] == "port-unreachable");

  // Every selector is conjoined before the sole reject verdict: TCP, another
  // port such as STUN/3478, another mark, or another destination set passes.
  const std::string serialized = command.dump();
  CHECK(serialized.find("tcp") == std::string::npos);
  CHECK(serialized.find("3478") == std::string::npos);
  CHECK(serialized.find("kpbr4s_other") == std::string::npos);
}

TEST_CASE("nft Meta IPv6 UDP reject uses the exact IPv6 companion set") {
  const auto command = T::build_forward_udp_reject_rule_json(
      AF_INET6, 0x00070000U, 0x00FF0000U,
      "kpbr6s_meta_whatsapp_ip", 443U);
  const auto& expr = command.at("add").at("rule").at("expr");
  REQUIRE(expr.size() == 6U);
  CHECK(expr[0]["match"]["left"]["payload"]["protocol"] == "ip6");
  CHECK(expr[0]["match"]["right"] == "@kpbr6s_meta_whatsapp_ip");
  CHECK(expr[1]["match"]["right"] == 0x00070000U);
  CHECK(expr[3]["match"]["right"] == 443U);
  CHECK(expr[5]["reject"]["type"] == "icmpx");
  CHECK(expr[5]["reject"]["expr"] == "port-unreachable");
}

TEST_CASE("nft Meta messages-first replacement is one atomic JSON document") {
  const auto document = T::build_forward_udp_reject_document(
      /*queue_rule=*/true, /*live_forward_chain=*/true);
  int deletes = 0;
  int chains = 0;
  int rules = 0;
  for (const auto& command : document.at("nftables")) {
    if (command.contains("delete") && command["delete"].contains("chain") &&
        command["delete"]["chain"].value("name", "") == "meta_udp_443") {
      ++deletes;
    }
    if (command.contains("add") && command["add"].contains("chain") &&
        command["add"]["chain"].value("name", "") == "meta_udp_443") {
      ++chains;
    }
    if (command.contains("add") && command["add"].contains("rule") &&
        command["add"]["rule"].value("chain", "") == "meta_udp_443") {
      ++rules;
    }
  }
  CHECK(deletes == 1);
  CHECK(chains == 1);
  CHECK(rules == 1);
}

TEST_CASE("nft Meta balanced mode removes and omits the owned forward chain") {
  const auto disable = T::build_forward_udp_reject_disable_after_prepare();
  int deletes = 0;
  int additions = 0;
  for (const auto& command : disable.at("nftables")) {
    if (command.contains("delete") && command["delete"].contains("chain") &&
        command["delete"]["chain"].value("name", "") == "meta_udp_443") {
      ++deletes;
    }
    if (command.contains("add") &&
        ((command["add"].contains("chain") &&
          command["add"]["chain"].value("name", "") == "meta_udp_443") ||
         (command["add"].contains("rule") &&
          command["add"]["rule"].value("chain", "") == "meta_udp_443"))) {
      ++additions;
    }
  }
  CHECK(deletes == 1);
  CHECK(additions == 0);

  const auto already_balanced = T::build_forward_udp_reject_document(
      /*queue_rule=*/false, /*live_forward_chain=*/false);
  CHECK(already_balanced.dump().find("meta_udp_443") == std::string::npos);
}

TEST_CASE("nft Meta UDP reject rejects unsafe requests before publication") {
  CHECK_NOTHROW(T::validate_forward_udp_reject_request(
      AF_INET, 0x00030000U, 0x00FF0000U,
      "kpbr4s_meta_whatsapp_ip", "kpbr4s_meta_whatsapp_ip", 443U));
  CHECK_THROWS_AS(T::validate_forward_udp_reject_request(
      AF_INET, 0x00030000U, 0x00FF0000U,
      "kpbr4s_meta_whatsapp_ip", "kpbr4s_spoof", 443U), FirewallError);
  CHECK_THROWS_AS(T::validate_forward_udp_reject_request(
      AF_INET, 0U, 0x00FF0000U,
      "kpbr4s_meta_whatsapp_ip", "kpbr4s_meta_whatsapp_ip", 443U),
      FirewallError);
  CHECK_THROWS_AS(T::validate_forward_udp_reject_request(
      AF_INET, 0x01030000U, 0x00FF0000U,
      "kpbr4s_meta_whatsapp_ip", "kpbr4s_meta_whatsapp_ip", 443U),
      FirewallError);
  CHECK_THROWS_AS(T::validate_forward_udp_reject_request(
      AF_INET, 0x00030000U, 0x00FF0000U,
      "kpbr4s_meta_whatsapp_ip", "kpbr4s_meta_whatsapp_ip", 0U),
      FirewallError);
}

TEST_CASE("nft Meta UDP reject inspection tracks the verified contract") {
  auto live_expr = T::build_forward_udp_reject_rule_json(
      AF_INET, 0x00030000U, 0x00FF0000U,
      "kpbr4s_meta_whatsapp_ip", 443U)["add"]["rule"]["expr"];
  REQUIRE(live_expr.is_array());
  REQUIRE(live_expr.size() == 6U);
  // `nft list` canonicalizes away this redundant expression because matching
  // udp.dport already proves the transport protocol.
  live_expr.erase(live_expr.begin() + 2);
  for (auto& expression : live_expr) {
    if (expression.contains("counter")) {
      expression["counter"] = {{"packets", 17U}, {"bytes", 4096U}};
    }
  }

  const auto table_only = nlohmann::json{{
      "nftables", nlohmann::json::array({
          {{"metainfo", {{"json_schema_version", 1}}}},
          {{"table", {
              {"family", "inet"}, {"name", "KeenPbrTable"}}}},
      })}};
  auto exact = table_only;
  exact["nftables"].push_back({{"chain", {
      {"family", "inet"}, {"table", "KeenPbrTable"},
      {"name", "meta_udp_443"}, {"type", "filter"},
      {"hook", "forward"}, {"prio", -150}, {"policy", "accept"}}}});
  exact["nftables"].push_back({{"rule", {
      {"family", "inet"}, {"table", "KeenPbrTable"},
      {"chain", "meta_udp_443"}, {"expr", live_expr}}}});

  CHECK(T::parse_forward_udp_reject_state(
            exact, /*expected=*/true) ==
        OwnedForwardUdpRejectState::healthy);

  // The last successfully applied messages-first contract is now absent.
  CHECK(T::parse_forward_udp_reject_state(
            table_only, /*expected=*/true) ==
        OwnedForwardUdpRejectState::missing);

  CHECK(T::parse_forward_udp_reject_state(
            table_only, /*expected=*/false) ==
        OwnedForwardUdpRejectState::healthy);
  CHECK(T::parse_forward_udp_reject_state(
            exact, /*expected=*/false) ==
        OwnedForwardUdpRejectState::stale);

  SUBCASE("a changed rule is stale rather than healthy") {
    auto drift = exact;
    drift["nftables"].back()["rule"]["expr"][2]["match"]["right"] =
        3478U;
    CHECK(T::parse_forward_udp_reject_state(
              drift, /*expected=*/true) ==
          OwnedForwardUdpRejectState::stale);
  }
}

TEST_CASE("nft Meta UDP reject inspection failures remain unknown") {
  CHECK(T::classify_forward_udp_reject_inspection(
            "{malformed", 0, false, false, /*expected=*/true) ==
        OwnedForwardUdpRejectState::unknown);
  CHECK(T::classify_forward_udp_reject_inspection(
            "permission denied", 1, false, false, /*expected=*/true) ==
        OwnedForwardUdpRejectState::unknown);
  CHECK(T::classify_forward_udp_reject_inspection(
            "", -1, true, false, /*expected=*/false) ==
        OwnedForwardUdpRejectState::unknown);

  const nlohmann::json wrong_typed_chain = {{
      "nftables", nlohmann::json::array({
          {{"table", {
              {"family", "inet"}, {"name", "KeenPbrTable"}}}},
          {{"chain", {
              {"family", "inet"}, {"table", "KeenPbrTable"},
              {"name", "meta_udp_443"}, {"type", "filter"},
              {"hook", 42}, {"prio", -150}, {"policy", "accept"}}}},
      })}};
  CHECK(T::parse_forward_udp_reject_state(
            wrong_typed_chain, /*expected=*/false) ==
        OwnedForwardUdpRejectState::unknown);

  const std::string absent =
      "Error: Could not process rule: No such file or directory";
  CHECK(T::classify_forward_udp_reject_inspection(
            absent, 1, false, false, /*expected=*/true) ==
        OwnedForwardUdpRejectState::missing);
  CHECK(T::classify_forward_udp_reject_inspection(
            absent, 1, false, false, /*expected=*/false) ==
        OwnedForwardUdpRejectState::healthy);
}

TEST_CASE("build_rule_add_commands: prefilter rules lead the prerouting chain") {
  auto cmds = T::build_rule_add_commands(
      prefilter_with_interfaces({"br0", "wg0"}),
      {mark_rule("myset", AF_INET, 256)});

  REQUIRE(cmds.is_array());
  // 3 prefilter rules + 1 route rule + 1 output-chain skip-marked prefilter.
  REQUIRE(cmds.size() == 5);

  const auto &dnat_expr = cmds[0]["add"]["rule"]["expr"];
  CHECK(dnat_expr[0]["match"]["op"] == "in");
  CHECK(dnat_expr[0]["match"]["left"]["ct"]["key"] == "status");
  CHECK(dnat_expr[0]["match"]["right"] == "dnat");
  CHECK(dnat_expr[2].contains("accept"));

  const auto &marked_expr = cmds[1]["add"]["rule"]["expr"];
  CHECK(marked_expr[0]["match"]["left"]["meta"]["key"] == "mark");
  CHECK(marked_expr[0]["match"]["op"] == "!=");
  CHECK(marked_expr[0]["match"]["right"] == 0);
  CHECK(marked_expr[2].contains("accept"));

  const auto &iface_expr = cmds[2]["add"]["rule"]["expr"];
  CHECK(iface_expr[0]["match"]["op"] == "!=");
  CHECK(iface_expr[0]["match"]["left"]["meta"]["key"] == "iifname");
  CHECK(iface_expr[0]["match"]["right"]["set"][0] == "br0");
  CHECK(iface_expr[0]["match"]["right"]["set"][1] == "wg0");
  CHECK(iface_expr[2].contains("accept"));

  CHECK(cmds.dump().find("\"state\"") == std::string::npos);

  const auto &mark_expr = cmds[3]["add"]["rule"]["expr"];
  CHECK(mark_expr[0]["match"]["left"]["payload"]["protocol"] == "ip");
  CHECK(mark_expr[0]["match"]["right"] == "@myset");
  CHECK(mark_expr[2]["mangle"]["value"] == 256);
  CHECK(mark_expr[3].contains("accept"));

  // Output-chain prefilter mirrors the skip-marked guard.
  CHECK(cmds[4]["add"]["rule"]["chain"] == "output");
  CHECK(cmds[4]["add"]["rule"]["expr"][0]["match"]["left"]["meta"]["key"] == "mark");
}

TEST_CASE("nft UDP peer set is exact and expiring") {
  const auto command = T::build_set_json(
      "kpbr4m_meta_whatsapp_ip", "ipv4_addr", 90, true);
  const auto& set = command.at("add").at("set");
  CHECK(set.at("type") ==
        nlohmann::json::array(
            {"ipv4_addr", "inet_service", "ipv4_addr"}));
  CHECK(set.at("flags") == nlohmann::json::array({"timeout"}));
  CHECK(set.at("timeout") == 90U);
  CHECK_FALSE(set.contains("auto-merge"));
}

TEST_CASE("nft UDP peer mark uses source port destination tuple") {
  FirewallRuleCriteria criteria;
  criteria.src_udp_peer_set_name = "kpbr4m_meta_whatsapp_ip";
  criteria.proto = L4Proto::Udp;
  criteria.persist_conntrack_mark = false;
  const auto command = T::build_mark_rule_json(
      "", AF_INET, 0x00070000U, criteria,
      0x00FF0000U, /*direct=*/true, 0x00FF0000U);
  const auto serialized = command.dump();
  CHECK(serialized.find("\"concat\"") != std::string::npos);
  CHECK(serialized.find("\"saddr\"") != std::string::npos);
  CHECK(serialized.find("\"daddr\"") != std::string::npos);
  CHECK(serialized.find("\"dport\"") != std::string::npos);
  CHECK(serialized.find("@kpbr4m_meta_whatsapp_ip") !=
        std::string::npos);
  CHECK(serialized.find("\"udp\"") != std::string::npos);
  CHECK(serialized.find("\"ct\"") == std::string::npos);
  CHECK(command["add"]["rule"]["expr"][2]["mangle"]["value"]["|"]
               [0]["&"][1] == 0xFF07FFFFU);
  for (const auto& expression : command["add"]["rule"]["expr"]) {
    if (expression.contains("match") &&
        expression["match"]["left"].contains("meta")) {
      CHECK(expression["match"]["left"]["meta"]["key"] !=
            "l4proto");
    }
  }
}

TEST_CASE("nft UDP peer refresh is one atomic transaction") {
  const auto document = T::build_udp_peer_update_document(
      "kpbr4m_meta_whatsapp_ip",
      "192.168.1.44",
      3478U,
      "64.176.66.4",
      /*already_present=*/true);
  const auto& commands = document.at("nftables");
  REQUIRE(commands.size() == 3U);
  CHECK(commands[1].contains("delete"));
  CHECK(commands[2].contains("add"));
  const auto expected = nlohmann::json::array({
      {{"concat", nlohmann::json::array(
          {"192.168.1.44", 3478U, "64.176.66.4"})}},
  });
  CHECK(commands[1]["delete"]["element"]["elem"] == expected);
  CHECK(commands[2]["add"]["element"]["elem"] == expected);
}

TEST_CASE("nft UDP peer classifier proof matches the live table contract") {
  const std::string set_name = "kpbr4m_meta_whatsapp_ip";
  FirewallRuleCriteria criteria;
  criteria.src_udp_peer_set_name = set_name;
  criteria.proto = L4Proto::Udp;
  criteria.persist_conntrack_mark = false;
  const auto command = T::build_mark_rule_json(
      "", AF_INET, 0x00070000U, criteria,
      0x00FF0000U, /*direct=*/true, 0x00FF0000U);
  const auto expected_expr = command["add"]["rule"]["expr"];
  auto live_expr = expected_expr;
  for (auto& expression : live_expr) {
    if (expression.contains("counter")) {
      expression["counter"] = {
          {"packets", 12U}, {"bytes", 4096U}};
    }
  }

  const auto live_document = [&](nlohmann::json expr) {
    return nlohmann::json{{"nftables", nlohmann::json::array({
        {{"metainfo", {{"json_schema_version", 1}}}},
        {{"table", {
            {"family", "inet"}, {"name", "KeenPbrTable"}}}},
        {{"chain", {
            {"family", "inet"}, {"table", "KeenPbrTable"},
            {"name", "prerouting"}, {"type", "filter"},
            {"hook", "prerouting"}, {"prio", -150},
            {"policy", "accept"}}}},
        {{"set", {
            {"family", "inet"}, {"table", "KeenPbrTable"},
            {"name", set_name},
            {"type", nlohmann::json::array(
                {"ipv4_addr", "inet_service", "ipv4_addr"})},
            {"flags", nlohmann::json::array({"timeout"})},
            {"timeout", 90U}}}},
        {{"rule", {
            {"family", "inet"}, {"table", "KeenPbrTable"},
            {"chain", "prerouting"}, {"expr", std::move(expr)}}}},
    })}};
  };

  const auto valid = live_document(live_expr);
  CHECK(T::udp_peer_classifier_document_matches(
      valid, set_name, AF_INET, 90U, expected_expr));

  SUBCASE("wrong timeout") {
    auto drift = valid;
    drift["nftables"][3]["set"]["timeout"] = 30U;
    CHECK_FALSE(T::udp_peer_classifier_document_matches(
        drift, set_name, AF_INET, 90U, expected_expr));
  }
  SUBCASE("altered classifier") {
    auto drift_expr = live_expr;
    drift_expr.back() = {{"drop", nullptr}};
    CHECK_FALSE(T::udp_peer_classifier_document_matches(
        live_document(std::move(drift_expr)),
        set_name,
        AF_INET,
        90U,
        expected_expr));
  }
  SUBCASE("duplicate authority") {
    auto drift = valid;
    drift["nftables"].push_back(drift["nftables"].back());
    CHECK_FALSE(T::udp_peer_classifier_document_matches(
        drift, set_name, AF_INET, 90U, expected_expr));
  }
}

TEST_CASE("nft tunnel SNAT only masquerades keen-pbr-marked traffic") {
  const auto command =
      T::build_interface_snat_rule_json("nwg2", 0x00FF0000u);
  const auto& expr = command["add"]["rule"]["expr"];
  REQUIRE(expr.size() == 4);
  CHECK(expr[0]["match"]["left"]["meta"]["key"] == "oifname");
  CHECK(expr[0]["match"]["right"] == "nwg2");
  CHECK(expr[1]["match"]["op"] == "!=");
  CHECK(expr[1]["match"]["left"]["&"][0]["meta"]["key"] == "mark");
  CHECK(expr[1]["match"]["left"]["&"][1] == 0x00FF0000u);
  CHECK(expr[1]["match"]["right"] == 0);
  CHECK(expr[3].contains("masquerade"));
}

TEST_CASE("nft source-egress SNAT matches an authoritative pool and egress") {
  const auto command = T::build_source_egress_snat_rule_json(
      {"eth3", "172.16.1.0/24"});
  const auto& expr = command["add"]["rule"]["expr"];
  REQUIRE(expr.size() == 4);
  CHECK(expr[0]["match"]["left"]["payload"]["protocol"] == "ip");
  CHECK(expr[0]["match"]["left"]["payload"]["field"] == "saddr");
  CHECK(expr[0]["match"]["right"]["prefix"]["addr"] == "172.16.1.0");
  CHECK(expr[0]["match"]["right"]["prefix"]["len"] == 24);
  CHECK(expr[1]["match"]["left"]["meta"]["key"] == "oifname");
  CHECK(expr[1]["match"]["right"] == "eth3");
  CHECK(expr[2].contains("counter"));
  CHECK(expr[3].contains("masquerade"));

  const auto ipv6 = T::build_source_egress_snat_rule_json(
      {"eth4", "fd00:16:1::/64"});
  CHECK(ipv6["add"]["rule"]["expr"][0]["match"]["left"]["payload"]
            ["protocol"] == "ip6");
}

TEST_CASE("nft source-egress SNAT selectors are filtered sorted and deduplicated") {
  const auto selectors = T::source_egress_snat_selectors({
      {"eth4", "172.16.2.0/24"},
      {"", "172.16.9.0/24"},
      {"eth3", ""},
      {"eth3", "172.16.1.0/24"},
      {"eth4", "172.16.2.0/24"},
  });
  REQUIRE(selectors.size() == 2);
  CHECK((selectors[0] ==
         FirewallSourceEgressSnatSelector{"eth3", "172.16.1.0/24"}));
  CHECK((selectors[1] ==
         FirewallSourceEgressSnatSelector{"eth4", "172.16.2.0/24"}));
  CHECK(T::source_egress_snat_requested(
      {{"eth3", "172.16.1.0/24"}}));
  CHECK_FALSE(T::source_egress_snat_requested(
      {{"", "172.16.1.0/24"}, {"eth3", ""}}));
}

TEST_CASE("nft owned SNAT state requires the managed postrouting nat chain") {
  const nlohmann::json healthy = {
      {"nftables", nlohmann::json::array({
          {{"table", {
              {"family", "inet"},
              {"name", "KeenPbrTable"},
          }}},
          {{"chain", {
              {"family", "inet"},
              {"table", "KeenPbrTable"},
              {"name", "router_origin_snat"},
              {"type", "nat"},
              {"hook", "postrouting"},
              {"prio", 100},
              {"policy", "accept"},
          }}},
          {{"rule", {
              {"family", "inet"},
              {"table", "KeenPbrTable"},
              {"chain", "router_origin_snat"},
              {"expr", nlohmann::json::array({
                  {{"match", {
                      {"op", "=="},
                      {"left", {{"&", nlohmann::json::array({
                          {{"meta", {{"key", "mark"}}}},
                          0x01000000u,
                      })}}},
                      {"right", 0x01000000u},
                  }}},
                  {{"counter", nullptr}},
                  {{"masquerade", nlohmann::json::object()}},
              })},
          }}},
      })},
  };
  CHECK(T::parse_owned_snat_state(
            healthy,
            /*expected=*/true) == OwnedSnatState::healthy);
  CHECK(T::parse_owned_snat_state(
            healthy,
            /*expected=*/false) == OwnedSnatState::stale);
  CHECK(T::parse_owned_snat_state(
            healthy,
            /*expected=*/true,
            {"nwg2"},
            0x00FF0000u) == OwnedSnatState::missing);
  CHECK(T::parse_owned_snat_state(
            healthy,
            /*expected=*/true,
            {},
            0x00FF0000u,
            {{"eth3", "172.16.1.0/24"}}) == OwnedSnatState::missing);

  auto with_interface = healthy;
  with_interface["nftables"].push_back({{"rule", {
      {"family", "inet"},
      {"table", "KeenPbrTable"},
      {"chain", "router_origin_snat"},
      {"expr", nlohmann::json::array({
          {{"match", {
              {"op", "=="},
              {"left", {{"meta", {{"key", "oifname"}}}}},
              {"right", "nwg2"},
          }}},
          {{"match", {
              {"op", "!="},
              {"left", {{"&", nlohmann::json::array({
                  {{"meta", {{"key", "mark"}}}},
                  0x00FF0000u,
              })}}},
              {"right", 0},
          }}},
          {{"counter", nullptr}},
          {{"masquerade", nlohmann::json::object()}},
      })},
  }}});
  CHECK(T::parse_owned_snat_state(
            with_interface,
            /*expected=*/true,
            {"nwg2"},
            0x00FF0000u) == OwnedSnatState::healthy);

  auto with_source_egress = healthy;
  const auto source_egress_command =
      T::build_source_egress_snat_rule_json(
          {"eth3", "172.16.1.0/24"});
  with_source_egress["nftables"].push_back({
      {"rule", source_egress_command["add"]["rule"]},
  });
  CHECK(T::parse_owned_snat_state(
            with_source_egress,
            /*expected=*/true,
            {},
            0x00FF0000u,
            {{"eth3", "172.16.1.0/24"}}) == OwnedSnatState::healthy);
  CHECK(T::parse_owned_snat_state(
            with_source_egress,
            /*expected=*/true) == OwnedSnatState::missing);

  auto with_live_counters = with_interface;
  with_live_counters["nftables"][2]["rule"]["expr"][1]["counter"] = {
      {"packets", 7},
      {"bytes", 512},
  };
  with_live_counters["nftables"][3]["rule"]["expr"][2]["counter"] = {
      {"packets", 3},
      {"bytes", 256},
  };
  CHECK(T::parse_owned_snat_state(
            with_live_counters,
            /*expected=*/true,
            {"nwg2"},
            0x00FF0000u) == OwnedSnatState::healthy);

  auto with_extra_verdict = with_interface;
  with_extra_verdict["nftables"][2]["rule"]["expr"].insert(
      with_extra_verdict["nftables"][2]["rule"]["expr"].begin() + 2,
      nlohmann::json{{"accept", nullptr}});
  CHECK(T::parse_owned_snat_state(
            with_extra_verdict,
            /*expected=*/true,
            {"nwg2"},
            0x00FF0000u) == OwnedSnatState::missing);

  auto with_duplicate_rule = with_interface;
  with_duplicate_rule["nftables"].push_back(
      with_duplicate_rule["nftables"].back());
  CHECK(T::parse_owned_snat_state(
            with_duplicate_rule,
            /*expected=*/true,
            {"nwg2"},
            0x00FF0000u) == OwnedSnatState::missing);

  auto with_two_interfaces = with_interface;
  auto second_interface = with_interface["nftables"].back();
  second_interface["rule"]["expr"][0]["match"]["right"] = "nwg3";
  with_two_interfaces["nftables"].push_back(std::move(second_interface));
  CHECK(T::parse_owned_snat_state(
            with_two_interfaces,
            /*expected=*/true,
            {"nwg2", "nwg3"},
            0x00FF0000u) == OwnedSnatState::healthy);
  CHECK(T::parse_owned_snat_state(
            with_two_interfaces,
            /*expected=*/true,
            {"nwg3", "nwg2"},
            0x00FF0000u) == OwnedSnatState::missing);

  auto missing = healthy;
  missing["nftables"].erase(2);
  missing["nftables"].erase(1);
  CHECK(T::parse_owned_snat_state(
            missing,
            /*expected=*/true) == OwnedSnatState::missing);
  CHECK(T::parse_owned_snat_state(
            missing,
            /*expected=*/false) == OwnedSnatState::healthy);

  auto malformed = healthy;
  malformed["nftables"][1]["chain"]["hook"] = "prerouting";
  CHECK(T::parse_owned_snat_state(
            malformed,
            /*expected=*/true) == OwnedSnatState::missing);

  auto empty_chain = healthy;
  empty_chain["nftables"].erase(2);
  CHECK(T::parse_owned_snat_state(
            empty_chain,
            /*expected=*/true) == OwnedSnatState::missing);

  CHECK(T::parse_owned_snat_state(
            nlohmann::json::object(),
            /*expected=*/true) ==
        OwnedSnatState::unknown);
  CHECK(T::parse_owned_snat_state(
            nlohmann::json{{"nftables", nlohmann::json::array()}},
            /*expected=*/false) ==
        OwnedSnatState::unknown);
}

TEST_CASE("nft owned SNAT inspection uses a short maintenance timeout") {
  const auto [timeout, kill_grace] = T::owned_snat_inspect_timeouts();
  CHECK(timeout == std::chrono::seconds{2});
  CHECK(kill_grace == std::chrono::milliseconds{500});
}

TEST_CASE("build_rule_add_commands: internal VPN bypass precedes conntrack restore and classification") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_inbound_interfaces = {"nwg0", "nwg1"};
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto cmds = T::build_rule_add_commands(
      prefilter,
      {mark_rule("myset", AF_INET, 0x00120000)},
      /*register_merge=*/true);

  REQUIRE(cmds.is_array());
  REQUIRE(cmds.size() >= 4);
  const auto& bypass = cmds[0]["add"]["rule"];
  CHECK(bypass["chain"] == "prerouting");
  CHECK(bypass["expr"][0]["match"]["left"]["meta"]["key"] == "iifname");
  CHECK(bypass["expr"][0]["match"]["right"]["set"][0] == "nwg0");
  CHECK(bypass["expr"][0]["match"]["right"]["set"][1] == "nwg1");
  CHECK(bypass["expr"][2].contains("accept"));

  const auto& restore = cmds[1]["add"]["rule"];
  CHECK(restore["expr"][0]["match"]["left"]["ct"]["key"] == "direction");

  bool found_classification = false;
  for (size_t i = 2; i < cmds.size(); ++i) {
    const auto& rule = cmds[i]["add"]["rule"];
    if (rule["chain"] != "prerouting") {
      continue;
    }
    const auto serialized = rule["expr"].dump();
    if (serialized.find("@myset") != std::string::npos) {
      found_classification = true;
      break;
    }
  }
  CHECK(found_classification);
}

TEST_CASE("nft DNS redirect bypasses internal VPN interfaces first") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_inbound_interfaces = {"nwg0"};

  const auto commands = T::build_dns_redirect_rules_json(prefilter);
  REQUIRE(commands.is_array());
  REQUIRE(commands.size() == 3);

  const auto& bypass = commands[0]["add"]["rule"];
  CHECK(bypass["chain"] == "dns_redirect");
  CHECK(bypass["expr"][0]["match"]["left"]["meta"]["key"] == "iifname");
  CHECK(bypass["expr"][0]["match"]["right"] == "nwg0");
  CHECK(bypass["expr"][2].contains("accept"));

  for (size_t i = 1; i < commands.size(); ++i) {
    const auto& expr = commands[i]["add"]["rule"]["expr"];
    CHECK(expr.back().contains("redirect"));
  }
}

TEST_CASE("nft exact UDP peer 53 bypasses DNS redirect") {
  const std::map<std::string, std::pair<int, uint32_t>> peer_sets{
      {"kpbr4_call_peer", {AF_INET, 90U}},
      {"kpbr6_call_peer", {AF_INET6, 90U}}};
  const auto commands =
      T::build_dns_redirect_rules_json({}, peer_sets);
  REQUIRE(commands.is_array());
  REQUIRE(commands.size() == 4U);

  for (std::size_t index = 0U; index < 2U; ++index) {
    const auto& expr = commands[index]["add"]["rule"]["expr"];
    const auto serialized = expr.dump();
    CHECK(serialized.find("@kpbr") != std::string::npos);
    CHECK(serialized.find("\"dport\"") != std::string::npos);
    CHECK(serialized.find("53") != std::string::npos);
    CHECK(expr.back().contains("accept"));
  }
  for (std::size_t index = 2U; index < commands.size(); ++index) {
    CHECK(commands[index]["add"]["rule"]["expr"].back().contains(
        "redirect"));
  }
}

TEST_CASE("nft service pools bypass before conntrack and extend route scope") {
  FirewallGlobalPrefilter prefilter;
  prefilter.inbound_interfaces =
      std::vector<std::string>{"br0"};
  prefilter.include_source_cidrs_v4 = {"172.20.8.0/23"};
  prefilter.bypass_source_selectors_v4 = {
      {"br0", "172.16.1.0/24"}};
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto commands = T::build_rule_add_commands(
      prefilter,
      {mark_rule("myset", AF_INET, 0x00120000)},
      /*register_merge=*/true);
  REQUIRE(commands.is_array());
  REQUIRE(commands.size() >= 7);

  const auto bypass_dump =
      commands[0]["add"]["rule"]["expr"].dump();
    CHECK(bypass_dump.find("172.16.1.0") != std::string::npos);
    CHECK(bypass_dump.find("\"saddr\"") != std::string::npos);
    CHECK(bypass_dump.find("\"iifname\"") != std::string::npos);
    CHECK(bypass_dump.find("br0") != std::string::npos);

  bool found_ipv4_guard = false;
  bool found_ipv6_guard = false;
  bool found_classification_after_guard = false;
  for (std::size_t index = 1; index < commands.size(); ++index) {
    const auto serialized =
        commands[index]["add"]["rule"]["expr"].dump();
    if (serialized.find("\"nfproto\"") != std::string::npos &&
        serialized.find("\"ipv4\"") != std::string::npos &&
        serialized.find("172.20.8.0") != std::string::npos) {
      found_ipv4_guard = true;
    }
    if (serialized.find("\"nfproto\"") != std::string::npos &&
        serialized.find("\"ipv6\"") != std::string::npos) {
      found_ipv6_guard = true;
    }
    if (serialized.find("@myset") != std::string::npos) {
      found_classification_after_guard =
          found_ipv4_guard && found_ipv6_guard;
    }
  }
  CHECK(found_ipv4_guard);
  CHECK(found_ipv6_guard);
  CHECK(found_classification_after_guard);
}

TEST_CASE("nft DNS redirect applies service include and bypass source pools") {
  FirewallGlobalPrefilter prefilter;
  prefilter.inbound_interfaces =
      std::vector<std::string>{"br0"};
  prefilter.include_source_cidrs_v4 = {"172.20.8.0/23"};
  prefilter.bypass_source_selectors_v4 = {
      {"xfrms1", "172.16.1.0/24"}};

  const auto commands =
      T::build_dns_redirect_rules_json(prefilter);
  REQUIRE(commands.is_array());
  REQUIRE(commands.size() == 5);
    CHECK(commands[0].dump().find("172.16.1.0") !=
          std::string::npos);
    CHECK(commands[0].dump().find("\"iifname\"") !=
          std::string::npos);
    CHECK(commands[0].dump().find("xfrms1") !=
          std::string::npos);
  CHECK(commands[1].dump().find("172.20.8.0") !=
        std::string::npos);
  CHECK(commands[2].dump().find("\"ipv6\"") !=
        std::string::npos);
  CHECK(commands[3]["add"]["rule"]["expr"].back().contains(
      "redirect"));
  CHECK(commands[4]["add"]["rule"]["expr"].back().contains(
      "redirect"));
}

TEST_CASE(
    "nft addressless IKE bypass affects DNS redirect but not routing") {
  FirewallGlobalPrefilter prefilter;
  prefilter.dns_redirect_bypass_source_selectors_v4 = {
      {"xfrms1", "172.20.8.0/23"}};

  const auto dns = T::build_dns_redirect_rules_json(prefilter);
  REQUIRE(dns.is_array());
  REQUIRE_FALSE(dns.empty());
  const auto first_rule = dns.front().dump();
  CHECK(first_rule.find("xfrms1") != std::string::npos);
  CHECK(first_rule.find("172.20.8.0") != std::string::npos);
  CHECK(first_rule.find("\"accept\"") != std::string::npos);

  std::size_t first_redirect = dns.size();
  for (std::size_t index = 0; index < dns.size(); ++index) {
    if (dns[index].dump().find("\"redirect\"") !=
        std::string::npos) {
      first_redirect = index;
      break;
    }
  }
  REQUIRE(first_redirect < dns.size());
  CHECK(first_redirect > 0U);

  const auto routing = T::build_rule_add_commands(
      prefilter,
      {mark_rule("myset", AF_INET, 0x00120000)},
      /*register_merge=*/true);
  CHECK(routing.dump().find("xfrms1") == std::string::npos);
  CHECK(routing.dump().find("172.20.8.0") == std::string::npos);
  CHECK(routing.dump().find("@myset") != std::string::npos);
}

TEST_CASE(
    "nft OpenConnect local DNS exceptions precede global redirects and stay "
    "destination-scoped") {
  FirewallGlobalPrefilter prefilter;
  prefilter.dns_redirect_local_destination_selectors_v4 = {
      {"oc7", "192.168.77.1/32"}};
  prefilter.dns_redirect_local_destination_selectors_v6 = {
      {"oc8", "2001:db8:77::1/128"}};

  const auto dns = T::build_dns_redirect_rules_json(prefilter);
  REQUIRE(dns.is_array());
  REQUIRE(dns.size() == 6U);

  std::size_t first_redirect = dns.size();
  std::size_t ipv4_bypass_count = 0U;
  std::size_t ipv6_bypass_count = 0U;
  for (std::size_t index = 0; index < dns.size(); ++index) {
    const auto serialized = dns[index].dump();
    if (serialized.find("\"redirect\"") != std::string::npos) {
      first_redirect = std::min(first_redirect, index);
    }
    if (serialized.find("192.168.77.1") != std::string::npos) {
      ++ipv4_bypass_count;
      CHECK(serialized.find("oc7") != std::string::npos);
      CHECK(serialized.find("\"daddr\"") != std::string::npos);
      CHECK(serialized.find("\"accept\"") != std::string::npos);
      CHECK(first_redirect == dns.size());
    }
    if (serialized.find("2001:db8:77::1") != std::string::npos) {
      ++ipv6_bypass_count;
      CHECK(serialized.find("oc8") != std::string::npos);
      CHECK(serialized.find("\"daddr\"") != std::string::npos);
      CHECK(serialized.find("\"accept\"") != std::string::npos);
      CHECK(first_redirect == dns.size());
    }
  }
  CHECK(ipv4_bypass_count == 2U);
  CHECK(ipv6_bypass_count == 2U);
  REQUIRE(first_redirect < dns.size());
  CHECK(first_redirect == 4U);
}

TEST_CASE("nft pooled VPN bypass fails closed without exact ingress") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_source_selectors_v4 = {
      {"", "172.16.1.0/24"}};

  const auto routing = T::build_rule_add_commands(
      prefilter,
      {mark_rule("myset", AF_INET, 0x00120000)},
      /*register_merge=*/true);
  const auto dns = T::build_dns_redirect_rules_json(prefilter);
  CHECK(routing.dump().find("172.16.1.0") == std::string::npos);
  CHECK(dns.dump().find("172.16.1.0") == std::string::npos);
}

TEST_CASE(
    "nft bridged SSTP bypass remains fail closed without an exact "
    "inet prerouting bridge-port selector") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_bridge_source_selectors_v4 = {
      {"br1", "sstp-br-link", "172.16.1.0/24"}};

  const auto document =
      T::build_bridge_filter_document(prefilter).dump();
  CHECK(document.find("\"ibrname\"") == std::string::npos);
  CHECK(document.find("\"sdifname\"") == std::string::npos);
  CHECK(document.find("sstp-br-link") == std::string::npos);
  CHECK(document.find("172.16.1.0") == std::string::npos);
  // Only the unsafe bypass is omitted. Normal routing remains in the same
  // transaction instead of silently disabling the whole apply.
  CHECK(document.find("@sstp_test") != std::string::npos);
}

TEST_CASE("nft modern mark merge uses numeric direction and preserves foreign bits") {
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto cmds = T::build_rule_add_commands(
      prefilter,
      {mark_rule("myset", AF_INET, 0x00120000)},
      /*register_merge=*/true);

  REQUIRE(cmds.is_array());
  REQUIRE(cmds.size() == 5);

  const auto& restore = cmds[0]["add"]["rule"];
  CHECK(restore["chain"] == "prerouting");
  CHECK(restore["expr"][0]["match"]["left"]["ct"]["key"] == "direction");
  CHECK(restore["expr"][0]["match"]["right"] == 0);
  CHECK(restore["expr"][1]["match"]["left"]["&"][0]["ct"]["key"] == "mark");
  CHECK(restore["expr"][1]["match"]["left"]["&"][1] == 0x00FF0000u);
  const auto& restored_value = restore["expr"][2]["mangle"]["value"];
  CHECK(restored_value["|"][0]["&"][0]["meta"]["key"] == "mark");
  CHECK(restored_value["|"][0]["&"][1] == 0xFF00FFFFu);
  CHECK(restored_value["|"][1]["&"][0]["ct"]["key"] == "mark");
  CHECK(restored_value["|"][1]["&"][1] == 0x00FF0000u);

  const auto& restored_return = cmds[1]["add"]["rule"];
  CHECK(restored_return["chain"] == "prerouting");
  CHECK(restored_return["expr"][0]["match"]["right"] == 0);
  CHECK(restored_return["expr"][1]["match"]["left"]["&"][0]["meta"]["key"] ==
        "mark");
  CHECK(restored_return["expr"][3].contains("accept"));

  const auto& classify = cmds[2]["add"]["rule"]["expr"];
  REQUIRE(classify.size() == 5);
  CHECK(classify[2]["mangle"]["key"]["meta"]["key"] == "mark");
  const auto& saved_value = classify[3]["mangle"]["value"];
  CHECK(classify[3]["mangle"]["key"]["ct"]["key"] == "mark");
  CHECK(saved_value["|"][0]["&"][0]["ct"]["key"] == "mark");
  CHECK(saved_value["|"][0]["&"][1] == 0xFF00FFFFu);
  CHECK(saved_value["|"][1]["&"][0]["meta"]["key"] == "mark");
  CHECK(saved_value["|"][1]["&"][1] == 0x00FF0000u);
  CHECK(classify[4].contains("accept"));

  CHECK(cmds[3]["add"]["rule"]["chain"] == "output");
  CHECK(cmds[4]["add"]["rule"]["chain"] == "output");
}

TEST_CASE("C5 legacy nft retains configured old leaf before new classifiers in both scopes") {
  constexpr uint32_t old_mark = 0x00120000U;
  constexpr uint32_t new_mark = 0x00340000U;
  constexpr uint32_t mask = 0x00ff0000U;
  int family = AF_INET;
  SUBCASE("IPv4") {}
  SUBCASE("IPv6") { family = AF_INET6; }
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = mask;
  prefilter.configured_outbound_marks = {old_mark, new_mark};
  FirewallRuleCriteria criteria;
  criteria.family = family;
  auto forwarded = mark_rule("new_leaf", family, new_mark, criteria);
  auto output = mark_rule("", family, new_mark | kRouterOriginMark, criteria);
  output.output = true;
  // A remains configured but is no longer used by any current classifier.
  const auto commands = T::build_rule_add_commands(
      prefilter, {forwarded, output}, /*register_merge=*/false);
  REQUIRE(commands.size() == 6U);
  for (const std::size_t offset : {0U, 3U}) {
    const auto& restored = commands[offset]["add"]["rule"];
    CHECK(restored["chain"] == (offset == 0U ? "prerouting" : "output"));
    const auto& expr = restored["expr"];
    CHECK(expr[0]["match"]["left"]["ct"]["key"] == "direction");
    CHECK(expr[0]["match"]["right"] == 0);
    CHECK(expr[1]["match"]["left"]["&"][1] == mask);
    CHECK(expr[1]["match"]["right"] == old_mark);
    const auto& restored_value = expr[2]["mangle"]["value"]["|"];
    CHECK(restored_value[0]["&"][0]["meta"]["key"] == "mark");
    CHECK(restored_value[0]["&"][1] == ~mask);
    CHECK(restored_value[1] == old_mark);
    CHECK(expr[4].contains("accept"));
    // Constant restoration changes only owned bits, including outgoing
    // router-originated DNS whose packet mark includes the router bit.
    constexpr uint32_t incoming_mark = 0xa5000003U;
    const auto preserved = (incoming_mark & restored_value[0]["&"][1].get<uint32_t>()) |
        restored_value[1].get<uint32_t>();
    CHECK((preserved & ~mask) == incoming_mark);
    CHECK((preserved & mask) == old_mark);
    CHECK(commands[offset + 1]["add"]["rule"]["expr"][1]["match"]["right"] == new_mark);
    CHECK(commands[offset + 2]["add"]["rule"]["chain"] == restored["chain"]);
    CHECK(commands[offset + 2]["add"]["rule"]["expr"].dump().find("nfproto") != std::string::npos);
  }
}

TEST_CASE("C5 legacy nft normalizes configured marks without retaining removed history") {
  constexpr uint32_t old_mark = 0x00120000U;
  constexpr uint32_t new_mark = 0x00340000U;
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00ff0000U;
  prefilter.configured_outbound_marks = {
      old_mark, old_mark | 0xa1000003U, new_mark, new_mark, 0U, 0xa1000003U};
  const auto current = mark_rule("new_leaf", AF_INET6, new_mark);
  const auto commands = T::build_rule_add_commands(prefilter, {current}, false);
  // Two unique normalized marks in both scopes and one pending classifier.
  REQUIRE(commands.size() == 5U);
  CHECK(commands[0]["add"]["rule"]["expr"][1]["match"]["right"] == old_mark);
  CHECK(commands[1]["add"]["rule"]["expr"][1]["match"]["right"] == new_mark);
  CHECK(commands[3]["add"]["rule"]["expr"][1]["match"]["right"] == old_mark);
  CHECK(commands[4]["add"]["rule"]["expr"][1]["match"]["right"] == new_mark);
  prefilter.configured_outbound_marks = {new_mark, 0U, 0xa1000003U};
  const auto after_removal = T::build_rule_add_commands(prefilter, {current}, false);
  REQUIRE(after_removal.size() == 3U);
  CHECK(after_removal[0]["add"]["rule"]["expr"][1]["match"]["right"] == new_mark);
  CHECK(after_removal[2]["add"]["rule"]["expr"][1]["match"]["right"] == new_mark);
  // Hints supplement, not replace, marks required by a current classifier.
  prefilter.configured_outbound_marks = {old_mark};
  const auto pending_union = T::build_rule_add_commands(prefilter, {current}, false);
  REQUIRE(pending_union.size() == 4U);
  CHECK(pending_union[0]["add"]["rule"]["expr"][1]["match"]["right"] == old_mark);
  CHECK(pending_union[1]["add"]["rule"]["expr"][1]["match"]["right"] == new_mark);
  CHECK(pending_union[3]["add"]["rule"]["chain"] == "output");
  CHECK(pending_union[3]["add"]["rule"]["expr"][1]["match"]["right"] == old_mark);
}

TEST_CASE("C5 configured marks do not alter modern or disabled conntrack restoration") {
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00ff0000U;
  bool register_merge = false;
  SUBCASE("modern register merge") { register_merge = true; }
  SUBCASE("restoration disabled") { prefilter.restore_conntrack_mark = false; }
  SUBCASE("owned mask disabled") { prefilter.conntrack_mark_mask = 0U; }
  auto output = mark_rule("", AF_INET6, 0x00340000U | kRouterOriginMark);
  output.output = true;
  const std::vector<Rule> rules{mark_rule("current", AF_INET, 0x00340000U), output};
  const auto baseline = T::build_rule_add_commands(prefilter, rules, register_merge);
  prefilter.configured_outbound_marks = {0x00120000U, 0x00340000U, 0U};
  CHECK(T::build_rule_add_commands(prefilter, rules, register_merge) == baseline);
}

TEST_CASE("nft legacy mark merge uses constants and deduplicates restore marks") {
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto cmds = T::build_rule_add_commands(
      prefilter,
      {
          mark_rule("first", AF_INET, 0x00120000),
          mark_rule("duplicate", AF_INET, 0x00120000),
          mark_rule("second", AF_INET, 0x00340000),
      },
      /*register_merge=*/false);

  // Two unique restore marks followed by the three classification rules.
  REQUIRE(cmds.size() == 5);
  for (size_t i = 0; i < 2; ++i) {
    const auto& restore = cmds[i]["add"]["rule"];
    CHECK(restore["chain"] == "prerouting");
    CHECK(restore["expr"][0]["match"]["right"] == 0);
    CHECK(restore["expr"][1]["match"]["op"] == "==");
    const auto& restored_value = restore["expr"][2]["mangle"]["value"];
    CHECK(restored_value["|"][0]["&"][0]["meta"]["key"] == "mark");
    CHECK(restored_value["|"][0]["&"][1] == 0xFF00FFFFu);
    CHECK(restored_value["|"][1].is_number_unsigned());
    CHECK(restore["expr"][4].contains("accept"));
  }
  CHECK(cmds[0]["add"]["rule"]["expr"][1]["match"]["right"] == 0x00120000u);
  CHECK(cmds[0]["add"]["rule"]["expr"][2]["mangle"]["value"]["|"][1] ==
        0x00120000u);
  CHECK(cmds[1]["add"]["rule"]["expr"][1]["match"]["right"] == 0x00340000u);

  const auto& saved_value =
      cmds[2]["add"]["rule"]["expr"][3]["mangle"]["value"];
  CHECK(cmds[2]["add"]["rule"]["expr"][3]["mangle"]["key"]["ct"]["key"] ==
        "mark");
  CHECK(saved_value["|"][0]["&"][0]["ct"]["key"] == "mark");
  CHECK(saved_value["|"][0]["&"][1] == 0xFF00FFFFu);
  CHECK(saved_value["|"][1] == 0x00120000u);
}

TEST_CASE("nft legacy restore deduplicates marks independently per chain") {
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  auto prerouting = mark_rule("lan", AF_INET, 0x00120000);
  auto output_first = mark_rule("", AF_INET, 0x00340000);
  output_first.output = true;
  auto output_duplicate = output_first;

  const auto cmds = T::build_rule_add_commands(
      prefilter,
      {prerouting, output_first, output_duplicate});

  REQUIRE(cmds.size() == 5);
  CHECK(cmds[0]["add"]["rule"]["chain"] == "prerouting");
  CHECK(cmds[0]["add"]["rule"]["expr"][1]["match"]["right"] == 0x00120000u);
  CHECK(cmds[1]["add"]["rule"]["chain"] == "prerouting");
  CHECK(cmds[2]["add"]["rule"]["chain"] == "output");
  CHECK(cmds[2]["add"]["rule"]["expr"][1]["match"]["right"] == 0x00340000u);
  CHECK(cmds[3]["add"]["rule"]["chain"] == "output");
  CHECK(cmds[4]["add"]["rule"]["chain"] == "output");
}

TEST_CASE("nft skip-marked guards inspect only keen-pbr-owned mark bits") {
  FirewallGlobalPrefilter prefilter;
  prefilter.skip_marked_packets = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto cmds = T::build_rule_add_commands(
      prefilter,
      {mark_rule("myset", AF_INET, 0x00120000)});

  REQUIRE(cmds.size() == 3);
  for (const size_t index : {size_t{0}, size_t{2}}) {
    const auto& match = cmds[index]["add"]["rule"]["expr"][0]["match"];
    CHECK(match["left"]["&"][0]["meta"]["key"] == "mark");
    CHECK(match["left"]["&"][1] == 0x00FF0000u);
    CHECK(match["right"] == 0);
  }
}

TEST_CASE("nft register-merge capability probe checks both merge directions") {
  const auto doc = T::build_register_merge_probe_document();
  REQUIRE(doc["nftables"].is_array());
  REQUIRE(doc["nftables"].size() == 4);
  const auto& expr = doc["nftables"][3]["add"]["rule"]["expr"];
  REQUIRE(expr.size() == 2);
  CHECK(expr[0]["mangle"]["key"]["meta"]["key"] == "mark");
  CHECK(expr[0]["mangle"]["value"]["|"][1]["&"][0]["ct"]["key"] == "mark");
  CHECK(expr[1]["mangle"]["key"]["ct"]["key"] == "mark");
  CHECK(expr[1]["mangle"]["value"]["|"][1]["&"][0]["meta"]["key"] == "mark");
}

TEST_CASE("nft mark-merge capability result is cached for backend lifetime") {
  int supported_calls = 0;
  CHECK(T::resolve_register_merge_mode(
      [&supported_calls] {
        ++supported_calls;
        return true;
      },
      3));
  CHECK(supported_calls == 1);

  int rejected_calls = 0;
  CHECK_FALSE(T::resolve_register_merge_mode(
      [&rejected_calls] {
        ++rejected_calls;
        return false;
      },
      3));
  CHECK(rejected_calls == 1);
}

TEST_CASE("nft mark-merge capability errors fall back to legacy mode") {
  int calls = 0;
  CHECK_FALSE(T::resolve_register_merge_mode(
      [&calls]() -> bool {
        ++calls;
        throw std::runtime_error("probe timed out");
      },
      2));
  CHECK(calls == 1);
}

TEST_CASE("build_rule_add_commands: config-derived prefilter omits interface guard when inbound list is empty") {
  auto cfg = parse_valid_config(R"({
    "outbounds":[
      {"tag":"wan","type":"interface","interface":"eth0","gateway":"192.0.2.1"}
    ],
    "lists":{
      "local":{"ip_cidrs":["192.168.0.0/16"]}
    },
    "route":{
      "inbound_interfaces":[],
      "rules":[
        {"list":["local"],"outbound":"wan"}
      ]
    }
  })");

  const auto cmds = T::build_rule_add_commands(
      build_firewall_global_prefilter(cfg),
      {mark_rule("myset", AF_INET, 256)});

  REQUIRE(cmds.is_array());
  // + output-chain skip-marked prefilter at the tail.
  REQUIRE(cmds.size() == 4);
  CHECK(cmds[0]["add"]["rule"]["expr"][0]["match"]["op"] == "in");
  CHECK(cmds[0]["add"]["rule"]["expr"][0]["match"]["left"]["ct"]["key"] == "status");
  CHECK(cmds[1]["add"]["rule"]["expr"][0]["match"]["left"]["meta"]["key"] == "mark");
  CHECK(cmds[2]["add"]["rule"]["expr"][0]["match"]["right"] == "@myset");
  CHECK(cmds[3]["add"]["rule"]["chain"] == "output");
}

TEST_CASE("build_rule_add_commands: config-derived prefilter inserts interface guard before route rule") {
  auto cfg = parse_valid_config(R"({
    "outbounds":[
      {"tag":"wan","type":"interface","interface":"eth0","gateway":"192.0.2.1"}
    ],
    "lists":{
      "local":{"ip_cidrs":["192.168.0.0/16"]}
    },
    "route":{
      "inbound_interfaces":["br0"],
      "rules":[
        {"list":["local"],"outbound":"wan"}
      ]
    }
  })");

  const auto cmds = T::build_rule_add_commands(
      build_firewall_global_prefilter(cfg),
      {mark_rule("myset", AF_INET, 256)});

  REQUIRE(cmds.is_array());
  // + output-chain skip-marked prefilter at the tail.
  REQUIRE(cmds.size() == 5);
  CHECK(cmds[1]["add"]["rule"]["expr"][0]["match"]["left"]["meta"]["key"] == "mark");
  CHECK(cmds[2]["add"]["rule"]["expr"][0]["match"]["left"]["meta"]["key"] == "iifname");
  CHECK(cmds[2]["add"]["rule"]["expr"][0]["match"]["right"] == "br0");
  CHECK(cmds[3]["add"]["rule"]["expr"][0]["match"]["right"] == "@myset");
  CHECK(cmds[4]["add"]["rule"]["chain"] == "output");
}

TEST_CASE("C1 nft selector-only family marks retain conntrack leaf identity") {
  FirewallRuleCriteria criteria;
  criteria.family = AF_INET6;
  criteria.proto = L4Proto::Tcp;
  criteria.dst_port = "443";
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00ff0000U;
  const auto commands = T::build_rule_add_commands_via_create_mark_rule(
      0x20000, criteria, 0x00ff0000U, prefilter);
  unsigned family_rules = 0;
  for (const auto& command : commands) {
    const auto body = command.dump();
    if (body.find("nfproto") == std::string::npos) continue;
    ++family_rules;
    CHECK(body.find("ipv6") != std::string::npos);
    CHECK(body.find("ipv4") == std::string::npos);
    CHECK(body.find("131072") != std::string::npos);
    CHECK(body.find("\"ct\":{\"key\":\"mark\"}") != std::string::npos);
  }
  CHECK(family_rules == 1U);
  FirewallRuleCriteria family_only;
  family_only.family = AF_INET6;
  CHECK_FALSE(family_only.has_rule_selector());
  CHECK(family_only.empty());
}

TEST_CASE("create_mark_rule: port-only tcp/udp rule emits one tcp and one udp entry") {
  FirewallRuleCriteria criteria;
  criteria.proto = L4Proto::TcpUdp;
  criteria.src_port = "1111";

  const auto cmds =
      T::build_rule_add_commands_via_create_mark_rule(0x10000, criteria);

  REQUIRE(cmds.is_array());
  REQUIRE(cmds.size() == 2);
  CHECK(cmds[0]["add"]["rule"]["expr"][0]["match"]["right"] == "tcp");
  CHECK(cmds[0]["add"]["rule"]["expr"][1]["match"]["right"] == 1111);
  CHECK(cmds[1]["add"]["rule"]["expr"][0]["match"]["right"] == "udp");
  CHECK(cmds[1]["add"]["rule"]["expr"][1]["match"]["right"] == 1111);
}

// =============================================================================
// build_mark_rule_json tests
// =============================================================================

TEST_CASE("build_mark_rule_json: IPv4 mark rule") {
  auto j = T::build_mark_rule_json("myset", AF_INET, 256);
  const auto &expr = j["add"]["rule"]["expr"];

  CHECK(expr[0]["match"]["left"]["payload"]["protocol"] == "ip");
  CHECK(expr[0]["match"]["left"]["payload"]["field"] == "daddr");
  CHECK(expr[0]["match"]["right"] == "@myset");
  CHECK(expr[1].contains("counter"));
  CHECK(expr[2]["mangle"]["key"]["meta"]["key"] == "mark");
  CHECK(expr[2]["mangle"]["value"] == 256);
  CHECK(expr[3].contains("accept"));
}

TEST_CASE("build_mark_rule_json: IPv6 mark rule") {
  auto j = T::build_mark_rule_json("v6set", AF_INET6, 512);
  CHECK(j["add"]["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] ==
        "ip6");
}

TEST_CASE("build_mark_rule_json: zero fwmark is valid") {
  auto j = T::build_mark_rule_json("zeroset", AF_INET, 0);
  CHECK(j["add"]["rule"]["expr"][2]["mangle"]["value"] == 0);
  CHECK(j["add"]["rule"]["expr"][3].contains("accept"));
}

TEST_CASE("build_mark_rule_json: masked mark rule preserves non-fwmark bits") {
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x00010000, {},
                                   0x00FF0000);
  const auto& value = j["add"]["rule"]["expr"][2]["mangle"]["value"];
  CHECK(value["|"][0]["&"][0]["meta"]["key"] == "mark");
  CHECK(value["|"][0]["&"][1] == 0xFF01FFFFu);
  CHECK(value["|"][1] == 0x00010000u);
}

TEST_CASE("build_rule_add_commands: skip_marked_packets prefilter can be disabled") {
  FirewallGlobalPrefilter prefilter;
  prefilter.skip_established_or_dnat = true;
  prefilter.skip_marked_packets = false;

  const auto cmds = T::build_rule_add_commands(prefilter,
                                               {mark_rule("myset", AF_INET, 256)});
  REQUIRE(cmds.is_array());
  REQUIRE(cmds.size() == 2);
  CHECK(cmds[0]["add"]["rule"]["expr"][0]["match"]["left"]["ct"]["key"] == "status");
  CHECK(cmds[1]["add"]["rule"]["expr"][0]["match"]["right"] == "@myset");
}

// =============================================================================
// build_drop_rule_json tests
// =============================================================================

TEST_CASE("build_drop_rule_json: IPv4 drop rule") {
  auto j = T::build_drop_rule_json("blacklist", AF_INET);
  const auto &expr = j["add"]["rule"]["expr"];

  CHECK(expr[0]["match"]["left"]["payload"]["protocol"] == "ip");

  bool has_drop = false, has_mangle = false;
  for (const auto &e : expr) {
    if (e.contains("drop"))
      has_drop = true;
    if (e.contains("mangle"))
      has_mangle = true;
  }
  CHECK(has_drop);
  CHECK_FALSE(has_mangle);
}

TEST_CASE("build_drop_rule_json: IPv6 drop rule") {
  auto j = T::build_drop_rule_json("v6bl", AF_INET6);
  CHECK(j["add"]["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] ==
        "ip6");

  bool has_drop = false;
  for (const auto &e : j["add"]["rule"]["expr"]) {
    if (e.contains("drop"))
      has_drop = true;
  }
  CHECK(has_drop);
}

TEST_CASE("build_pass_rule_json: IPv4 pass rule") {
  auto j = T::build_pass_rule_json("allowlist", AF_INET);
  const auto &expr = j["add"]["rule"]["expr"];

  bool has_accept = false, has_drop = false, has_mangle = false;
  for (const auto &e : expr) {
    if (e.contains("accept"))
      has_accept = true;
    if (e.contains("drop"))
      has_drop = true;
    if (e.contains("mangle"))
      has_mangle = true;
  }
  CHECK(has_accept);
  CHECK_FALSE(has_drop);
  CHECK_FALSE(has_mangle);
}

// =============================================================================
// build_elements_json tests
// =============================================================================

TEST_CASE("build_elements_json: correct set name, table, and elements") {
  nlohmann::json elems = nlohmann::json::array({
      "10.0.0.1",
      "10.0.0.2",
  });
  auto j = T::build_elements_json("myset", elems);
  const auto &elem = j["add"]["element"];
  CHECK(elem["family"] == "inet");
  CHECK(elem["table"] == "KeenPbrTable");
  CHECK(elem["name"] == "myset");
  CHECK(elem["elem"] == elems);
}

TEST_CASE("build_elements_json: IPv6 element is emitted as a plain string") {
  nlohmann::json elems = nlohmann::json::array({
      "2a00:1450:4010:c1e::8a",
  });

  auto j = T::build_elements_json("myset6", elems);
  const auto &elem = j["add"]["element"]["elem"][0];

  CHECK(elem == "2a00:1450:4010:c1e::8a");
}

TEST_CASE("NftBatchVisitor: CIDR element is emitted as nft prefix JSON") {
  nlohmann::json elems = nlohmann::json::array();
  NftBatchVisitor v(elems, "myset");

  v.on_entry(EntryType::Cidr, "10.0.0.0/24");

  REQUIRE(elems.size() == 1);
  REQUIRE(elems[0].contains("prefix"));
  CHECK(elems[0]["prefix"]["addr"] == "10.0.0.0");
  CHECK(elems[0]["prefix"]["len"] == 24);
}

TEST_CASE("NftBatchVisitor: IPv6 CIDR element is emitted as nft prefix JSON") {
  nlohmann::json elems = nlohmann::json::array();
  NftBatchVisitor v(elems, "myset6");

  v.on_entry(EntryType::Cidr, "2001:db8::/32");

  REQUIRE(elems.size() == 1);
  REQUIRE(elems[0].contains("prefix"));
  CHECK(elems[0]["prefix"]["addr"] == "2001:db8::");
  CHECK(elems[0]["prefix"]["len"] == 32);
}

TEST_CASE("NftBatchVisitor: plain IP element remains a string") {
  nlohmann::json elems = nlohmann::json::array();
  NftBatchVisitor v(elems, "myset");

  v.on_entry(EntryType::Ip, "10.0.1.3");

  REQUIRE(elems.size() == 1);
  CHECK(elems[0] == "10.0.1.3");
}

// =============================================================================
// Schema validity tests
// =============================================================================

TEST_CASE("full document structure: top-level key is nftables array") {
  nlohmann::json doc;
  auto &arr = doc["nftables"];
  arr = nlohmann::json::array();
  arr.push_back({{"metainfo", {{"json_schema_version", 1}}}});
  arr.push_back(T::build_table_json());
  arr.push_back(
      {{"flush",
        {{"table", {{"family", "inet"}, {"name", "KeenPbrTable"}}}}}});
  arr.push_back(T::build_chain_json());

  CHECK(doc.contains("nftables"));
  CHECK(doc["nftables"].is_array());
}

TEST_CASE("each command object has expected top-level key") {
  nlohmann::json meta = {{"metainfo", {{"json_schema_version", 1}}}};
  CHECK(meta.contains("metainfo"));

  auto add_table = T::build_table_json();
  CHECK(add_table.contains("add"));
  CHECK(add_table["add"].contains("table"));

  nlohmann::json flush = {
      {"flush", {{"table", {{"family", "inet"}, {"name", "KeenPbrTable"}}}}}};
  CHECK(flush.contains("flush"));
  CHECK(flush["flush"].contains("table"));

  auto chain = T::build_chain_json();
  CHECK(chain.contains("add"));
  CHECK(chain["add"].contains("chain"));

  auto delete_chain = T::build_delete_chain_json();
  CHECK(delete_chain.contains("delete"));
  CHECK(delete_chain["delete"].contains("chain"));
  CHECK(delete_chain["delete"]["chain"]["name"] == "prerouting");

  auto set_j = T::build_set_json("s", "ipv4_addr", 0);
  CHECK(set_j.contains("add"));
  CHECK(set_j["add"].contains("set"));

  auto rule_j = T::build_mark_rule_json("s", AF_INET, 1);
  CHECK(rule_j.contains("add"));
  CHECK(rule_j["add"].contains("rule"));

  auto elem_j = T::build_elements_json("s", nlohmann::json::array({"1.2.3.4"}));
  CHECK(elem_j.contains("add"));
  CHECK(elem_j["add"].contains("element"));
}

// =============================================================================
// build_port_match_exprs tests
// =============================================================================

TEST_CASE("build_port_match_exprs: empty filter → empty array") {
  auto exprs = T::build_port_match_exprs("", "", "");
  CHECK(exprs.is_array());
  CHECK(exprs.empty());
}

TEST_CASE("build_port_match_exprs: proto only → l4proto match") {
  auto exprs = T::build_port_match_exprs("tcp", "", "");
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["left"]["meta"]["key"] == "l4proto");
  CHECK(exprs[0]["match"]["right"] == "tcp");
}

TEST_CASE("build_port_match_exprs: tcp + single dest_port → port integer") {
  auto exprs = T::build_port_match_exprs("tcp", "", "443");
  REQUIRE(exprs.size() == 2);
  CHECK(exprs[0]["match"]["left"]["meta"]["key"] == "l4proto");
  CHECK(exprs[1]["match"]["left"]["payload"]["field"] == "dport");
  CHECK(exprs[1]["match"]["right"] == 443);
}

TEST_CASE("build_port_match_exprs: udp + port range → range JSON") {
  auto exprs = T::build_port_match_exprs("udp", "", "8000-9000");
  REQUIRE(exprs.size() == 2);
  const auto &rhs = exprs[1]["match"]["right"];
  CHECK(rhs.contains("range"));
  CHECK(rhs["range"][0] == 8000);
  CHECK(rhs["range"][1] == 9000);
}

TEST_CASE("build_port_match_exprs: port list → set JSON") {
  auto exprs = T::build_port_match_exprs("tcp", "", "80,443");
  REQUIRE(exprs.size() == 2);
  const auto &rhs = exprs[1]["match"]["right"];
  CHECK(rhs.contains("set"));
  CHECK(rhs["set"][0] == 80);
  CHECK(rhs["set"][1] == 443);
}

TEST_CASE("build_port_match_exprs: src_port + dest_port → two port exprs") {
  auto exprs = T::build_port_match_exprs("tcp", "1024", "443");
  // l4proto + sport + dport
  REQUIRE(exprs.size() == 3);
  CHECK(exprs[1]["match"]["left"]["payload"]["field"] == "sport");
  CHECK(exprs[2]["match"]["left"]["payload"]["field"] == "dport");
}

// =============================================================================
// build_mark_rule_json with proto/port filter tests
// =============================================================================

TEST_CASE(
    "build_mark_rule_json: tcp + dest_port=443 → port match expr present") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "443";
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100, f);
  const auto &expr = j["add"]["rule"]["expr"];
  // expr[0]=daddr match, expr[1]=l4proto, expr[2]=dport, expr[3]=counter,
  // expr[4]=mangle
  bool has_dport = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["field"] == "dport") {
      has_dport = true;
    }
  }
  CHECK(has_dport);
}

TEST_CASE("build_mark_rule_json: dscp match expr present") {
  ProtoPortFilter f;
  f.dscp = 46;
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100, f);
  const auto &expr = j["add"]["rule"]["expr"];
  bool has_dscp = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["protocol"] == "ip" &&
        e["match"]["left"]["payload"]["field"] == "dscp" &&
        e["match"]["right"] == 46) {
      has_dscp = true;
    }
  }
  CHECK(has_dscp);
}

TEST_CASE("create_mark_rule: dscp-only rule emits IPv4 and IPv6 entries") {
  FirewallRuleCriteria criteria;
  criteria.dscp = 46;
  auto commands = T::build_rule_add_commands_via_create_mark_rule(0x100, criteria);
  REQUIRE(commands.size() == 2);
  CHECK(commands[0]["add"]["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] == "ip");
  CHECK(commands[1]["add"]["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] == "ip6");
}

TEST_CASE("build_mark_rule_json: no filter → no port exprs (regression)") {
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100);
  const auto &expr = j["add"]["rule"]["expr"];
  // Should be exactly 4: daddr match, counter, mangle, accept
  CHECK(expr.size() == 4);
}

TEST_CASE("build_drop_rule_json: no filter → no port exprs (regression)") {
  auto j = T::build_drop_rule_json("bl", AF_INET);
  const auto &expr = j["add"]["rule"]["expr"];
  CHECK(expr.size() == 3);
}

// =============================================================================
// build_addr_match_exprs tests
// =============================================================================

TEST_CASE("build_addr_match_exprs: both empty → empty array") {
  auto exprs = T::build_addr_match_exprs("ip", {}, {});
  CHECK(exprs.is_array());
  CHECK(exprs.empty());
}

TEST_CASE("build_addr_match_exprs: single src_addr → saddr match with string") {
  auto exprs = T::build_addr_match_exprs("ip", {"192.168.10.0/24"}, {});
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["left"]["payload"]["field"] == "saddr");
  CHECK(exprs[0]["match"]["right"]["prefix"]["addr"] == "192.168.10.0");
  CHECK(exprs[0]["match"]["right"]["prefix"]["len"] == 24);
}

TEST_CASE("build_addr_match_exprs: multiple src_addr → saddr match with set") {
  auto exprs =
      T::build_addr_match_exprs("ip", {"192.168.1.0/24", "10.0.0.0/8"}, {});
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["left"]["payload"]["field"] == "saddr");
  CHECK(exprs[0]["match"]["right"].contains("set"));
  CHECK(exprs[0]["match"]["right"]["set"][0]["prefix"]["addr"] == "192.168.1.0");
  CHECK(exprs[0]["match"]["right"]["set"][0]["prefix"]["len"] == 24);
  CHECK(exprs[0]["match"]["right"]["set"][1]["prefix"]["addr"] == "10.0.0.0");
  CHECK(exprs[0]["match"]["right"]["set"][1]["prefix"]["len"] == 8);
}

TEST_CASE("build_addr_match_exprs: single dst_addr → daddr match with string") {
  auto exprs = T::build_addr_match_exprs("ip", {}, {"10.0.0.0/8"});
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["left"]["payload"]["field"] == "daddr");
  CHECK(exprs[0]["match"]["right"]["prefix"]["addr"] == "10.0.0.0");
  CHECK(exprs[0]["match"]["right"]["prefix"]["len"] == 8);
}

TEST_CASE("build_addr_match_exprs: src_addr + dst_addr → two match exprs") {
  auto exprs =
      T::build_addr_match_exprs("ip", {"192.168.1.0/24"}, {"8.8.8.0/24"});
  REQUIRE(exprs.size() == 2);
  CHECK(exprs[0]["match"]["left"]["payload"]["field"] == "saddr");
  CHECK(exprs[1]["match"]["left"]["payload"]["field"] == "daddr");
}

TEST_CASE("build_addr_match_exprs: ip6 family → ip6 protocol in payload") {
  auto exprs = T::build_addr_match_exprs("ip6", {"fd00::/8"}, {});
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["left"]["payload"]["protocol"] == "ip6");
}

// =============================================================================
// build_mark_rule_json with src_addr / dest_addr filter tests
// =============================================================================

TEST_CASE("build_mark_rule_json: src_addr → saddr expr present") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.10.0/24"};
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100, f);
  const auto &expr = j["add"]["rule"]["expr"];
  // daddr @set, saddr match, counter, mangle, accept = 5
  CHECK(expr.size() == 5);
  bool has_saddr = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
      e["match"]["left"]["payload"]["field"] == "saddr") {
      has_saddr = true;
      CHECK(e["match"]["right"]["prefix"]["addr"] == "192.168.10.0");
      CHECK(e["match"]["right"]["prefix"]["len"] == 24);
    }
  }
  CHECK(has_saddr);
}

TEST_CASE(
    "build_mark_rule_json: multiple src_addr → set literal in saddr expr") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.1.0/24", "10.0.0.0/8"};
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100, f);
  const auto &expr = j["add"]["rule"]["expr"];
  bool has_set_saddr = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["field"] == "saddr") {
      has_set_saddr = e["match"]["right"].contains("set");
    }
  }
  CHECK(has_set_saddr);
}

TEST_CASE(
    "build_mark_rule_json: no filter → still exactly 4 exprs (regression)") {
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100);
  const auto &expr = j["add"]["rule"]["expr"];
  CHECK(expr.size() == 4);
}

// =============================================================================
// build_port_match_exprs negation tests
// =============================================================================

TEST_CASE("build_port_match_exprs: negated dest_port → op !=") {
  auto exprs = T::build_port_match_exprs("tcp", "", "443", false, true);
  REQUIRE(exprs.size() == 2);
  CHECK(exprs[0]["match"]["op"] == "=="); // l4proto never negated
  CHECK(exprs[1]["match"]["op"] == "!=");
  CHECK(exprs[1]["match"]["left"]["payload"]["field"] == "dport");
}

TEST_CASE("build_port_match_exprs: negated src_port → op !=") {
  auto exprs = T::build_port_match_exprs("udp", "1024", "", true, false);
  REQUIRE(exprs.size() == 2);
  CHECK(exprs[1]["match"]["op"] == "!=");
  CHECK(exprs[1]["match"]["left"]["payload"]["field"] == "sport");
}

TEST_CASE("build_port_match_exprs: both negated → both !=") {
  auto exprs = T::build_port_match_exprs("tcp", "1024", "443", true, true);
  REQUIRE(exprs.size() == 3);
  CHECK(exprs[0]["match"]["op"] == "=="); // l4proto
  CHECK(exprs[1]["match"]["op"] == "!="); // sport
  CHECK(exprs[2]["match"]["op"] == "!="); // dport
}

TEST_CASE(
    "build_port_match_exprs: negated dst port range → range JSON with !=") {
  auto exprs = T::build_port_match_exprs("udp", "", "8000-9000", false, true);
  REQUIRE(exprs.size() == 2);
  CHECK(exprs[1]["match"]["op"] == "!=");
  const auto &rhs = exprs[1]["match"]["right"];
  REQUIRE(rhs.contains("range"));
  CHECK(rhs["range"][0] == 8000);
  CHECK(rhs["range"][1] == 9000);
}

TEST_CASE("build_port_match_exprs: negated dst port list → set JSON with !=") {
  auto exprs = T::build_port_match_exprs("tcp", "", "80,443", false, true);
  REQUIRE(exprs.size() == 2);
  CHECK(exprs[1]["match"]["op"] == "!=");
  const auto &rhs = exprs[1]["match"]["right"];
  REQUIRE(rhs.contains("set"));
  CHECK(rhs["set"][0] == 80);
  CHECK(rhs["set"][1] == 443);
}

TEST_CASE("build_port_match_exprs: negated src port list → set JSON with !=") {
  auto exprs = T::build_port_match_exprs("tcp", "80,8080", "", true, false);
  REQUIRE(exprs.size() == 2);
  CHECK(exprs[1]["match"]["op"] == "!=");
  CHECK(exprs[1]["match"]["left"]["payload"]["field"] == "sport");
  const auto &rhs = exprs[1]["match"]["right"];
  REQUIRE(rhs.contains("set"));
  CHECK(rhs["set"][0] == 80);
  CHECK(rhs["set"][1] == 8080);
}

TEST_CASE("build_port_match_exprs: no negation → both == (regression)") {
  auto exprs = T::build_port_match_exprs("tcp", "1024", "443");
  REQUIRE(exprs.size() == 3);
  for (const auto &e : exprs) {
    CHECK(e["match"]["op"] == "==");
  }
}

// =============================================================================
// build_addr_match_exprs negation tests
// =============================================================================

TEST_CASE("build_addr_match_exprs: negated single src_addr → op !=") {
  auto exprs =
      T::build_addr_match_exprs("ip", {"192.168.1.0/24"}, {}, true, false);
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["op"] == "!=");
  CHECK(exprs[0]["match"]["left"]["payload"]["field"] == "saddr");
  CHECK(exprs[0]["match"]["right"]["prefix"]["addr"] == "192.168.1.0");
  CHECK(exprs[0]["match"]["right"]["prefix"]["len"] == 24);
}

TEST_CASE("build_addr_match_exprs: negated dst_addr → op !=") {
  auto exprs = T::build_addr_match_exprs("ip", {}, {"10.0.0.0/8"}, false, true);
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["op"] == "!=");
  CHECK(exprs[0]["match"]["left"]["payload"]["field"] == "daddr");
}

TEST_CASE("build_addr_match_exprs: negated multiple src_addr → set literal "
          "with op != and correct CIDRs") {
  auto exprs = T::build_addr_match_exprs("ip", {"192.168.1.0/24", "10.0.0.0/8"},
                                         {}, true, false);
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["op"] == "!=");
  const auto &rhs = exprs[0]["match"]["right"];
  REQUIRE(rhs.contains("set"));
  CHECK(rhs["set"][0]["prefix"]["addr"] == "192.168.1.0");
  CHECK(rhs["set"][0]["prefix"]["len"] == 24);
  CHECK(rhs["set"][1]["prefix"]["addr"] == "10.0.0.0");
  CHECK(rhs["set"][1]["prefix"]["len"] == 8);
}

TEST_CASE("build_addr_match_exprs: negated multiple dst_addr → set literal "
          "with op !=") {
  auto exprs = T::build_addr_match_exprs("ip", {}, {"8.8.8.0/24", "1.1.1.0/24"},
                                         false, true);
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["op"] == "!=");
  CHECK(exprs[0]["match"]["left"]["payload"]["field"] == "daddr");
  const auto &rhs = exprs[0]["match"]["right"];
  REQUIRE(rhs.contains("set"));
  CHECK(rhs["set"][0]["prefix"]["addr"] == "8.8.8.0");
  CHECK(rhs["set"][0]["prefix"]["len"] == 24);
  CHECK(rhs["set"][1]["prefix"]["addr"] == "1.1.1.0");
  CHECK(rhs["set"][1]["prefix"]["len"] == 24);
}

TEST_CASE("build_addr_match_exprs: non-negated multiple src_addr stays == "
          "(regression)") {
  auto exprs =
      T::build_addr_match_exprs("ip", {"192.168.1.0/24", "10.0.0.0/8"}, {});
  REQUIRE(exprs.size() == 1);
  CHECK(exprs[0]["match"]["op"] == "==");
  const auto &rhs = exprs[0]["match"]["right"];
  REQUIRE(rhs.contains("set"));
  CHECK(rhs["set"][0]["prefix"]["addr"] == "192.168.1.0");
  CHECK(rhs["set"][0]["prefix"]["len"] == 24);
  CHECK(rhs["set"][1]["prefix"]["addr"] == "10.0.0.0");
  CHECK(rhs["set"][1]["prefix"]["len"] == 8);
}

TEST_CASE("build_addr_match_exprs: non-negated stays == (regression)") {
  auto exprs =
      T::build_addr_match_exprs("ip", {"192.168.1.0/24"}, {"8.8.8.0/24"});
  REQUIRE(exprs.size() == 2);
  CHECK(exprs[0]["match"]["op"] == "==");
  CHECK(exprs[1]["match"]["op"] == "==");
}

// =============================================================================
// build_mark_rule_json / build_drop_rule_json negation integration tests
// =============================================================================

TEST_CASE("build_mark_rule_json: negated src_addr → != in saddr expr") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.1.0/24"};
  f.negate_src_addr = true;
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100, f);
  const auto &expr = j["add"]["rule"]["expr"];
  bool found = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["field"] == "saddr") {
      CHECK(e["match"]["op"] == "!=");
      found = true;
    }
  }
  CHECK(found);
}

TEST_CASE("build_mark_rule_json: negated dest_port → != in dport expr") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "443";
  f.negate_dst_port = true;
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100, f);
  const auto &expr = j["add"]["rule"]["expr"];
  bool found = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["field"] == "dport") {
      CHECK(e["match"]["op"] == "!=");
      found = true;
    }
  }
  CHECK(found);
}

TEST_CASE("build_mark_rule_json: multiple negated src_addrs → != with set "
          "containing both CIDRs") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.1.0/24", "10.0.0.0/8"};
  f.negate_src_addr = true;
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100, f);
  const auto &expr = j["add"]["rule"]["expr"];
  bool found = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["field"] == "saddr") {
      CHECK(e["match"]["op"] == "!=");
      const auto &rhs = e["match"]["right"];
      REQUIRE(rhs.contains("set"));
      CHECK(rhs["set"][0]["prefix"]["addr"] == "192.168.1.0");
      CHECK(rhs["set"][0]["prefix"]["len"] == 24);
      CHECK(rhs["set"][1]["prefix"]["addr"] == "10.0.0.0");
      CHECK(rhs["set"][1]["prefix"]["len"] == 8);
      found = true;
    }
  }
  CHECK(found);
}

TEST_CASE(
    "build_mark_rule_json: negated dst port list → != with set {80,443}") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "80,443";
  f.negate_dst_port = true;
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100, f);
  const auto &expr = j["add"]["rule"]["expr"];
  bool found = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["field"] == "dport") {
      CHECK(e["match"]["op"] == "!=");
      const auto &rhs = e["match"]["right"];
      REQUIRE(rhs.contains("set"));
      CHECK(rhs["set"][0] == 80);
      CHECK(rhs["set"][1] == 443);
      found = true;
    }
  }
  CHECK(found);
}

TEST_CASE(
    "build_drop_rule_json: negated dst_addr → != in daddr constraint expr") {
  ProtoPortFilter f;
  f.dst_addr = {"10.0.0.0/8"};
  f.negate_dst_addr = true;
  auto j = T::build_drop_rule_json("bl", AF_INET, f);
  const auto &expr = j["add"]["rule"]["expr"];
  bool found = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["field"] == "daddr" &&
        e["match"]["right"].is_object() &&
        e["match"]["right"].contains("prefix") &&
        e["match"]["right"]["prefix"]["addr"] == "10.0.0.0" &&
        e["match"]["right"]["prefix"]["len"] == 8) {
      CHECK(e["match"]["op"] == "!=");
      found = true;
    }
  }
  CHECK(found);
}

// =============================================================================
// Static / dynamic set split tests
// =============================================================================

TEST_CASE("nft static set naming: kpbr4_ prefix, no timeout") {
  auto j = T::build_set_json("kpbr4_mylist", "ipv4_addr", 0);
  const auto &set = j["add"]["set"];
  CHECK(set["name"] == "kpbr4_mylist");
  CHECK(set["flags"].is_array());
  CHECK(set["flags"][0] == "interval");
  CHECK_FALSE(set.contains("timeout"));
}

TEST_CASE("nft dynamic set naming: kpbr4d_ prefix, no timeout when ttl_ms=0") {
  auto j = T::build_set_json("kpbr4d_mylist", "ipv4_addr", 0);
  const auto &set = j["add"]["set"];
  CHECK(set["name"] == "kpbr4d_mylist");
  CHECK(set["flags"].is_array());
  CHECK(set["flags"][0] == "interval");
  CHECK_FALSE(set.contains("timeout"));
}

TEST_CASE("nft dynamic set naming: kpbr4d_ prefix, with timeout when ttl_ms set") {
  auto j = T::build_set_json("kpbr4d_mylist", "ipv4_addr", 3600);
  const auto &set = j["add"]["set"];
  CHECK(set["name"] == "kpbr4d_mylist");
  CHECK(set["flags"].is_array());
  CHECK(set["flags"][0] == "interval");
  CHECK(set["flags"][1] == "timeout");
  CHECK(set.contains("timeout"));
  CHECK(set["timeout"] == 3600);
}

TEST_CASE("nft dynamic set naming: kpbr6d_ IPv6 with timeout") {
  auto j = T::build_set_json("kpbr6d_mylist", "ipv6_addr", 86400);
  const auto &set = j["add"]["set"];
  CHECK(set["name"] == "kpbr6d_mylist");
  CHECK(set["flags"].is_array());
  CHECK(set["flags"][0] == "interval");
  CHECK(set["flags"][1] == "timeout");
  CHECK(set["timeout"] == 86400);
}

TEST_CASE("nft dual-set mark rules: both static and dynamic sets get mark rules") {
  auto j_static = T::build_mark_rule_json("kpbr4_mylist", AF_INET, 0x100);
  auto j_dynamic = T::build_mark_rule_json("kpbr4d_mylist", AF_INET, 0x100);
  CHECK(j_static["add"]["rule"]["expr"][0]["match"]["right"] == "@kpbr4_mylist");
  CHECK(j_dynamic["add"]["rule"]["expr"][0]["match"]["right"] == "@kpbr4d_mylist");
}

TEST_CASE("nft dual-set drop rules: both static and dynamic sets get drop rules") {
  auto j_static = T::build_drop_rule_json("kpbr4_mylist", AF_INET);
  auto j_dynamic = T::build_drop_rule_json("kpbr4d_mylist", AF_INET);
  CHECK(j_static["add"]["rule"]["expr"][0]["match"]["right"] == "@kpbr4_mylist");
  CHECK(j_dynamic["add"]["rule"]["expr"][0]["match"]["right"] == "@kpbr4d_mylist");
}

TEST_CASE("nft dual-set IPv6: kpbr6_ and kpbr6d_ both produce ip6 rules") {
  auto j_static = T::build_mark_rule_json("kpbr6_mylist", AF_INET6, 0x200);
  auto j_dynamic = T::build_mark_rule_json("kpbr6d_mylist", AF_INET6, 0x200);
  CHECK(j_static["add"]["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] == "ip6");
  CHECK(j_dynamic["add"]["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] == "ip6");
  CHECK(j_static["add"]["rule"]["expr"][0]["match"]["right"] == "@kpbr6_mylist");
  CHECK(j_dynamic["add"]["rule"]["expr"][0]["match"]["right"] == "@kpbr6d_mylist");
}

// =============================================================================
// build_mark_rule_json with direct=true (no named set match)
// =============================================================================

TEST_CASE("build_mark_rule_json: direct=true → no @set match in expr") {
  ProtoPortFilter f;
  f.proto = L4Proto::Udp;
  f.dst_port = "53";
  f.dst_addr = {"10.8.0.1"};
  auto j = T::build_mark_rule_json("", AF_INET, 0x10000, f, /*direct=*/true);
  const auto &expr = j["add"]["rule"]["expr"];
  // No expression should reference "@..."
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["right"].is_string()) {
      CHECK(e["match"]["right"].get<std::string>().rfind('@', 0) != 0);
    }
  }
}

TEST_CASE("build_mark_rule_json: direct=true IPv4 UDP port 53 → daddr, l4proto, dport, counter, mangle") {
  ProtoPortFilter f;
  f.proto = L4Proto::Udp;
  f.dst_port = "53";
  f.dst_addr = {"10.8.0.1"};
  auto j = T::build_mark_rule_json("", AF_INET, 0x10000, f, /*direct=*/true);
  const auto &expr = j["add"]["rule"]["expr"];
  bool has_daddr = false, has_l4proto = false, has_dport = false, has_mangle = false;
  for (const auto &e : expr) {
    if (e.contains("match")) {
      const auto &left = e["match"]["left"];
      if (left.contains("payload") && left["payload"]["field"] == "daddr")
        has_daddr = true;
      if (left.contains("meta") && left["meta"]["key"] == "l4proto")
        has_l4proto = true;
      if (left.contains("payload") && left["payload"]["field"] == "dport")
        has_dport = true;
    }
    if (e.contains("mangle"))
      has_mangle = true;
  }
  CHECK(has_daddr);
  CHECK(has_l4proto);
  CHECK(has_dport);
  CHECK(has_mangle);
}

TEST_CASE("build_mark_rule_json: direct=true → daddr matches server IP") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "53";
  f.dst_addr = {"10.8.0.1"};
  auto j = T::build_mark_rule_json("", AF_INET, 0x10000, f, /*direct=*/true);
  const auto &expr = j["add"]["rule"]["expr"];
  bool found_ip = false;
  for (const auto &e : expr) {
    if (e.contains("match") && e["match"]["left"].contains("payload") &&
        e["match"]["left"]["payload"]["field"] == "daddr") {
      CHECK(e["match"]["right"]["prefix"]["addr"] == "10.8.0.1");
      CHECK(e["match"]["right"]["prefix"]["len"] == 32);
      found_ip = true;
    }
  }
  CHECK(found_ip);
}

TEST_CASE("build_mark_rule_json: direct=false → first expr is @set match (regression)") {
  auto j = T::build_mark_rule_json("myset", AF_INET, 0x100);
  const auto &expr = j["add"]["rule"]["expr"];
  REQUIRE(!expr.empty());
  CHECK(expr[0]["match"]["right"] == "@myset");
}

namespace {

enum class PairwiseRuleMode {
  ListBacked,
  Direct,
};

enum class PairwiseAction {
  Mark,
  Drop,
  Pass,
};

struct ProtoVariant {
  const char *name;
  L4Proto proto;
};

enum class PortShape {
  Empty,
  Single,
  Multi,
  Range,
};

struct PortVariant {
  const char *name;
  PortShape shape;
  const char *spec;
  bool negated;
};

struct AddrVariant {
  const char *name;
  std::vector<std::string> addrs;
  bool negated;
};

struct PairwiseNftCase {
  std::string name;
  PairwiseRuleMode mode;
  PairwiseAction action;
  ProtoVariant proto;
  PortVariant src_port;
  PortVariant dst_port;
  AddrVariant src_addr;
  AddrVariant dst_addr;
};

constexpr std::array<ProtoVariant, 4> kProtoVariants{{
    {"any", L4Proto::Any},
    {"tcp", L4Proto::Tcp},
    {"udp", L4Proto::Udp},
    {"tcp_udp", L4Proto::TcpUdp},
}};

constexpr std::array<PortVariant, 7> kPortVariants{{
    {"empty", PortShape::Empty, "", false},
    {"single", PortShape::Single, "443", false},
    {"multi", PortShape::Multi, "80,443", false},
    {"range", PortShape::Range, "8000-9000", false},
    {"neg_single", PortShape::Single, "53", true},
    {"neg_multi", PortShape::Multi, "53,123", true},
    {"neg_range", PortShape::Range, "10000-10010", true},
}};

const std::array<AddrVariant, 5> kAddrVariants{{
    {"empty", {}, false},
    {"single", {"192.0.2.0/24"}, false},
    {"multi", {"192.0.2.0/24", "198.51.100.0/24"}, false},
    {"neg_single", {"203.0.113.0/24"}, true},
    {"neg_multi", {"203.0.113.0/24", "198.18.0.0/15"}, true},
}};

constexpr std::array<const char *, 2> kModeNames{{"list", "direct"}};
constexpr std::array<const char *, 3> kActionNames{{"mark", "drop", "pass"}};

using PairwiseIndex = std::array<size_t, 7>;

size_t selector_count(const PairwiseNftCase &tc) {
  size_t count = 0;
  count += tc.src_port.shape != PortShape::Empty ? 1 : 0;
  count += tc.dst_port.shape != PortShape::Empty ? 1 : 0;
  count += tc.src_addr.addrs.empty() ? 0 : 1;
  count += tc.dst_addr.addrs.empty() ? 0 : 1;
  return count;
}

bool has_negated_selector(const PairwiseNftCase &tc) {
  return tc.src_port.negated || tc.dst_port.negated || tc.src_addr.negated ||
         tc.dst_addr.negated;
}

bool has_positive_selector(const PairwiseNftCase &tc) {
  return (tc.src_port.shape != PortShape::Empty && !tc.src_port.negated) ||
         (tc.dst_port.shape != PortShape::Empty && !tc.dst_port.negated) ||
         (!tc.src_addr.addrs.empty() && !tc.src_addr.negated) ||
         (!tc.dst_addr.addrs.empty() && !tc.dst_addr.negated);
}

std::string pairwise_combo_name(const PairwiseIndex &idx) {
  std::ostringstream os;
  os << kModeNames[idx[0]] << "__" << kActionNames[idx[1]] << "__"
     << kProtoVariants[idx[2]].name << "__srcp_" << kPortVariants[idx[3]].name
     << "__dstp_" << kPortVariants[idx[4]].name << "__srca_"
     << kAddrVariants[idx[5]].name << "__dsta_" << kAddrVariants[idx[6]].name;
  return os.str();
}

FirewallRuleCriteria build_pairwise_filter(const PairwiseNftCase &tc) {
  FirewallRuleCriteria filter;
  filter.proto = tc.proto.proto;
  filter.src_port = tc.src_port.spec;
  filter.dst_port = tc.dst_port.spec;
  filter.src_addr = tc.src_addr.addrs;
  filter.dst_addr = tc.dst_addr.addrs;
  filter.negate_src_port = tc.src_port.negated;
  filter.negate_dst_port = tc.dst_port.negated;
  filter.negate_src_addr = tc.src_addr.negated;
  filter.negate_dst_addr = tc.dst_addr.negated;
  return filter;
}

std::vector<L4Proto> expand_proto(L4Proto proto) {
  if (proto == L4Proto::TcpUdp) {
    return {L4Proto::Tcp, L4Proto::Udp};
  }
  return {proto};
}

nlohmann::json port_rhs(const PortVariant &variant) {
  if (variant.shape == PortShape::Single) {
    return std::stoi(variant.spec);
  }
  if (variant.shape == PortShape::Range) {
    const std::string spec = variant.spec;
    const auto dash = spec.find('-');
    return {{"range",
             nlohmann::json::array({std::stoi(spec.substr(0, dash)),
                                    std::stoi(spec.substr(dash + 1))})}};
  }

  nlohmann::json elems = nlohmann::json::array();
  std::istringstream parts(variant.spec);
  std::string token;
  while (std::getline(parts, token, ',')) {
    elems.push_back(std::stoi(token));
  }
  return {{"set", elems}};
}

nlohmann::json addr_rhs(const AddrVariant &variant) {
  if (variant.addrs.size() == 1) {
    return variant.addrs.front();
  }
  nlohmann::json elems = nlohmann::json::array();
  for (const auto &addr : variant.addrs) {
    elems.push_back(addr);
  }
  return {{"set", elems}};
}

nlohmann::json match_expr(const nlohmann::json &left, const nlohmann::json &right,
                         const std::string &op = "==") {
  return {{"match", {{"op", op}, {"left", left}, {"right", right}}}};
}

nlohmann::json expected_rule_exprs(const PairwiseNftCase &tc, int family,
                                   uint32_t fwmark, L4Proto proto) {
  const std::string ip_proto = family == AF_INET6 ? "ip6" : "ip";
  const std::string payload_proto =
      proto == L4Proto::Any ? "th" : l4_proto_name(proto);

  nlohmann::json expr = nlohmann::json::array();

  if (tc.mode == PairwiseRuleMode::ListBacked) {
    expr.push_back(match_expr(
        {{"payload", {{"protocol", ip_proto}, {"field", "daddr"}}}},
        "@pairwise_set"));
  }
  if (!tc.src_addr.addrs.empty()) {
    expr.push_back(match_expr(
        {{"payload", {{"protocol", ip_proto}, {"field", "saddr"}}}},
        addr_rhs(tc.src_addr), tc.src_addr.negated ? "!=" : "=="));
  }
  if (!tc.dst_addr.addrs.empty()) {
    expr.push_back(match_expr(
        {{"payload", {{"protocol", ip_proto}, {"field", "daddr"}}}},
        addr_rhs(tc.dst_addr), tc.dst_addr.negated ? "!=" : "=="));
  }
  if (proto != L4Proto::Any) {
    expr.push_back(match_expr({{"meta", {{"key", "l4proto"}}}},
                              l4_proto_name(proto)));
  }
  if (tc.src_port.shape != PortShape::Empty) {
    expr.push_back(match_expr(
        {{"payload", {{"protocol", payload_proto}, {"field", "sport"}}}},
        port_rhs(tc.src_port), tc.src_port.negated ? "!=" : "=="));
  }
  if (tc.dst_port.shape != PortShape::Empty) {
    expr.push_back(match_expr(
        {{"payload", {{"protocol", payload_proto}, {"field", "dport"}}}},
        port_rhs(tc.dst_port), tc.dst_port.negated ? "!=" : "=="));
  }

  expr.push_back({{"counter", nullptr}});
  if (tc.action == PairwiseAction::Mark) {
    expr.push_back(
        {{"mangle", {{"key", {{"meta", {{"key", "mark"}}}}}, {"value", fwmark}}}});
    expr.push_back({{"accept", nullptr}});
  } else if (tc.action == PairwiseAction::Drop) {
    expr.push_back({{"drop", nullptr}});
  } else {
    expr.push_back({{"accept", nullptr}});
  }

  return expr;
}

nlohmann::json expected_rule_commands(const PairwiseNftCase &tc, int family,
                                      uint32_t fwmark) {
  nlohmann::json commands = nlohmann::json::array();
  for (L4Proto proto : expand_proto(tc.proto.proto)) {
    commands.push_back({{"add",
                         {{"rule",
                           {{"family", "inet"},
                            {"table", "KeenPbrTable"},
                            {"chain", "prerouting"},
                            {"expr", expected_rule_exprs(tc, family, fwmark, proto)}}}}}});
  }
  return commands;
}

std::set<std::string> build_uncovered_pairs() {
  const std::array<size_t, 7> axis_sizes{
      kModeNames.size(),      kActionNames.size(), kProtoVariants.size(),
      kPortVariants.size(),   kPortVariants.size(), kAddrVariants.size(),
      kAddrVariants.size(),
  };

  std::set<std::string> uncovered;
  for (size_t a = 0; a < axis_sizes.size(); ++a) {
    for (size_t b = a + 1; b < axis_sizes.size(); ++b) {
      for (size_t va = 0; va < axis_sizes[a]; ++va) {
        for (size_t vb = 0; vb < axis_sizes[b]; ++vb) {
          uncovered.insert(std::to_string(a) + ":" + std::to_string(va) + "|" +
                           std::to_string(b) + ":" + std::to_string(vb));
        }
      }
    }
  }
  return uncovered;
}

std::vector<std::string> coverage_keys(const PairwiseIndex &idx) {
  std::vector<std::string> keys;
  for (size_t a = 0; a < idx.size(); ++a) {
    for (size_t b = a + 1; b < idx.size(); ++b) {
      keys.push_back(std::to_string(a) + ":" + std::to_string(idx[a]) + "|" +
                     std::to_string(b) + ":" + std::to_string(idx[b]));
    }
  }
  return keys;
}

std::vector<PairwiseIndex> generate_pairwise_indices() {
  std::vector<PairwiseIndex> all_combos;
  for (size_t mode = 0; mode < kModeNames.size(); ++mode) {
    for (size_t action = 0; action < kActionNames.size(); ++action) {
      for (size_t proto = 0; proto < kProtoVariants.size(); ++proto) {
        for (size_t src_port = 0; src_port < kPortVariants.size(); ++src_port) {
          for (size_t dst_port = 0; dst_port < kPortVariants.size(); ++dst_port) {
            for (size_t src_addr = 0; src_addr < kAddrVariants.size(); ++src_addr) {
              for (size_t dst_addr = 0; dst_addr < kAddrVariants.size(); ++dst_addr) {
                all_combos.push_back(
                    {mode, action, proto, src_port, dst_port, src_addr, dst_addr});
              }
            }
          }
        }
      }
    }
  }

  std::set<std::string> uncovered = build_uncovered_pairs();
  std::vector<PairwiseIndex> selected;
  std::set<std::string> seen;

  const std::vector<PairwiseIndex> seeds{
      {0, 0, 1, 0, 1, 0, 0},
      {1, 1, 2, 0, 3, 1, 0},
      {0, 2, 3, 5, 1, 3, 2},
      {1, 0, 1, 4, 2, 3, 1},
  };

  auto add_combo = [&](const PairwiseIndex &combo) {
    const std::string key = pairwise_combo_name(combo);
    if (!seen.insert(key).second) {
      return;
    }
    selected.push_back(combo);
    for (const auto &coverage : coverage_keys(combo)) {
      uncovered.erase(coverage);
    }
  };

  for (const auto &seed : seeds) {
    add_combo(seed);
  }

  while (!uncovered.empty()) {
    size_t best_score = 0;
    size_t best_index = 0;
    for (size_t i = 0; i < all_combos.size(); ++i) {
      if (seen.count(pairwise_combo_name(all_combos[i])) != 0) {
        continue;
      }
      size_t score = 0;
      for (const auto &coverage : coverage_keys(all_combos[i])) {
        score += uncovered.count(coverage);
      }
      if (score > best_score) {
        best_score = score;
        best_index = i;
      }
    }
    add_combo(all_combos[best_index]);
  }

  return selected;
}

std::vector<PairwiseNftCase> generate_pairwise_cases() {
  std::vector<PairwiseNftCase> cases;
  for (const auto &idx : generate_pairwise_indices()) {
    cases.push_back({
        pairwise_combo_name(idx),
        idx[0] == 0 ? PairwiseRuleMode::ListBacked : PairwiseRuleMode::Direct,
        idx[1] == 0 ? PairwiseAction::Mark
                    : (idx[1] == 1 ? PairwiseAction::Drop : PairwiseAction::Pass),
        kProtoVariants[idx[2]],
        kPortVariants[idx[3]],
        kPortVariants[idx[4]],
        kAddrVariants[idx[5]],
        kAddrVariants[idx[6]],
    });
  }
  return cases;
}

bool pairwise_is_complete(const std::vector<PairwiseIndex> &cases) {
  std::set<std::string> uncovered = build_uncovered_pairs();
  for (const auto &combo : cases) {
    for (const auto &coverage : coverage_keys(combo)) {
      uncovered.erase(coverage);
    }
  }
  return uncovered.empty();
}

} // namespace
