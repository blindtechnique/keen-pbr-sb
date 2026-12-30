#include <doctest/doctest.h>

#include "../src/config/config.hpp"
#include "../src/config/routing_state.hpp"
#include "../src/firewall/ipset_restore_pipe.hpp"
#include "../src/firewall/nat_reuse.hpp"
#include "../src/firewall/iptables.hpp"
#include "../src/lists/list_entry_visitor.hpp"
#include "../src/util/last_command_failure.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <iterator>
#include <optional>
#include <string>
#include <tuple>
#include <set>
#include <array>
#include <algorithm>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace keen_pbr3 {

namespace {

L4Proto parse_test_proto(const std::string& proto) {
  if (proto.empty()) return L4Proto::Any;
  if (proto == "tcp") return L4Proto::Tcp;
  if (proto == "udp") return L4Proto::Udp;
  if (proto == "tcp/udp") return L4Proto::TcpUdp;
  throw std::invalid_argument("unexpected proto in test: " + proto);
}

class IptablesTestEnvironment {
public:
  explicit IptablesTestEnvironment(std::string name)
      : name_(std::move(name)) {
    if (const char* value = std::getenv(name_.c_str())) {
      previous_ = value;
    }
  }
  ~IptablesTestEnvironment() {
    if (previous_) {
      setenv(name_.c_str(), previous_->c_str(), 1);
    } else {
      unsetenv(name_.c_str());
    }
  }
  void set(const std::string& value) {
    if (setenv(name_.c_str(), value.c_str(), 1) != 0) {
      throw std::runtime_error("setenv failed");
    }
  }
private:
  std::string name_;
  std::optional<std::string> previous_;
};

class IptablesTestTempDir {
public:
  IptablesTestTempDir() {
    char path_template[] = "/tmp/keen-pbr-iptables-XXXXXX";
    const char* created = mkdtemp(path_template);
    if (created == nullptr) {
      throw std::runtime_error("mkdtemp failed");
    }
    path_ = created;
  }
  ~IptablesTestTempDir() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }
  const std::filesystem::path& path() const { return path_; }
private:
  std::filesystem::path path_;
};

class IptablesFailurePathGuard {
public:
  explicit IptablesFailurePathGuard(const std::filesystem::path& path) {
    set_last_command_failure_path_for_testing(path.string());
  }
  ~IptablesFailurePathGuard() {
    set_last_command_failure_path_for_testing(std::nullopt);
  }
};

void write_iptables_test_executable(
    const std::filesystem::path& path,
    const std::string& content) {
  std::ofstream output(path);
  output << content;
  output.close();
  if (!output || chmod(path.c_str(), 0700) != 0) {
    throw std::runtime_error("failed to create test executable");
  }
}

std::string read_iptables_test_file(const std::filesystem::path& path) {
  std::ifstream input(path);
  return {std::istreambuf_iterator<char>(input),
          std::istreambuf_iterator<char>()};
}

void use_iptables_test_path(
    IptablesTestEnvironment& guard,
    const std::filesystem::path& directory) {
  const char* current = std::getenv("PATH");
  guard.set(directory.string() + ":" + (current == nullptr ? "" : current));
}

class IpsetCleanupTestHarness {
public:
  IpsetCleanupTestHarness()
      : path_("PATH"), directory_("KPBR_IPSET_CLEANUP_DIR"),
        failure_path_(temp_.path() / "last-failure") {
    write("before", "");
    write("after", "");
    write_iptables_test_executable(temp_.path() / "ipset", R"(#!/bin/sh
printf '%s\n' "$*" >> "$KPBR_IPSET_CLEANUP_DIR/calls"
printf '%s\n' "$#" >> "$KPBR_IPSET_CLEANUP_DIR/arg-counts"
case "$1" in
  list)
    [ "$*" = 'list -name' ] || exit 91
    if [ -f "$KPBR_IPSET_CLEANUP_DIR/list-seen" ]; then
      /bin/cat "$KPBR_IPSET_CLEANUP_DIR/after"
      [ ! -f "$KPBR_IPSET_CLEANUP_DIR/fail-after" ] || exit 1
    else
      : > "$KPBR_IPSET_CLEANUP_DIR/list-seen"
      /bin/cat "$KPBR_IPSET_CLEANUP_DIR/before"
      [ ! -f "$KPBR_IPSET_CLEANUP_DIR/fail-before" ] || exit 1
    fi
    ;;
  restore)
    [ "$*" = 'restore -exist' ] || exit 92
    /bin/cat > "$KPBR_IPSET_CLEANUP_DIR/restore-script"
    [ ! -f "$KPBR_IPSET_CLEANUP_DIR/fail-restore" ] || exit 1
    ;;
  flush) ;;
  destroy)
    # A referenced first set must not prevent attempts on later sets.
    [ "$2" != 'kpbr4_stuck' ] || exit 1
    ;;
  *) exit 93 ;;
esac
exit 0
)");
    // No inherited PATH: a missing fake must never reach a real host ipset.
    path_.set(temp_.path().string());
    directory_.set(temp_.path().string());
  }

  void write(const std::string& name, const std::string& value) {
    std::ofstream output(temp_.path() / name);
    output << value;
    output.close();
    if (!output) {
      throw std::runtime_error("failed to write ipset cleanup fixture");
    }
  }

  std::vector<std::string> lines(const std::string& name) const {
    std::istringstream input(read_iptables_test_file(temp_.path() / name));
    std::vector<std::string> result;
    std::string line;
    while (std::getline(input, line)) {
      result.push_back(line);
    }
    return result;
  }

  std::string script() const {
    return read_iptables_test_file(temp_.path() / "restore-script");
  }

private:
  IptablesTestTempDir temp_;
  IptablesTestEnvironment path_;
  IptablesTestEnvironment directory_;
  IptablesFailurePathGuard failure_path_;
};

void write_meta_udp443_test_tools(
    const std::filesystem::path& directory) {
  const std::string inspector =
      "#!/bin/sh\n"
      "state=$(cat \"$KPBR_META_STATE\" 2>/dev/null)\n"
      "[ \"$*\" = '-t filter -S' ] || exit 0\n"
      "case \"$state\" in\n"
      "  missing|'') exit 0 ;;\n"
      "  unknown) echo 'bad argument' >&2; exit 2 ;;\n"
      "  conditional)\n"
      "    printf '%s\\n' '-N KeenPbrMeta443' "
      "'-N KeenPbrMeta443_A' '-N KeenPbrMeta443_B' "
      "'-A FORWARD -p tcp -j KeenPbrMeta443' "
      "'-A KeenPbrMeta443 -j KeenPbrMeta443_A' ;;\n"
      "  *)\n"
      "    generation=A\n"
      "    case \"$state\" in B*) generation=B ;; esac\n"
      "    active=KeenPbrMeta443_$generation\n"
      "    printf '%s\\n' '-N KeenPbrMeta443' "
      "'-N KeenPbrMeta443_A' '-N KeenPbrMeta443_B'\n"
      "    [ \"$state\" = A-reordered ] && "
      "echo '-A FORWARD -j ACCEPT'\n"
      "    echo '-A FORWARD -j KeenPbrMeta443'\n"
      "    [ \"$state\" = A-duplicate ] && "
      "echo '-A FORWARD -j KeenPbrMeta443'\n"
      "    [ \"$state\" = direct-B ] && "
      "echo '-A FORWARD -p udp -g KeenPbrMeta443_B'\n"
      "    [ \"$state\" = direct-A ] && "
      "echo '-A FORWARD -p udp -g KeenPbrMeta443_A'\n"
      "    echo \"-A KeenPbrMeta443 -j $active\"\n"
      "    if [ \"$state\" = wrong-rule ]; then\n"
      "      echo \"-A $active -p tcp --dport 443 -j REJECT\"\n"
      "    elif [ \"$state\" = B-keenetic-1.4.21 ]; then\n"
      // Exact managed-rule serialization captured from Keenetic iptables
      // v1.4.21 after publishing the messages-first B generation.
      "      echo '-A KeenPbrMeta443_B -p udp -m mark --mark "
      "0x30000/0xff0000 -m udp --dport 443 -m set --match-set "
      "kpbr4S_meta_whatsapp_ip dst -j REJECT --reject-with "
      "icmp-port-unreachable'\n"
      "    else\n"
      // Match the real iptables 1.4.x `-S` serialization: protocol options
      // precede extension matches and the implicit UDP matcher is explicit.
      "      echo \"-A $active -p udp -m mark --mark 0x70000/0xff0000 "
      "-m udp --dport 443 -m set --match-set "
      "kpbr4s_meta_whatsapp_ip dst -j REJECT --reject-with "
      "icmp-port-unreachable\"\n"
      "      [ \"$state\" = duplicate-rule ] && "
      "echo \"-A $active -p udp -m mark --mark 0x70000/0xff0000 "
      "-m udp --dport 443 -m set --match-set "
      "kpbr4s_meta_whatsapp_ip dst -j REJECT --reject-with "
      "icmp-port-unreachable\"\n"
      "    fi ;;\n"
      "esac\n"
      "exit 0\n";
  write_iptables_test_executable(directory / "iptables", inspector);
  write_iptables_test_executable(directory / "ip6tables", inspector);

  const std::string restore =
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ] && [ \"$2\" = 0 ]; then exit 0; fi\n"
      "cat > \"$KPBR_META_LAST_SCRIPT\"\n"
      "{ echo '=== transaction ==='; "
      "cat \"$KPBR_META_LAST_SCRIPT\"; } >> \"$KPBR_META_SCRIPTS\"\n"
      "if [ \"$KPBR_META_FAIL_STAGE\" = 1 ] && "
      "grep -q '^-F KeenPbrMeta443_B$' \"$KPBR_META_LAST_SCRIPT\"; then\n"
      "  echo 'stage failed at line 3' >&2\n"
      "  exit 2\n"
      "fi\n"
      "if [ \"$KPBR_META_FAIL_DISABLE\" = 1 ] && "
      "grep -q '^-X KeenPbrMeta443_A$' \"$KPBR_META_LAST_SCRIPT\"; then\n"
      "  echo 'disable failed at line 3' >&2\n"
      "  exit 2\n"
      "fi\n"
      "if grep -q '^-X KeenPbrMeta443_A$' "
      "\"$KPBR_META_LAST_SCRIPT\"; then\n"
      "  echo missing > \"$KPBR_META_STATE\"\n"
      "elif grep -q '^-A KeenPbrMeta443 -j KeenPbrMeta443_B$' "
      "\"$KPBR_META_LAST_SCRIPT\"; then\n"
      "  echo \"${KPBR_META_PUBLISH_STATE:-B}\" > \"$KPBR_META_STATE\"\n"
      "elif grep -q '^-A KeenPbrMeta443 -j KeenPbrMeta443_A$' "
      "\"$KPBR_META_LAST_SCRIPT\"; then\n"
      "  echo \"${KPBR_META_PUBLISH_STATE:-A}\" > \"$KPBR_META_STATE\"\n"
      "fi\n"
      "exit 0\n";
  write_iptables_test_executable(directory / "iptables-restore", restore);
  write_iptables_test_executable(directory / "ip6tables-restore", restore);
}

} // namespace

TEST_CASE("raw prerouting selection does not perform a racy constructor probe") {
  // The Keenetic init script capability-gates raw PREROUTING before launching
  // the daemon. Repeating `iptables -t raw -S` here used to turn a transient
  // xtables lock during firmware startup into a fatal daemon startup failure.
  // The real transactional restore remains the authoritative capability check
  // and its failure is handled by the daemon's scheduled firewall retry.
  IptablesFirewall firewall(/*use_raw_prerouting=*/true);
  CHECK(firewall.uses_raw_prerouting());
}

// Friend class with test access to IptablesFirewall private methods.
class IptablesBuilderTest {
public:
  using State = IptablesFirewall::LiveGenerationState;

  // Public mirror of PendingRule for use in test functions.
  struct RuleDesc {
    std::string set_name;
    bool ipv6;
    bool direct = false;
    enum Action { Mark, Drop, Pass } action;
    uint32_t fwmark;
    ProtoPortFilter filter;
  };

  static std::string build_ipset_create_line(const std::string &name,
                                             const std::string &family_str,
                                             uint32_t timeout,
                                             bool source_udp_peer = false,
                                             std::optional<uint32_t> hashsize =
                                                 std::nullopt,
                                             std::optional<uint32_t> maxelem =
                                                 std::nullopt) {
    IptablesFirewall::PendingSet ps;
    ps.name = name;
    ps.family_str = family_str;
    ps.timeout = timeout;
    ps.hashsize = hashsize;
    ps.maxelem = maxelem;
    ps.source_udp_peer = source_udp_peer;
    return IptablesFirewall::build_ipset_create_line(ps);
  }

  static std::optional<uint32_t> normalize_ipset_hashsize(
      uint32_t requested) {
    return keen_pbr3::normalize_ipset_hashsize(requested);
  }

  static std::string create_ipset_line_from_config(
      const std::string& name,
      int family,
      uint32_t timeout,
      std::optional<uint32_t> hashsize,
      std::optional<uint32_t> maxelem) {
    IptablesFirewall firewall;
    firewall.set_ipset_hashsize(hashsize);
    firewall.set_ipset_maxelem(maxelem);
    firewall.create_ipset(name, family, timeout);
    REQUIRE(firewall.pending_sets_.size() == 1);
    return IptablesFirewall::build_ipset_create_line(
        firewall.pending_sets_.front());
  }

  static std::string build_forward_udp_reject_script(
      bool ipv6,
      uint32_t fwmark,
      uint32_t fwmark_mask,
      const std::string& set_name,
      std::uint16_t destination_port) {
    IptablesFirewall fw;
    fw.set_fwmark_mask(fwmark_mask);
    fw.create_ipset(set_name, ipv6 ? AF_INET6 : AF_INET);
    fw.create_forward_udp_reject_rule(
        fwmark, set_name, destination_port);
    return IptablesFirewall::build_forward_udp_reject_script(
        ipv6,
        ipv6 ? "KeenPbrMeta443_B" : "KeenPbrMeta443_A",
        fw.pending_forward_udp_rejects_);
  }

  static std::string build_exact_tcp_reset_rule_line(
      const FirewallExactTcpResetRule& rule) {
    return IptablesFirewall::build_exact_tcp_reset_rule_line(rule);
  }

  static std::string build_native_forward_script(
      bool ipv6,
      bool chain_exists,
      std::size_t hook_count,
      const std::vector<FirewallNativeForwardSelector>& selectors,
      uint32_t mask = 0x00FF0000U) {
    IptablesFirewall fw;
    fw.set_fwmark_mask(mask);
    fw.create_native_vpn_forward_rules(selectors);
    return IptablesFirewall::build_native_forward_script(
        ipv6, chain_exists, hook_count,
        fw.pending_native_forward_selectors_, mask);
  }

  static bool native_forward_prepare_clears_pending() {
    IptablesFirewall fw;
    fw.set_ipv6_enabled(false);
    fw.set_fwmark_mask(0x00FF0000U);
    fw.create_native_vpn_forward_rules(
        {{"oc0", "172.16.5.0/24", "nwg5", 0x00060000U}});
    fw.native_forward_v4_created_ = true;
    fw.prepare_apply(FirewallApplyMode::Destructive);
    return fw.pending_native_forward_selectors_.empty() &&
           !fw.native_forward_requested_ && fw.native_forward_v4_created_;
  }

  static bool native_forward_cleanup_clears_created() {
    IptablesFirewall fw;
    fw.native_forward_v4_created_ = true;
    fw.reconcile_native_forward_rules(false, {});
    return !fw.native_forward_v4_created_;
  }

  static std::string build_exact_tcp_reset_script(
      bool chain_exists,
      std::size_t hook_count,
      const std::vector<FirewallExactTcpResetRule>& rules) {
    return IptablesFirewall::build_exact_tcp_reset_script(
        chain_exists, hook_count, rules);
  }

  static bool exact_tcp_reset_rules_match(
      const std::string& rendered_rules,
      const std::vector<FirewallExactTcpResetRule>& expected_rules) {
    return IptablesFirewall::exact_tcp_reset_rules_match(
        rendered_rules, expected_rules);
  }

  static bool is_dynamic_set_name(const std::string& name) {
    return IptablesFirewall::is_dynamic_set_name(name);
  }

  static std::optional<std::map<std::string, std::optional<IptablesFirewall::LiveSetSchema>>>
  parse_live_set_schemas(const std::string& xml) {
    return IptablesFirewall::parse_live_set_schemas(xml);
  }

  static std::string build_set_teardown_script(
      const std::vector<std::string>& names) {
    return IptablesFirewall::build_set_teardown_script(names);
  }

  static void cleanup_saved_sets_for_test(
      const std::vector<std::string>& known,
      bool preserve_dynamic_sets,
      bool sweep_live_state = true) {
    IptablesFirewall firewall;
    for (const auto& name : known) {
      firewall.created_sets_.emplace(name, AF_INET);
    }
    firewall.cleanup_saved_sets(preserve_dynamic_sets, sweep_live_state);
  }

  static FirewallOwnedCleanupInspection cleanup_saved_sets_strict_for_test() {
    IptablesFirewall firewall;
    return firewall.cleanup_saved_sets_strict();
  }

  static bool live_set_schema_compatible(
      const IptablesFirewall::LiveSetSchema& live,
      const std::string& name,
      const std::string& family,
      uint32_t timeout,
      std::optional<uint32_t> hashsize = std::nullopt,
      std::optional<uint32_t> maxelem = std::nullopt) {
    IptablesFirewall::PendingSet expected;
    expected.name = name;
    expected.family_str = family;
    expected.timeout = timeout;
    expected.hashsize = hashsize;
    expected.maxelem = maxelem;
    return IptablesFirewall::live_set_schema_compatible(live, expected);
  }

  static bool dynamic_set_schema_compatible(
      const std::string& xml,
      const std::string& name,
      const std::string& family,
      uint32_t timeout,
      std::optional<uint32_t> hashsize = std::nullopt,
      std::optional<uint32_t> maxelem = std::nullopt) {
    IptablesFirewall::PendingSet expected;
    expected.name = name;
    expected.family_str = family;
    expected.timeout = timeout;
    expected.hashsize = hashsize;
    expected.maxelem = maxelem;
    return IptablesFirewall::dynamic_set_schema_compatible(xml, expected);
  }

  static bool classifier_rules_present(
      const std::string& rules,
      const std::string& set_name,
      const std::vector<std::string>& expected_rules) {
    return IptablesFirewall::classifier_rules_present(
        rules, set_name, expected_rules);
  }

  static bool raw_conntrack_bypass_precedes_save(
      const std::string& rules,
      const std::string& set_name,
      const std::string& expected_rule) {
    return IptablesFirewall::raw_conntrack_bypass_precedes_save(
        rules, set_name, expected_rule);
  }

  static std::string build_ipt_script(bool ipv6,
                                      const std::vector<RuleDesc> &descs,
                                      FirewallGlobalPrefilter prefilter = {}) {
    std::vector<IptablesFirewall::PendingRule> rules;
    rules.reserve(descs.size());
    for (const auto &d : descs) {
      IptablesFirewall::PendingRule pr;
      pr.ipv6 = d.ipv6;
      if (d.action == RuleDesc::Mark) {
        pr.action = IptablesFirewall::PendingRule::Mark;
      } else if (d.action == RuleDesc::Drop) {
        pr.action = IptablesFirewall::PendingRule::Drop;
      } else {
        pr.action = IptablesFirewall::PendingRule::Pass;
      }
      pr.fwmark = d.fwmark;
      pr.criteria = d.filter;
      if (!d.set_name.empty()) {
        pr.criteria.dst_set_name = d.set_name;
      }
      rules.push_back(std::move(pr));
    }
    return IptablesFirewall::build_ipt_script(ipv6, rules, prefilter);
  }

  static std::string build_ipt_script_for_rule(bool ipv6,
                                               RuleDesc::Action action,
                                               uint32_t fwmark,
                                               FirewallRuleCriteria criteria,
                                               bool list_backed,
                                               uint32_t fwmark_mask = 0xFFFFFFFFu,
                                               FirewallGlobalPrefilter prefilter = {}) {
    IptablesFirewall fw;
    fw.set_fwmark_mask(fwmark_mask);
    if (list_backed) {
      criteria.dst_set_name = "pairwise_set";
      fw.created_sets_["pairwise_set"] = ipv6 ? AF_INET6 : AF_INET;
    }

    IptablesFirewall::PendingRule::Action mapped_action =
        IptablesFirewall::PendingRule::Mark;
    if (action == RuleDesc::Drop) {
      mapped_action = IptablesFirewall::PendingRule::Drop;
    } else if (action == RuleDesc::Pass) {
      mapped_action = IptablesFirewall::PendingRule::Pass;
    }

    fw.append_rules_for_family(ipv6, mapped_action, fwmark, criteria);
    return IptablesFirewall::build_ipt_script(ipv6, fw.pending_rules_, prefilter);
  }

  static std::string build_proto_port_fragment(const std::string &proto,
                                               const std::string &src_port,
                                               const std::string &dst_port,
                                               bool negate_src = false,
                                               bool negate_dst = false) {
    const auto fragments = IptablesFirewall::build_proto_port_fragments(
        parse_test_proto(proto), PortSpec(src_port), PortSpec(dst_port),
        negate_src, negate_dst);
    if (fragments.size() != 1) {
      throw std::invalid_argument(
          "Port specification requires multiple iptables rules");
    }
    return fragments.front();
  }

  static std::string build_output_mark_script(
      uint32_t fwmark,
      const FirewallRuleCriteria &criteria,
      const FirewallGlobalPrefilter &prefilter) {
    IptablesFirewall fw;
    fw.create_output_mark_rule(fwmark, criteria);
    return IptablesFirewall::build_ipt_script(false, fw.pending_rules_, prefilter);
  }

  static std::string build_dns_nat_script(
      const FirewallGlobalPrefilter &prefilter,
      bool dns_redirect = true,
      bool router_origin_snat = false,
      const std::vector<std::string> &snat_interfaces = {},
      bool ipv6 = false,
      uint32_t fwmark_mask = 0xFFFFFFFFu,
      const std::vector<FirewallSourceEgressSnatSelector>
          &source_egress_snat_selectors = {},
      const std::map<std::string, std::pair<int, uint32_t>>
          &udp_peer_sets = {}) {
    return IptablesFirewall::build_dns_nat_script(
        prefilter,
        dns_redirect,
        router_origin_snat,
        snat_interfaces,
        ipv6,
        fwmark_mask,
        source_egress_snat_selectors,
        udp_peer_sets);
  }

  static OwnedSnatState inspect_owned_snat_state(
      bool expected = false,
      const std::vector<std::string>& expected_interfaces = {},
      uint32_t expected_fwmark_mask = 0xFFFFFFFFu,
      const std::vector<FirewallSourceEgressSnatSelector>
          &expected_source_egress_selectors = {}) {
    return IptablesFirewall::inspect_owned_snat_state(
        "iptables",
        expected,
        expected_interfaces,
        expected_source_egress_selectors,
        expected_fwmark_mask);
  }

  static OwnedSnatState combine_owned_snat_states(
      OwnedSnatState ipv4,
      OwnedSnatState ipv6) {
    return IptablesFirewall::combine_owned_snat_states(ipv4, ipv6);
  }

  static OwnedSnatState inspect_owned_snat_families(
      bool ipv4_expected,
      bool ipv6_expected,
      bool ipv6_managed) {
    IptablesFirewall fw;
    fw.last_applied_snat_v4_expected_ = ipv4_expected;
    fw.last_applied_snat_v6_expected_ = ipv6_expected;
    fw.last_applied_snat_v6_managed_ = ipv6_managed;
    return fw.inspect_owned_snat_state();
  }

  static std::size_t tunnel_snat_interface_count(
      const std::vector<std::string> &interfaces) {
    IptablesFirewall fw;
    fw.create_tunnel_snat_rules(interfaces);
    return fw.snat_interfaces_.size();
  }

  static std::vector<FirewallSourceEgressSnatSelector>
  source_egress_snat_selectors(
      const std::vector<FirewallSourceEgressSnatSelector> &selectors) {
    IptablesFirewall fw;
    fw.create_source_egress_snat_rules(selectors);
    return fw.source_egress_snat_selectors_;
  }

  static bool source_egress_snat_requested(
      const std::vector<FirewallSourceEgressSnatSelector> &selectors) {
    IptablesFirewall fw;
    fw.create_source_egress_snat_rules(selectors);
    return fw.router_origin_snat_requested_;
  }

  static std::string build_output_mark_script_with_snat(
      uint32_t fwmark, const FirewallRuleCriteria &criteria,
      uint32_t fwmark_mask) {
    IptablesFirewall fw;
    fw.set_fwmark_mask(fwmark_mask);
    fw.create_output_mark_rule(fwmark, criteria);
    return IptablesFirewall::build_ipt_script(false, fw.pending_rules_, {});
  }

  static std::string build_generation_script(
      bool replace_active,
      const FirewallGlobalPrefilter &prefilter = {}) {
    IptablesFirewall fw;
    FirewallRuleCriteria output_criteria;
    output_criteria.proto = L4Proto::Udp;
    output_criteria.dst_port = "53";
    fw.create_output_mark_rule(0x10000, output_criteria);
    return IptablesFirewall::build_generation_ipt_script(
        false, "KeenPbrTable_A", "KeenPbrOutput_A",
        replace_active, fw.pending_rules_, prefilter);
  }

  static std::pair<std::string, std::string> build_raw_generation_scripts(
      bool replace_active,
      const FirewallGlobalPrefilter &prefilter = {}) {
    IptablesFirewall fw;
    FirewallRuleCriteria route_criteria;
    route_criteria.dst_set_name = "kpbr4s_test";
    fw.create_mark_rule(0x10000, route_criteria);
    FirewallRuleCriteria output_criteria;
    output_criteria.proto = L4Proto::Udp;
    output_criteria.dst_port = "53";
    fw.create_output_mark_rule(0x20000, output_criteria);
    return {
        IptablesFirewall::build_raw_prerouting_script(
            "KeenPbrRaw_A", replace_active, fw.pending_rules_, prefilter),
        IptablesFirewall::build_output_generation_script(
            "KeenPbrOutput_A", replace_active, fw.pending_rules_, prefilter),
    };
  }

  static std::string build_raw_conntrack_script(
      bool replace_active,
      const FirewallGlobalPrefilter& prefilter = {},
      bool include_transient_udp_peer = false) {
    IptablesFirewall fw;
    if (include_transient_udp_peer) {
      FirewallRuleCriteria criteria;
      criteria.src_udp_peer_set_name = "kpbr4m_meta_whatsapp_ip";
      criteria.proto = L4Proto::Udp;
      criteria.persist_conntrack_mark = false;
      fw.create_mark_rule(0x00070000U, criteria);
    }
    return IptablesFirewall::build_raw_conntrack_script(
        replace_active, prefilter, fw.pending_rules_);
  }

  // A set-less mark rule lands in both families, which is exactly what the
  // per-family raw builders must then split correctly.
  static std::pair<std::string, std::string>
  build_raw_prerouting_scripts_both_families(
      const FirewallGlobalPrefilter& prefilter = {}) {
    IptablesFirewall fw;
    FirewallRuleCriteria criteria;
    criteria.proto = L4Proto::Udp;
    criteria.dst_port = "443";
    fw.create_mark_rule(0x10000, criteria);
    return {
        IptablesFirewall::build_raw_prerouting_script(
            false, "KeenPbrRaw_A", true, fw.pending_rules_, prefilter),
        IptablesFirewall::build_raw_prerouting_script(
            true, "KeenPbrRaw_A", true, fw.pending_rules_, prefilter),
    };
  }

  // Under RulesOnly the rule chains flip to the inactive slot while static
  // set names stay pinned to the live one. The two generations are set
  // directly: the inspection that derives them needs a live kernel.
  static std::pair<std::string, std::string>
  static_set_names_with_split_generations() {
    IptablesFirewall fw;
    fw.target_v4_generation_ = FirewallSetGeneration::B;
    fw.target_static_v4_generation_ = FirewallSetGeneration::A;
    fw.prepared_mode_ = FirewallApplyMode::RulesOnly;
    const std::string pinned = fw.static_set_name("list", AF_INET);
    fw.prepared_mode_ = FirewallApplyMode::PreserveSets;
    const std::string unpinned = fw.static_set_name("list", AF_INET);
    return {pinned, unpinned};
  }

  // The state one successful rules-only flip leaves behind: live rules in
  // generation B, static sets still in the A slot from the apply before the
  // flip. The next RulesOnly prepare must keep those static generations
  // rather than re-derive them from the live rules generation - the
  // re-derivation demanded kpbr4S_* sets that never existed, measured on
  // the router as every second refresh refusing and restreaming.
  static std::tuple<FirewallSetGeneration, FirewallSetGeneration, std::string>
  rules_only_prepare_with_live_generation_b() {
    IptablesFirewall fw;
    fw.target_v4_generation_ = FirewallSetGeneration::B;
    fw.target_static_v4_generation_ = FirewallSetGeneration::A;
    fw.prepare_apply(FirewallApplyMode::RulesOnly);
    return {fw.target_v4_generation_, fw.target_static_v4_generation_,
            fw.static_set_name("meta_whatsapp_ip", AF_INET)};
  }

  static bool rules_only_loader_refused() {
    IptablesFirewall fw;
    fw.prepared_mode_ = FirewallApplyMode::RulesOnly;
    try {
      (void)fw.create_batch_loader("kpbr4s_list");
    } catch (const FirewallRulesOnlyError&) {
      return true;
    }
    return false;
  }

  static std::string raw_conntrack_for(
      IptablesFirewall& fw,
      bool ipv6,
      const FirewallGlobalPrefilter& prefilter) {
    return IptablesFirewall::build_raw_conntrack_script(
        ipv6, false, prefilter, fw.pending_rules_);
  }

  static std::string build_raw_conntrack_script_v6_transient() {
    IptablesFirewall fw;
    fw.create_ipset("kpbr6m_meta_whatsapp_ip", AF_INET6);
    FirewallRuleCriteria criteria;
    criteria.src_udp_peer_set_name = "kpbr6m_meta_whatsapp_ip";
    criteria.proto = L4Proto::Udp;
    criteria.persist_conntrack_mark = false;
    fw.create_mark_rule(0x00070000U, criteria);
    FirewallGlobalPrefilter prefilter;
    prefilter.restore_conntrack_mark = true;
    prefilter.conntrack_mark_mask = 0x00FF0000;
    return IptablesFirewall::build_raw_conntrack_script(
        true, false, prefilter, fw.pending_rules_);
  }

  static std::pair<std::string, std::string> generation_set_names() {
    IptablesFirewall fw;
    fw.prepare_apply(FirewallApplyMode::Destructive);
    const std::string first = fw.static_set_name("abcdefghijklmnopqrstuvwx", AF_INET);
    fw.target_v4_generation_ = FirewallSetGeneration::B;
    const std::string second = fw.static_set_name("abcdefghijklmnopqrstuvwx", AF_INET);
    return {first, second};
  }

  static State parse_live_generation(
      const std::string& rules,
      const std::string& dispatcher,
      const std::string& generation_a,
      const std::string& generation_b) {
    return IptablesFirewall::parse_live_generation(
        rules, dispatcher, generation_a, generation_b);
  }

  static FirewallSetGeneration target_generation_for_states(
      State primary,
      State secondary) {
    return IptablesFirewall::target_generation_for_states(primary, secondary);
  }

  static std::size_t count_exact_jump(
      const std::string& rules,
      const std::string& source,
      const std::string& target) {
    return IptablesFirewall::count_exact_jump(rules, source, target);
  }

  static void publish_dispatcher(
      bool ipv6,
      bool output,
      FirewallSetGeneration generation) {
    IptablesFirewall fw;
    fw.publish_dispatcher(ipv6, output, generation);
  }

  static State inspect_dispatcher(
      const char* command,
      const char* table,
      const std::string& dispatcher,
      const std::string& generation_a,
      const std::string& generation_b) {
    IptablesFirewall fw;
    return fw.inspect_dispatcher(
        command, table, dispatcher, generation_a, generation_b);
  }

  static void reconcile_hook(
      const char* command,
      const char* table,
      const char* builtin_chain,
      const char* target_chain) {
    IptablesFirewall::reconcile_hook(
        command, table, builtin_chain, target_chain);
  }

  static void verify_applied_generation(
      FirewallSetGeneration generation,
      bool use_raw_prerouting = false) {
    IptablesFirewall fw(use_raw_prerouting);
    fw.verify_applied_generation(false, generation);
  }

  static State inspect_forward_reject_generation(bool ipv6 = false) {
    IptablesFirewall fw;
    return fw.inspect_forward_reject_generation(ipv6);
  }

  static FirewallSetGeneration
  select_forward_reject_target_generation(bool ipv6 = false) {
    IptablesFirewall fw;
    return fw.select_forward_reject_target_generation(ipv6);
  }

  static void publish_forward_reject_dispatcher(
      FirewallSetGeneration generation,
      bool ipv6 = false) {
    IptablesFirewall fw;
    fw.publish_forward_reject_dispatcher(ipv6, generation);
  }

  static std::pair<bool, std::uint64_t>
  observe_forward_reject_publication_boundary(
      FirewallSetGeneration generation,
      bool ipv6 = false) {
    IptablesFirewall fw;
    const auto before = fw.meta_udp443_publication_epoch();
    bool failed = false;
    try {
      fw.publish_forward_reject_dispatcher(ipv6, generation);
    } catch (const FirewallError&) {
      failed = true;
    }
    return {
        failed,
        fw.meta_udp443_publication_epoch() - before};
  }

  static void stage_then_publish_forward_reject(
      FirewallSetGeneration generation,
      bool ipv6 = false) {
    IptablesFirewall fw;
    fw.set_fwmark_mask(0x00FF0000U);
    fw.create_ipset(
        ipv6 ? "kpbr6s_meta_whatsapp_ip" :
               "kpbr4s_meta_whatsapp_ip",
        ipv6 ? AF_INET6 : AF_INET);
    fw.create_forward_udp_reject_rule(
        0x00070000U,
        ipv6 ? "kpbr6s_meta_whatsapp_ip" :
               "kpbr4s_meta_whatsapp_ip",
        443U);
    fw.stage_forward_reject_generation(ipv6, generation);
    fw.publish_forward_reject_dispatcher(ipv6, generation);
  }

  static void verify_forward_reject_generation(
      FirewallSetGeneration generation,
      bool ipv6 = false) {
    IptablesFirewall fw;
    fw.set_fwmark_mask(0x00FF0000U);
    fw.create_ipset(
        ipv6 ? "kpbr6s_meta_whatsapp_ip" :
               "kpbr4s_meta_whatsapp_ip",
        ipv6 ? AF_INET6 : AF_INET);
    fw.create_forward_udp_reject_rule(
        0x00070000U,
        ipv6 ? "kpbr6s_meta_whatsapp_ip" :
               "kpbr4s_meta_whatsapp_ip",
        443U);
    fw.verify_forward_reject_generation(ipv6, generation);
  }

  static OwnedForwardUdpRejectState inspect_forward_reject_state(
      bool expected,
      FirewallSetGeneration generation = FirewallSetGeneration::A) {
    IptablesFirewall fw;
    fw.set_ipv6_enabled(false);
    fw.set_fwmark_mask(0x00FF0000U);
    fw.last_applied_forward_reject_v4_expected_ = expected;
    fw.last_applied_forward_reject_v4_generation_ = generation;
    if (expected) {
      fw.create_ipset("kpbr4s_meta_whatsapp_ip", AF_INET);
      fw.create_forward_udp_reject_rule(
          0x00070000U, "kpbr4s_meta_whatsapp_ip", 443U);
      fw.last_applied_forward_udp_rejects_ =
          fw.pending_forward_udp_rejects_;
    }
    return fw.inspect_forward_udp_reject_state();
  }

  static void disable_forward_reject_scaffold(bool ipv6 = false) {
    IptablesFirewall fw;
    fw.disable_forward_reject_scaffold(ipv6);
  }

  static bool cleanup_forward_reject_failure_is_loud() {
    IptablesFirewall fw;
    fw.forward_reject_v4_created_ = true;
    try {
      fw.cleanup_rules_impl();
    } catch (const FirewallError&) {
      return true;
    }
    return false;
  }

  static std::pair<bool, bool>
  publish_verify_failure_then_cleanup() {
    IptablesFirewall fw;
    fw.set_ipv6_enabled(false);
    fw.set_fwmark_mask(0x00FF0000U);
    fw.create_ipset("kpbr4s_meta_whatsapp_ip", AF_INET);
    fw.create_forward_udp_reject_rule(
        0x00070000U, "kpbr4s_meta_whatsapp_ip", 443U);
    try {
      fw.publish_and_verify_forward_reject_generation(
          /*ipv6=*/false, FirewallSetGeneration::A);
    } catch (const FirewallError&) {
      const bool owned_after_publish = fw.forward_reject_v4_created_;
      fw.cleanup_rules_impl();
      return {true, owned_after_publish};
    }
    return {false, fw.forward_reject_v4_created_};
  }

  static std::pair<OwnedForwardUdpRejectState,
                   OwnedForwardUdpRejectState>
  exercise_keenetic_meta_policy_lifecycle() {
    IptablesFirewall fw;
    fw.set_ipv6_enabled(false);
    fw.set_fwmark_mask(0x00FF0000U);
    fw.create_ipset("kpbr4S_meta_whatsapp_ip", AF_INET);
    fw.create_forward_udp_reject_rule(
        0x00030000U, "kpbr4S_meta_whatsapp_ip", 443U);

    fw.stage_forward_reject_generation(
        /*ipv6=*/false, FirewallSetGeneration::B);
    fw.publish_and_verify_forward_reject_generation(
        /*ipv6=*/false, FirewallSetGeneration::B);

    // Mirror the ownership snapshot committed by apply() after verification.
    fw.last_applied_forward_reject_v4_expected_ = true;
    fw.last_applied_forward_reject_v4_generation_ =
        FirewallSetGeneration::B;
    fw.last_applied_forward_udp_rejects_ =
        fw.pending_forward_udp_rejects_;
    const auto enabled = fw.inspect_forward_udp_reject_state();

    fw.disable_forward_reject_scaffold(/*ipv6=*/false);
    fw.forward_reject_v4_created_ = false;
    fw.last_applied_forward_reject_v4_expected_ = false;
    fw.last_applied_forward_udp_rejects_.clear();
    const auto balanced = fw.inspect_forward_udp_reject_state();
    return {enabled, balanced};
  }

  static void apply_preserve_with_existing_nat_and_raw_hook_failure() {
    IptablesFirewall fw(/*use_raw_prerouting=*/true);
    fw.set_ipv6_enabled(false);
    fw.apply_prepared_ = true;
    fw.target_v4_generation_ = FirewallSetGeneration::B;
    fw.dns_nat_v4_created_ = true;
    fw.router_origin_snat_requested_ = true;
    fw.snat_interfaces_ = {"nwg2"};
    fw.apply(FirewallApplyMode::PreserveSets);
  }

  static void apply_raw_family_with_hook_repair_for_test() {
    IptablesFirewall fw(/*use_raw_prerouting=*/true);
    fw.set_ipv6_enabled(false);
    fw.apply_rule_family_with_hook_repair(
        /*ipv6=*/false,
        FirewallSetGeneration::B,
        FirewallGlobalPrefilter{});
  }

  static std::string build_nat_validation_script(
      const std::string& nat_script) {
    return IptablesFirewall::build_nat_validation_script(nat_script);
  }

  static OwnedSnatState apply_preserve_nat_for_test() {
    IptablesFirewall fw;
    fw.set_ipv6_enabled(false);
    fw.dns_nat_v4_created_ = true;
    fw.dns_redirect_requested_ = true;
    fw.router_origin_snat_requested_ = true;
    fw.snat_interfaces_ = {"nwg2"};
    fw.apply_nat_rules(
        /*effective_ipv6=*/false,
        FirewallApplyMode::PreserveSets);
    return fw.inspect_owned_snat_state();
  }

  static void apply_preserve_ipv6_nat_for_test() {
    IptablesFirewall fw;
    fw.dns_redirect_requested_ = true;
    fw.apply_nat_rules(
        /*effective_ipv6=*/true,
        FirewallApplyMode::PreserveSets);
  }

  static bool apply_preserve_nat_cleans_untracked_ipv6_for_test() {
    IptablesFirewall fw;
    fw.dns_redirect_requested_ = true;
    fw.apply_nat_rules(
        /*effective_ipv6=*/false,
        FirewallApplyMode::PreserveSets);
    return fw.dns_nat_v6_created_;
  }

  static void apply_preserve_without_nat_for_test() {
    IptablesFirewall fw;
    fw.apply_nat_rules(
        /*effective_ipv6=*/false,
        FirewallApplyMode::PreserveSets);
  }

  static std::pair<bool, bool>
  cleanup_nat_failure_retains_ownership_for_test() {
    IptablesFirewall fw;
    fw.dns_nat_v4_created_ = true;
    try {
      fw.cleanup_nat_rules_impl();
    } catch (const TransientFirewallError&) {
      return {true, fw.dns_nat_v4_created_};
    }
    return {false, fw.dns_nat_v4_created_};
  }
};

} // namespace keen_pbr3

using namespace keen_pbr3;
using T = IptablesBuilderTest;
using Rule = IptablesBuilderTest::RuleDesc;

TEST_CASE("C1 iptables family selector never publishes the opposite leaf mark") {
  FirewallRuleCriteria criteria;
  criteria.family = AF_INET6;
  criteria.proto = L4Proto::Tcp;
  criteria.dst_port = "443";
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00ff0000U;
  const auto ipv4 = T::build_ipt_script_for_rule(false, T::RuleDesc::Mark,
      0x20000, criteria, false, 0x00ff0000U, prefilter);
  const auto ipv6 = T::build_ipt_script_for_rule(true, T::RuleDesc::Mark,
      0x20000, criteria, false, 0x00ff0000U, prefilter);
  CHECK(ipv4.find("--set-xmark") == std::string::npos);
  CHECK(ipv6.find("--set-xmark") != std::string::npos);
  CHECK(ipv6.find("--save-mark") != std::string::npos);
  CHECK(ipv6.find("--restore-mark") != std::string::npos);
}

TEST_CASE("native VPN forwarding scopes every rule and appends after existing ACLs") {
  const FirewallNativeForwardSelector first{
      "oc0", "172.16.5.0/24", "nwg5", 0x00060000U};
  const FirewallNativeForwardSelector second{
      "oc1", "172.16.5.0/24", "nwg7", 0x00080000U};
  const auto script = T::build_native_forward_script(
      false, false, 0U, {first, second, first});
  CHECK(script ==
        "*filter\n:KeenPbrNativeFwd - [0:0]\n"
        "-A KeenPbrNativeFwd -i oc0 -s 172.16.5.0/24 -o nwg5 "
        "-m mark --mark 0x60000/0xff0000 -j ACCEPT\n"
        "-A KeenPbrNativeFwd -i oc1 -s 172.16.5.0/24 -o nwg7 "
        "-m mark --mark 0x80000/0xff0000 -j ACCEPT\n"
        "-A FORWARD -j KeenPbrNativeFwd\nCOMMIT\n");
  CHECK(script.find("-I FORWARD") == std::string::npos);
  CHECK(script.find("--comment") == std::string::npos);
  CHECK(script.find("--set-mark") == std::string::npos);
  CHECK(T::native_forward_prepare_clears_pending());
}

TEST_CASE("native VPN forwarding keeps address families separate and removes old IPv6") {
  const std::vector<FirewallNativeForwardSelector> selectors{
      {"oc0", "172.16.5.0/24", "nwg5", 0x00060000U},
      {"oc0", "2001:db8:5::/64", "nwg8", 0x00090000U}};
  const auto ipv6 = T::build_native_forward_script(true, true, 1U, selectors);
  CHECK(ipv6.find("172.16.5") == std::string::npos);
  CHECK(ipv6.find("-i oc0 -s 2001:db8:5::/64 -o nwg8 ") != std::string::npos);
  CHECK(ipv6.find("-F KeenPbrNativeFwd\n") != std::string::npos);
  CHECK(ipv6.find("-D FORWARD -j KeenPbrNativeFwd\n") != std::string::npos);
  CHECK(T::build_native_forward_script(true, true, 1U, {}) ==
        "*filter\n-F KeenPbrNativeFwd\n"
        "-D FORWARD -j KeenPbrNativeFwd\n-X KeenPbrNativeFwd\nCOMMIT\n");
  CHECK(T::build_native_forward_script(true, false, 0U, {selectors.front()}).empty());
}

TEST_CASE("native VPN forwarding empty replacement removes only its chain and hooks") {
  CHECK(T::build_native_forward_script(false, true, 2U, {}) ==
        "*filter\n-F KeenPbrNativeFwd\n"
        "-D FORWARD -j KeenPbrNativeFwd\n"
        "-D FORWARD -j KeenPbrNativeFwd\n"
        "-X KeenPbrNativeFwd\nCOMMIT\n");
  CHECK(T::build_native_forward_script(false, false, 0U, {}).empty());
  CHECK(T::build_native_forward_script(false, false, 0U,
      {{"", "172.16.5.0/24", "nwg5", 0x60000U},
       {"oc0", "", "nwg5", 0x60000U},
       {"oc0", "172.16.5.0/24", "", 0x60000U},
       {"oc0", "172.16.5.0/24", "nwg5", 0U},
       {"oc0", "172.16.5.0/24", "nwg5", 0x60001U}}).empty());
}

TEST_CASE("native VPN forwarding cleanup restores only the owned filter objects") {
  IptablesTestTempDir temp;
  const auto scripts = temp.path() / "scripts";
  write_iptables_test_executable(temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' '-P FORWARD DROP' '-N NDMS_FORWARD' "
      "'-N KeenPbrNativeFwd' '-A FORWARD -j NDMS_FORWARD' "
      "'-A FORWARD -j KeenPbrNativeFwd'\n");
  write_iptables_test_executable(temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "case \"$*\" in *--help*) exit 0 ;; esac\n"
      "cat >> \"$KPBR_NATIVE_SCRIPTS\"\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment scripts_env("KPBR_NATIVE_SCRIPTS");
  use_iptables_test_path(path, temp.path());
  scripts_env.set(scripts.string());
  testing::reset_restore_wait_option_probe_for_test();
  CHECK(T::native_forward_cleanup_clears_created());
  const auto script = read_iptables_test_file(scripts);
  CHECK(script.find("-D FORWARD -j KeenPbrNativeFwd\n") != std::string::npos);
  CHECK(script.find("-X KeenPbrNativeFwd\n") != std::string::npos);
  CHECK(script.find("NDMS_FORWARD") == std::string::npos);
  CHECK(script.find("-F FORWARD") == std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("exact TCP reset builder is tuple-scoped ACK-guarded and hook-first") {
  const FirewallExactTcpResetRule first{
      "192.168.1.44", "31.13.72.53", 49152U, 443U, 0x00070000U};
  const FirewallExactTcpResetRule second{
      "192.168.1.45", "157.240.241.60", 49153U, 443U, 0x00030000U};

  CHECK(T::build_exact_tcp_reset_rule_line(first) ==
        "-A KeenPbrTcpRst -s 192.168.1.44 -d 31.13.72.53 "
        "-p tcp -m tcp --sport 49152 --dport 443 "
        "-m mark --mark 0x70000/0xffffffff "
        "--tcp-flags SYN,RST,ACK ACK "
        "-j REJECT --reject-with tcp-reset\n");

  const auto script = T::build_exact_tcp_reset_script(
      /*chain_exists=*/true,
      /*hook_count=*/2U,
      {first, second});
  CHECK(script.find("-F KeenPbrTcpRst\n") != std::string::npos);
  CHECK(script.find(
            "-A KeenPbrTcpRst -s 192.168.1.44 -d 31.13.72.53") !=
        std::string::npos);
  CHECK(script.find(
            "-A KeenPbrTcpRst -s 192.168.1.45 -d 157.240.241.60") !=
        std::string::npos);
  CHECK(script.find(
            "-D FORWARD -j KeenPbrTcpRst\n"
            "-D FORWARD -j KeenPbrTcpRst\n"
            "-I FORWARD 1 -j KeenPbrTcpRst\n") != std::string::npos);
  CHECK(script.find("--ctstate") == std::string::npos);

  CHECK(T::build_exact_tcp_reset_script(
            /*chain_exists=*/true,
            /*hook_count=*/1U,
            {}) ==
        "*filter\n"
        "-F KeenPbrTcpRst\n"
        "-D FORWARD -j KeenPbrTcpRst\n"
        "-X KeenPbrTcpRst\n"
        "COMMIT\n");

  const std::string keenetic_rendered =
      "-N KeenPbrTcpRst\n"
      "-A FORWARD -j KeenPbrTcpRst\n"
      "-A KeenPbrTcpRst -s 192.168.1.44/32 -d 31.13.72.53/32 "
      "-p tcp -m tcp --sport 49152 --dport 443 "
      "-m mark --mark 0x70000/0xffffffff "
      "--tcp-flags 0x16 0x10 -j REJECT --reject-with tcp-reset\n"
      "-A KeenPbrTcpRst -s 192.168.1.45/32 "
      "-d 157.240.241.60/32 -p tcp -m tcp --sport 49153 "
      "--dport 443 -m mark --mark 0x30000/0xffffffff "
      "--tcp-flags SYN,RST,ACK ACK -j REJECT "
      "--reject-with tcp-reset\n";
  CHECK(T::exact_tcp_reset_rules_match(
      keenetic_rendered, {first, second}));

  auto keenetic_maskless = keenetic_rendered;
  for (const std::string full_mask :
       {"0x70000/0xffffffff", "0x30000/0xffffffff"}) {
    const auto full_mask_at = keenetic_maskless.find(full_mask);
    REQUIRE(full_mask_at != std::string::npos);
    keenetic_maskless.erase(
        full_mask_at + full_mask.find('/'),
        std::string{"/0xffffffff"}.size());
  }
  CHECK(T::exact_tcp_reset_rules_match(
      keenetic_maskless, {first, second}));

  auto mixed_mark_rendering = keenetic_rendered;
  const auto first_full_mask =
      mixed_mark_rendering.find("0x70000/0xffffffff");
  REQUIRE(first_full_mask != std::string::npos);
  mixed_mark_rendering.erase(
      first_full_mask + std::string{"0x70000"}.size(),
      std::string{"/0xffffffff"}.size());
  CHECK(T::exact_tcp_reset_rules_match(
      mixed_mark_rendering, {first, second}));

  auto wrong_mark = keenetic_rendered;
  const auto mark = wrong_mark.find("0x70000/0xffffffff");
  REQUIRE(mark != std::string::npos);
  wrong_mark.replace(mark, std::string{"0x70000"}.size(), "0x60000");
  CHECK_FALSE(T::exact_tcp_reset_rules_match(
      wrong_mark, {first, second}));

  auto partial_mask = keenetic_rendered;
  const auto full_mask = partial_mask.find("0x70000/0xffffffff");
  REQUIRE(full_mask != std::string::npos);
  partial_mask.replace(
      full_mask, std::string{"0x70000/0xffffffff"}.size(),
      "0x70000/0xff0000");
  CHECK_FALSE(T::exact_tcp_reset_rules_match(
      partial_mask, {first, second}));

  auto broadened = keenetic_rendered;
  const auto destination = broadened.find("-d 31.13.72.53/32 ");
  REQUIRE(destination != std::string::npos);
  broadened.erase(
      destination, std::string{"-d 31.13.72.53/32 "}.size());
  CHECK_FALSE(T::exact_tcp_reset_rules_match(
      broadened, {first, second}));
}

TEST_CASE("Meta UDP 443 iptables rule has exact narrow transport scope") {
  const auto script = T::build_forward_udp_reject_script(
      /*ipv6=*/false,
      0x00070000U,
      0x00FF0000U,
      "kpbr4s_meta_whatsapp_ip",
      443U);
  CHECK(script.find(
            "-m mark --mark 0x70000/0xff0000 -p udp --dport 443 "
            "-m set --match-set kpbr4s_meta_whatsapp_ip dst -j REJECT") !=
        std::string::npos);
  CHECK(script.find("-p tcp") == std::string::npos);
  CHECK(script.find("--dport 3478") == std::string::npos);
  CHECK(script.find("--dport 5349") == std::string::npos);
}

TEST_CASE("Meta UDP 443 iptables publishes independent A B generations") {
  IptablesTestTempDir temp;
  write_meta_udp443_test_tools(temp.path());
  const auto state = temp.path() / "state";
  const auto scripts = temp.path() / "scripts";
  const auto last_script = temp.path() / "last-script";
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_META_STATE");
  IptablesTestEnvironment scripts_env("KPBR_META_SCRIPTS");
  IptablesTestEnvironment last_env("KPBR_META_LAST_SCRIPT");
  IptablesTestEnvironment fail_stage("KPBR_META_FAIL_STAGE");
  IptablesTestEnvironment fail_disable("KPBR_META_FAIL_DISABLE");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  scripts_env.set(scripts.string());
  last_env.set(last_script.string());
  fail_stage.set("0");
  fail_disable.set("0");
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");
  testing::reset_restore_wait_option_probe_for_test();

  {
    std::ofstream out(state);
    out << "missing";
  }
  CHECK(T::select_forward_reject_target_generation() ==
        FirewallSetGeneration::A);
  CHECK_NOTHROW(T::publish_forward_reject_dispatcher(
      FirewallSetGeneration::A));
  CHECK_NOTHROW(T::verify_forward_reject_generation(
      FirewallSetGeneration::A));
  CHECK(T::inspect_forward_reject_state(
            /*expected=*/true,
            FirewallSetGeneration::A) ==
        OwnedForwardUdpRejectState::healthy);
  auto transactions = read_iptables_test_file(scripts);
  CHECK(transactions.find("-I FORWARD 1 -j KeenPbrMeta443") !=
        std::string::npos);

  CHECK(T::select_forward_reject_target_generation() ==
        FirewallSetGeneration::B);
  CHECK_NOTHROW(T::publish_forward_reject_dispatcher(
      FirewallSetGeneration::B));
  CHECK_NOTHROW(T::verify_forward_reject_generation(
      FirewallSetGeneration::B));
  CHECK(T::inspect_forward_reject_state(
            /*expected=*/true,
            FirewallSetGeneration::B) ==
        OwnedForwardUdpRejectState::healthy);
  transactions = read_iptables_test_file(scripts);
  CHECK(transactions.find(
            "-A KeenPbrMeta443 -j KeenPbrMeta443_B") !=
        std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE(
    "Meta UDP 443 publication epoch changes only at the restore boundary") {
  IptablesTestTempDir temp;
  write_meta_udp443_test_tools(temp.path());
  const auto state = temp.path() / "state";
  const auto scripts = temp.path() / "scripts";
  const auto last_script = temp.path() / "last-script";
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_META_STATE");
  IptablesTestEnvironment scripts_env("KPBR_META_SCRIPTS");
  IptablesTestEnvironment last_env("KPBR_META_LAST_SCRIPT");
  IptablesTestEnvironment fail_stage("KPBR_META_FAIL_STAGE");
  IptablesTestEnvironment fail_disable("KPBR_META_FAIL_DISABLE");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  scripts_env.set(scripts.string());
  last_env.set(last_script.string());
  fail_stage.set("0");
  fail_disable.set("0");
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");
  testing::reset_restore_wait_option_probe_for_test();

  {
    std::ofstream out(state);
    // The unexpected foreign reference is rejected by read-only preflight.
    out << "conditional";
  }
  const auto [preflight_failed, preflight_epoch_delta] =
      T::observe_forward_reject_publication_boundary(
          FirewallSetGeneration::B);
  CHECK(preflight_failed);
  CHECK(preflight_epoch_delta == 0U);

  {
    std::ofstream out(state);
    out << "missing";
  }
  const auto [publication_failed, publication_epoch_delta] =
      T::observe_forward_reject_publication_boundary(
          FirewallSetGeneration::A);
  CHECK_FALSE(publication_failed);
  CHECK(publication_epoch_delta == 1U);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE(
    "Meta UDP 443 accepts Keenetic 1.4.21 save form and removes balanced policy") {
  IptablesTestTempDir temp;
  write_meta_udp443_test_tools(temp.path());
  const auto state = temp.path() / "state";
  const auto scripts = temp.path() / "scripts";
  const auto last_script = temp.path() / "last-script";
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_META_STATE");
  IptablesTestEnvironment scripts_env("KPBR_META_SCRIPTS");
  IptablesTestEnvironment last_env("KPBR_META_LAST_SCRIPT");
  IptablesTestEnvironment publish_state("KPBR_META_PUBLISH_STATE");
  IptablesTestEnvironment fail_stage("KPBR_META_FAIL_STAGE");
  IptablesTestEnvironment fail_disable("KPBR_META_FAIL_DISABLE");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  scripts_env.set(scripts.string());
  last_env.set(last_script.string());
  publish_state.set("B-keenetic-1.4.21");
  fail_stage.set("0");
  fail_disable.set("0");
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");
  {
    std::ofstream out(state);
    // The live failure switched from the previously active A slot to B.
    out << "A";
  }
  testing::reset_restore_wait_option_probe_for_test();

  const auto [enabled, balanced] =
      T::exercise_keenetic_meta_policy_lifecycle();
  CHECK(enabled == OwnedForwardUdpRejectState::healthy);
  CHECK(balanced == OwnedForwardUdpRejectState::healthy);
  CHECK(read_iptables_test_file(state).find("missing") !=
        std::string::npos);

  const auto transactions = read_iptables_test_file(scripts);
  CHECK(transactions.find(
            "-A KeenPbrMeta443_B -m mark --mark 0x30000/0xff0000 "
            "-p udp --dport 443 -m set --match-set "
            "kpbr4S_meta_whatsapp_ip dst -j REJECT") !=
        std::string::npos);
  CHECK(transactions.find("-I FORWARD 1 -j KeenPbrMeta443") !=
        std::string::npos);
  CHECK(transactions.find("-D FORWARD -j KeenPbrMeta443") !=
        std::string::npos);
  CHECK(transactions.find("-X KeenPbrMeta443_B") !=
        std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("Meta UDP 443 iptables publication repairs exact hook order") {
  IptablesTestTempDir temp;
  write_meta_udp443_test_tools(temp.path());
  const auto state = temp.path() / "state";
  const auto scripts = temp.path() / "scripts";
  const auto last_script = temp.path() / "last-script";
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_META_STATE");
  IptablesTestEnvironment scripts_env("KPBR_META_SCRIPTS");
  IptablesTestEnvironment last_env("KPBR_META_LAST_SCRIPT");
  IptablesTestEnvironment fail_stage("KPBR_META_FAIL_STAGE");
  IptablesTestEnvironment fail_disable("KPBR_META_FAIL_DISABLE");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  scripts_env.set(scripts.string());
  last_env.set(last_script.string());
  fail_stage.set("0");
  fail_disable.set("0");
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");
  testing::reset_restore_wait_option_probe_for_test();

  for (const auto* drift : {"A-duplicate", "A-reordered"}) {
    {
      std::ofstream out(state);
      out << drift;
    }
    CHECK_NOTHROW(T::publish_forward_reject_dispatcher(
        FirewallSetGeneration::B));
    CHECK_NOTHROW(T::verify_forward_reject_generation(
        FirewallSetGeneration::B));
  }
  const auto transactions = read_iptables_test_file(scripts);
  CHECK(transactions.find(
            "-D FORWARD -j KeenPbrMeta443\n"
            "-D FORWARD -j KeenPbrMeta443\n") !=
        std::string::npos);
  CHECK(transactions.find("-I FORWARD 1 -j KeenPbrMeta443") !=
        std::string::npos);

  {
    std::ofstream out(state);
    out << "conditional";
  }
  const auto before = read_iptables_test_file(scripts);
  CHECK_THROWS_AS(
      T::publish_forward_reject_dispatcher(FirewallSetGeneration::B),
      TransientFirewallError);
  CHECK(read_iptables_test_file(scripts) == before);

  {
    std::ofstream out(state);
    out << "direct-A";
  }
  CHECK_THROWS_AS(
      T::publish_forward_reject_dispatcher(FirewallSetGeneration::B),
      TransientFirewallError);
  CHECK(read_iptables_test_file(scripts) == before);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("Meta UDP 443 failed staging preserves the active generation") {
  IptablesTestTempDir temp;
  write_meta_udp443_test_tools(temp.path());
  const auto state = temp.path() / "state";
  const auto scripts = temp.path() / "scripts";
  const auto last_script = temp.path() / "last-script";
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_META_STATE");
  IptablesTestEnvironment scripts_env("KPBR_META_SCRIPTS");
  IptablesTestEnvironment last_env("KPBR_META_LAST_SCRIPT");
  IptablesTestEnvironment fail_stage("KPBR_META_FAIL_STAGE");
  IptablesTestEnvironment fail_disable("KPBR_META_FAIL_DISABLE");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  scripts_env.set(scripts.string());
  last_env.set(last_script.string());
  fail_stage.set("1");
  fail_disable.set("0");
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");
  {
    std::ofstream out(state);
    out << "A";
  }
  testing::reset_restore_wait_option_probe_for_test();

  CHECK_THROWS_AS(
      T::stage_then_publish_forward_reject(FirewallSetGeneration::B),
      FirewallError);
  CHECK(read_iptables_test_file(state).find('A') != std::string::npos);
  CHECK(read_iptables_test_file(scripts).find(
            "-A KeenPbrMeta443 -j KeenPbrMeta443_B") ==
        std::string::npos);

  fail_stage.set("0");
  {
    std::ofstream out(state);
    out << "direct-B";
  }
  const auto before_direct_reference =
      read_iptables_test_file(scripts);
  CHECK_THROWS_AS(
      T::stage_then_publish_forward_reject(FirewallSetGeneration::B),
      TransientFirewallError);
  CHECK(read_iptables_test_file(scripts) == before_direct_reference);
  CHECK(read_iptables_test_file(state).find("direct-B") !=
        std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("Meta UDP 443 balanced disable is atomic and cleanup fails loudly") {
  IptablesTestTempDir temp;
  write_meta_udp443_test_tools(temp.path());
  const auto state = temp.path() / "state";
  const auto scripts = temp.path() / "scripts";
  const auto last_script = temp.path() / "last-script";
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_META_STATE");
  IptablesTestEnvironment scripts_env("KPBR_META_SCRIPTS");
  IptablesTestEnvironment last_env("KPBR_META_LAST_SCRIPT");
  IptablesTestEnvironment fail_stage("KPBR_META_FAIL_STAGE");
  IptablesTestEnvironment fail_disable("KPBR_META_FAIL_DISABLE");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  scripts_env.set(scripts.string());
  last_env.set(last_script.string());
  fail_stage.set("0");
  fail_disable.set("0");
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");
  testing::reset_restore_wait_option_probe_for_test();

  {
    std::ofstream out(state);
    out << "A-duplicate";
  }
  CHECK_NOTHROW(T::disable_forward_reject_scaffold());
  CHECK(T::inspect_forward_reject_state(/*expected=*/false) ==
        OwnedForwardUdpRejectState::healthy);
  const auto disabled_transactions = read_iptables_test_file(scripts);
  CHECK(disabled_transactions.find(
            "-D FORWARD -j KeenPbrMeta443\n"
            "-D FORWARD -j KeenPbrMeta443\n") !=
        std::string::npos);
  CHECK(disabled_transactions.find("-X KeenPbrMeta443_A") !=
        std::string::npos);
  const auto before_already_balanced =
      read_iptables_test_file(scripts);
  CHECK_NOTHROW(T::disable_forward_reject_scaffold());
  CHECK(read_iptables_test_file(scripts) == before_already_balanced);

  {
    std::ofstream out(state);
    out << "A";
  }
  fail_disable.set("1");
  CHECK(T::cleanup_forward_reject_failure_is_loud());
  CHECK(read_iptables_test_file(state).find('A') != std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("Meta UDP 443 iptables inspector distinguishes drift and errors") {
  IptablesTestTempDir temp;
  write_meta_udp443_test_tools(temp.path());
  const auto state = temp.path() / "state";
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_META_STATE");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  const auto set_state = [&state](const char* value) {
    std::ofstream out(state);
    out << value;
  };
  set_state("missing");
  CHECK(T::inspect_forward_reject_state(/*expected=*/true) ==
        OwnedForwardUdpRejectState::missing);
  CHECK(T::inspect_forward_reject_state(/*expected=*/false) ==
        OwnedForwardUdpRejectState::healthy);
  set_state("A-reordered");
  CHECK(T::inspect_forward_reject_state(/*expected=*/true) ==
        OwnedForwardUdpRejectState::stale);
  set_state("direct-A");
  CHECK(T::inspect_forward_reject_state(/*expected=*/true) ==
        OwnedForwardUdpRejectState::stale);
  set_state("wrong-rule");
  CHECK(T::inspect_forward_reject_state(/*expected=*/true) ==
        OwnedForwardUdpRejectState::stale);
  set_state("duplicate-rule");
  CHECK(T::inspect_forward_reject_state(/*expected=*/true) ==
        OwnedForwardUdpRejectState::stale);
  set_state("A");
  CHECK(T::inspect_forward_reject_state(/*expected=*/false) ==
        OwnedForwardUdpRejectState::stale);
  set_state("unknown");
  CHECK(T::inspect_forward_reject_state(/*expected=*/true) ==
        OwnedForwardUdpRejectState::unknown);
}

TEST_CASE(
    "Meta UDP 443 published ownership survives verification failure for cleanup") {
  IptablesTestTempDir temp;
  write_meta_udp443_test_tools(temp.path());
  const auto state = temp.path() / "state";
  const auto scripts = temp.path() / "scripts";
  const auto last_script = temp.path() / "last-script";
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_META_STATE");
  IptablesTestEnvironment scripts_env("KPBR_META_SCRIPTS");
  IptablesTestEnvironment last_env("KPBR_META_LAST_SCRIPT");
  IptablesTestEnvironment publish_state("KPBR_META_PUBLISH_STATE");
  IptablesTestEnvironment fail_stage("KPBR_META_FAIL_STAGE");
  IptablesTestEnvironment fail_disable("KPBR_META_FAIL_DISABLE");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  scripts_env.set(scripts.string());
  last_env.set(last_script.string());
  publish_state.set("wrong-rule");
  fail_stage.set("0");
  fail_disable.set("0");
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");
  {
    std::ofstream out(state);
    out << "missing";
  }
  testing::reset_restore_wait_option_probe_for_test();

  const auto [verification_failed, owned_after_publish] =
      T::publish_verify_failure_then_cleanup();
  CHECK(verification_failed);
  CHECK(owned_after_publish);
  CHECK(read_iptables_test_file(state).find("missing") !=
        std::string::npos);
  CHECK(read_iptables_test_file(scripts).find(
            "-X KeenPbrMeta443_A") != std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("preserve apply keeps existing NAT when raw companion hook fails") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "iptables-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_IPTABLES_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-t raw -S')\n"
      "    printf '%s\\n' '-N KeenPbrRaw' '-A KeenPbrRaw -j KeenPbrRaw_A'\n"
      "    ;;\n"
      "  '-t mangle -S')\n"
      "    printf '%s\\n' '-N KeenPbrOutput' "
      "'-A KeenPbrOutput -j KeenPbrOutput_A'\n"
      "    ;;\n"
      "  '-t raw -S PREROUTING')\n"
      "    printf '%s\\n' '-A PREROUTING -j KeenPbrRaw'\n"
      "    ;;\n"
      "  '-t mangle -S OUTPUT')\n"
      "    printf '%s\\n' '-A OUTPUT -j KeenPbrOutput'\n"
      "    ;;\n"
      "  '-t mangle -S PREROUTING')\n"
      "    echo 'invalid argument' >&2\n"
      "    exit 2\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ] && [ \"$2\" = 0 ]; then exit 0; fi\n"
      "/bin/cat >/dev/null\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_IPTABLES_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::apply_preserve_with_existing_nat_and_raw_hook_failure(),
      FirewallError);
  const std::string command_log = read_iptables_test_file(calls);
  CHECK(command_log.find("-t mangle -S PREROUTING") != std::string::npos);
  CHECK(command_log.find("-t nat ") == std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("raw family is restaged when Keenetic removes a hook target once") {
  IptablesTestTempDir temp;
  const auto state = temp.path() / "hook-state";
  const auto calls = temp.path() / "iptables-calls";
  const auto restores = temp.path() / "restore-scripts";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_IPTABLES_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "case \"$*\" in\n"
      "  '-t raw -S PREROUTING')\n"
      "    echo '-A PREROUTING -j KeenPbrRaw' ;;\n"
      "  '-t mangle -S OUTPUT')\n"
      "    echo '-A OUTPUT -j KeenPbrOutput' ;;\n"
      "  '-t mangle -S PREROUTING')\n"
      "    [ \"$(cat \"$KPBR_HOOK_STATE\" 2>/dev/null)\" = repaired ] && "
      "echo '-A PREROUTING -j KeenPbrRawCt' ;;\n"
      "  '-t mangle -A PREROUTING -j KeenPbrRawCt')\n"
      "    if [ ! -f \"$KPBR_HOOK_STATE\" ]; then\n"
      "      : > \"$KPBR_HOOK_STATE\"\n"
      "      printf 'iptables v1.4.21: Couldn\\047t load target "
      "\\140KeenPbrRawCt\\047:No such file or directory\\n' >&2\n"
      "      exit 2\n"
      "    fi\n"
      "    echo repaired > \"$KPBR_HOOK_STATE\" ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ] && [ \"$2\" = 0 ]; then exit 0; fi\n"
      "{ echo '=== restore ==='; /bin/cat; } >> \"$KPBR_RESTORE_SCRIPTS\"\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_HOOK_STATE");
  IptablesTestEnvironment calls_env("KPBR_IPTABLES_CALLS");
  IptablesTestEnvironment restores_env("KPBR_RESTORE_SCRIPTS");
  use_iptables_test_path(path, temp.path());
  state_env.set(state.string());
  calls_env.set(calls.string());
  restores_env.set(restores.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_NOTHROW(T::apply_raw_family_with_hook_repair_for_test());
  const std::string scripts = read_iptables_test_file(restores);
  const std::string command_log = read_iptables_test_file(calls);
  const auto count_script = [&scripts](std::string_view needle) {
    std::size_t count = 0U;
    for (std::size_t pos = 0U;
         (pos = scripts.find(needle, pos)) != std::string::npos;
         pos += 1U) {
      ++count;
    }
    return count;
  };
  CHECK(count_script(":KeenPbrRawCt - [0:0]") == 2U);
  CHECK(count_script(":KeenPbrOutput_B - [0:0]") == 2U);
  CHECK(count_script(":KeenPbrRaw_B - [0:0]") == 2U);
  std::size_t append_count = 0U;
  for (std::size_t pos = 0U;
       (pos = command_log.find(
            "-t mangle -A PREROUTING -j KeenPbrRawCt", pos)) !=
           std::string::npos;
       pos += 1U) {
    ++append_count;
  }
  CHECK(append_count == 2U);
  CHECK_FALSE(std::filesystem::exists(temp.path() / "last-failure"));
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("raw family hook target repair remains bounded") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "iptables-calls";
  const auto restores = temp.path() / "restore-scripts";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_IPTABLES_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "case \"$*\" in\n"
      "  '-t raw -S PREROUTING')\n"
      "    echo '-A PREROUTING -j KeenPbrRaw' ;;\n"
      "  '-t mangle -S OUTPUT')\n"
      "    echo '-A OUTPUT -j KeenPbrOutput' ;;\n"
      "  '-t mangle -S PREROUTING') exit 0 ;;\n"
      "  '-t mangle -A PREROUTING -j KeenPbrRawCt')\n"
      "    printf 'iptables v1.4.21: Couldn\\047t load target "
      "\\140KeenPbrRawCt\\047:No such file or directory\\n' >&2\n"
      "    exit 2 ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ] && [ \"$2\" = 0 ]; then exit 0; fi\n"
      "{ echo '=== restore ==='; /bin/cat; } >> \"$KPBR_RESTORE_SCRIPTS\"\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_IPTABLES_CALLS");
  IptablesTestEnvironment restores_env("KPBR_RESTORE_SCRIPTS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  restores_env.set(restores.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::apply_raw_family_with_hook_repair_for_test(),
      TransientFirewallError);
  const std::string scripts = read_iptables_test_file(restores);
  const auto count_script = [&scripts](std::string_view needle) {
    std::size_t count = 0U;
    for (std::size_t pos = 0U;
         (pos = scripts.find(needle, pos)) != std::string::npos;
         pos += 1U) {
      ++count;
    }
    return count;
  };
  CHECK(count_script(":KeenPbrRawCt - [0:0]") == 5U);
  CHECK(count_script(":KeenPbrOutput_B - [0:0]") == 5U);
  CHECK(count_script(":KeenPbrRaw_B - [0:0]") == 5U);
  CHECK(std::filesystem::exists(temp.path() / "last-failure"));
  CHECK(read_iptables_test_file(temp.path() / "last-failure")
            .find("KeenPbrRawCt") != std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("raw family is not restaged for a non-race permanent failure") {
  IptablesTestTempDir temp;
  const auto restores = temp.path() / "restore-scripts";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "case \"$*\" in\n"
      "  '-t raw -S PREROUTING')\n"
      "    echo '-A PREROUTING -j KeenPbrRaw' ;;\n"
      "  '-t mangle -S OUTPUT')\n"
      "    echo '-A OUTPUT -j KeenPbrOutput' ;;\n"
      "  '-t mangle -S PREROUTING') exit 0 ;;\n"
      "  '-t mangle -A PREROUTING -j KeenPbrRawCt')\n"
      "    echo 'iptables: Permission denied.' >&2\n"
      "    exit 2 ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ] && [ \"$2\" = 0 ]; then exit 0; fi\n"
      "{ echo '=== restore ==='; /bin/cat; } >> \"$KPBR_RESTORE_SCRIPTS\"\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment restores_env("KPBR_RESTORE_SCRIPTS");
  use_iptables_test_path(path, temp.path());
  restores_env.set(restores.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::apply_raw_family_with_hook_repair_for_test(),
      FirewallError);
  const std::string scripts = read_iptables_test_file(restores);
  std::size_t companion_count = 0U;
  for (std::size_t pos = 0U;
       (pos = scripts.find(":KeenPbrRawCt - [0:0]", pos)) !=
           std::string::npos;
       pos += 1U) {
    ++companion_count;
  }
  CHECK(companion_count == 1U);
  CHECK(std::filesystem::exists(temp.path() / "last-failure"));
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("NAT legacy preflight uses deterministic unhooked validation chains") {
  const std::string active = T::build_dns_nat_script(
      {}, /*dns_redirect=*/true, /*router_origin_snat=*/true, {"nwg2"});
  const std::string validation = T::build_nat_validation_script(active);

  CHECK(validation.find(":KeenPbrDnsValidate - [0:0]\n") !=
        std::string::npos);
  CHECK(validation.find(":KeenPbrSnatValidate - [0:0]\n") !=
        std::string::npos);
  CHECK(validation.find(
            "-A KeenPbrDnsValidate -p udp --dport 53 "
            "-j REDIRECT --to-ports 53\n") != std::string::npos);
  CHECK(validation.find(
            "-A KeenPbrSnatValidate -o nwg2 -m mark ! "
            "--mark 0x0/0xffffffff -j MASQUERADE\n") !=
        std::string::npos);
  CHECK(validation.find("-F KeenPbrDnsValidate\n") != std::string::npos);
  CHECK(validation.find("-F KeenPbrSnatValidate\n") != std::string::npos);
  CHECK(validation.find("-A PREROUTING -j") == std::string::npos);
  CHECK(validation.find("-A POSTROUTING -j") == std::string::npos);
  CHECK(validation.find("KeenPbrDnsRdr") == std::string::npos);
  CHECK(validation.find("KeenPbrSnat\n") == std::string::npos);
}

TEST_CASE("failed exact NAT preflight does not clean up active NAT") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "iptables-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_IPTABLES_CALLS\"\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "[ \"$1\" = --test ] && [ \"$#\" -eq 1 ] && exit 0\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 0 ] && exit 0\n"
      "/bin/cat >/dev/null\n"
      "echo 'iptables-restore: line 4 failed' >&2\n"
      "exit 1\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_IPTABLES_CALLS");
  path.set(temp.path().string());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(T::apply_preserve_nat_for_test(), FirewallError);
  CHECK(read_iptables_test_file(calls).empty());
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("failed NAT commit keeps previously hooked active NAT") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "iptables-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_IPTABLES_CALLS\"\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "[ \"$1\" = --test ] && [ \"$#\" -eq 1 ] && exit 0\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 0 ] && exit 0\n"
      "/bin/cat >/dev/null\n"
      "case \" $* \" in\n"
      "  *' --test '*) exit 0 ;;\n"
      "esac\n"
      "echo 'iptables-restore: line 4 failed' >&2\n"
      "exit 1\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_IPTABLES_CALLS");
  path.set(temp.path().string());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(T::apply_preserve_nat_for_test(), FirewallError);
  // The new restore transaction failed before hook reconciliation. No
  // iptables -D/-F/-X cleanup touched the previously working NAT chains.
  CHECK(read_iptables_test_file(calls).empty());
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("failed legacy NAT preflight only cleans validation chains") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "iptables-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_IPTABLES_CALLS\"\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "[ \"$1\" = --test ] && "
      "{ echo \"unrecognized option '--test'\" >&2; exit 1; }\n"
      "[ \"$1\" = -w ] && exit 1\n"
      "/bin/cat >/dev/null\n"
      "echo 'iptables-restore: line 4 failed' >&2\n"
      "exit 1\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_IPTABLES_CALLS");
  path.set(temp.path().string());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(T::apply_preserve_nat_for_test(), FirewallError);
  const std::string command_log = read_iptables_test_file(calls);
  CHECK(command_log.find("KeenPbrDnsValidate") != std::string::npos);
  CHECK(command_log.find("KeenPbrSnatValidate") != std::string::npos);
  CHECK(command_log.find("KeenPbrDnsRdr") == std::string::npos);
  CHECK(command_log.find("-F KeenPbrSnat\n") == std::string::npos);
  CHECK(command_log.find("-X KeenPbrSnat\n") == std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("transient IPv6 nat inspection is not downgraded to unsupported") {
  IptablesTestTempDir temp;
  write_iptables_test_executable(
      temp.path() / "ip6tables",
      "#!/bin/sh\n"
      "echo 'xtables lock is temporarily unavailable' >&2\n"
      "exit 4\n");
  IptablesTestEnvironment path("PATH");
  use_iptables_test_path(path, temp.path());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  CHECK_THROWS_AS(
      T::apply_preserve_ipv6_nat_for_test(),
      TransientFirewallError);
}

TEST_CASE("partial IPv6 NAT hook reconciliation is surfaced") {
  IptablesTestTempDir temp;
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-t nat -S PREROUTING')\n"
      "    echo '-A PREROUTING -j KeenPbrDnsRdr'\n"
      "    ;;\n"
      "  '-t nat -S KeenPbrSnat')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "ip6tables",
      "#!/bin/sh\n"
      "# The table exists, but the PREROUTING hook never becomes visible\n"
      "# after a nominally successful mutation.\n"
      "exit 0\n");
  for (const auto* name : {"iptables-restore", "ip6tables-restore"}) {
    write_iptables_test_executable(
        temp.path() / name,
        "#!/bin/sh\n"
        "/bin/cat >/dev/null\n"
        "exit 0\n");
  }
  IptablesTestEnvironment path("PATH");
  use_iptables_test_path(path, temp.path());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::apply_preserve_ipv6_nat_for_test(),
      TransientFirewallError);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("fresh daemon removes retained IPv6 NAT when disabled") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "ip6tables-calls";
  const auto removed = temp.path() / "ipv6-dns-hook-removed";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-t nat -S PREROUTING')\n"
      "    echo '-A PREROUTING -j KeenPbrDnsRdr'\n"
      "    ;;\n"
      "  '-t nat -S KeenPbrSnat')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "ip6tables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_IP6TABLES_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-t nat -S PREROUTING')\n"
      "    [ -f \"$KPBR_IP6_HOOK_REMOVED\" ] || "
      "echo '-A PREROUTING -j KeenPbrDnsRdr'\n"
      "    ;;\n"
      "  '-t nat -D PREROUTING -j KeenPbrDnsRdr')\n"
      "    : > \"$KPBR_IP6_HOOK_REMOVED\"\n"
      "    ;;\n"
      "  '-t nat -S POSTROUTING')\n"
      "    ;;\n"
      "  '-t nat -S KeenPbrDnsRdr'|'-t nat -S KeenPbrSnat')\n"
      "    echo 'ip6tables: No chain/target/match by that name.' >&2\n"
      "    exit 1\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "/bin/cat >/dev/null\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_IP6TABLES_CALLS");
  IptablesTestEnvironment removed_env("KPBR_IP6_HOOK_REMOVED");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  removed_env.set(removed.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_FALSE(T::apply_preserve_nat_cleans_untracked_ipv6_for_test());
  const std::string command_log = read_iptables_test_file(calls);
  CHECK(command_log.find(
            "-t nat -D PREROUTING -j KeenPbrDnsRdr") !=
        std::string::npos);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("failed live NAT removal retains ownership for retry") {
  IptablesTestTempDir temp;
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "echo 'xtables lock is temporarily unavailable' >&2\n"
      "exit 4\n");
  IptablesTestEnvironment path("PATH");
  use_iptables_test_path(path, temp.path());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  const auto [caught_transient, still_owned] =
      T::cleanup_nat_failure_retains_ownership_for_test();
  CHECK(caught_transient);
  CHECK(still_owned);
}

TEST_CASE("fresh daemon removes untracked IPv4 and IPv6 NAT when disabled") {
  IptablesTestTempDir temp;
  const auto v4_calls = temp.path() / "v4-calls";
  const auto v6_calls = temp.path() / "v6-calls";
  const auto v4_removed = temp.path() / "v4-removed";
  const auto v6_removed = temp.path() / "v6-removed";
  const std::string script =
      "#!/bin/sh\n"
      "case \"$0\" in\n"
      "  *ip6tables) calls=\"$KPBR_V6_CALLS\"; "
      "removed=\"$KPBR_V6_REMOVED\" ;;\n"
      "  *) calls=\"$KPBR_V4_CALLS\"; removed=\"$KPBR_V4_REMOVED\" ;;\n"
      "esac\n"
      "printf '%s\\n' \"$*\" >> \"$calls\"\n"
      "case \"$*\" in\n"
      "  '-t nat -S PREROUTING')\n"
      "    [ -f \"$removed\" ] || "
      "echo '-A PREROUTING -j KeenPbrDnsRdr'\n"
      "    ;;\n"
      "  '-t nat -D PREROUTING -j KeenPbrDnsRdr')\n"
      "    : > \"$removed\"\n"
      "    ;;\n"
      "  '-t nat -S POSTROUTING')\n"
      "    ;;\n"
      "  '-t nat -S KeenPbrDnsRdr'|'-t nat -S KeenPbrSnat')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n";
  write_iptables_test_executable(temp.path() / "iptables", script);
  write_iptables_test_executable(temp.path() / "ip6tables", script);
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment v4_calls_env("KPBR_V4_CALLS");
  IptablesTestEnvironment v6_calls_env("KPBR_V6_CALLS");
  IptablesTestEnvironment v4_removed_env("KPBR_V4_REMOVED");
  IptablesTestEnvironment v6_removed_env("KPBR_V6_REMOVED");
  use_iptables_test_path(path, temp.path());
  v4_calls_env.set(v4_calls.string());
  v6_calls_env.set(v6_calls.string());
  v4_removed_env.set(v4_removed.string());
  v6_removed_env.set(v6_removed.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  CHECK_NOTHROW(T::apply_preserve_without_nat_for_test());
  CHECK(read_iptables_test_file(v4_calls).find(
            "-t nat -D PREROUTING -j KeenPbrDnsRdr") !=
        std::string::npos);
  CHECK(read_iptables_test_file(v6_calls).find(
            "-t nat -D PREROUTING -j KeenPbrDnsRdr") !=
        std::string::npos);
}

TEST_CASE("IPv4 NAT apply succeeds when ip6tables is absent") {
  IptablesTestTempDir temp;
  const auto restore_calls = temp.path() / "restore-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-t nat -S PREROUTING')\n"
      "    echo '-A PREROUTING -j KeenPbrDnsRdr'\n"
      "    ;;\n"
      "  '-t nat -S POSTROUTING')\n"
      "    echo '-A POSTROUTING -j KeenPbrSnat'\n"
      "    ;;\n"
  "  '-t nat -S KeenPbrSnat')\n"
      "    printf '%s\\n' "
      "'-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' "
      "'-A KeenPbrSnat -o nwg2 -m mark ! "
      "--mark 0x0/0xffffffff -j MASQUERADE'\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "printf x >> \"$KPBR_V4_RESTORE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_V4_RESTORE_CALLS");
  // Deliberately exclude the host PATH so the execvp probe observes the same
  // missing-ip6tables exit 127 as an IPv4-only Entware installation.
  path.set(temp.path().string());
  calls_env.set(restore_calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK(T::apply_preserve_nat_for_test() == OwnedSnatState::healthy);
  CHECK_FALSE(read_iptables_test_file(restore_calls).empty());
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("preserve apply restores an externally removed SNAT chain and hook") {
  IptablesTestTempDir temp;
  const auto dns_hook = temp.path() / "dns-hook";
  const auto snat_hook = temp.path() / "snat-hook";
  const auto snat_chain = temp.path() / "snat-chain";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-t nat -S PREROUTING')\n"
      "    [ -f \"$KPBR_DNS_HOOK\" ] && "
      "echo '-A PREROUTING -j KeenPbrDnsRdr'\n"
      "    ;;\n"
      "  '-t nat -A PREROUTING -j KeenPbrDnsRdr')\n"
      "    : > \"$KPBR_DNS_HOOK\"\n"
      "    ;;\n"
      "  '-t nat -S POSTROUTING')\n"
      "    [ -f \"$KPBR_SNAT_HOOK\" ] && "
      "echo '-A POSTROUTING -j KeenPbrSnat'\n"
      "    ;;\n"
      "  '-t nat -A POSTROUTING -j KeenPbrSnat')\n"
      "    : > \"$KPBR_SNAT_HOOK\"\n"
      "    ;;\n"
      "  '-t nat -S KeenPbrSnat')\n"
      "    if [ -f \"$KPBR_SNAT_CHAIN\" ]; then\n"
      "      printf '%s\\n' "
      "'-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' "
      "'-A KeenPbrSnat -o nwg2 -m mark ! "
      "--mark 0x0/0xffffffff -j MASQUERADE'\n"
      "    else\n"
      "      echo 'iptables: No chain/target/match by that name.' >&2\n"
      "      exit 1\n"
      "    fi\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "payload=\"$KPBR_SNAT_CHAIN.payload\"\n"
      "/bin/cat > \"$payload\"\n"
      "if /bin/grep -q '^:KeenPbrSnat ' \"$payload\"; then\n"
      "  : > \"$KPBR_SNAT_CHAIN\"\n"
      "fi\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment dns_hook_env("KPBR_DNS_HOOK");
  IptablesTestEnvironment snat_hook_env("KPBR_SNAT_HOOK");
  IptablesTestEnvironment snat_chain_env("KPBR_SNAT_CHAIN");
  path.set(temp.path().string());
  dns_hook_env.set(dns_hook.string());
  snat_hook_env.set(snat_hook.string());
  snat_chain_env.set(snat_chain.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            /*expected_interfaces=*/{"nwg2"}) ==
        OwnedSnatState::missing);
  CHECK(T::apply_preserve_nat_for_test() == OwnedSnatState::healthy);
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            /*expected_interfaces=*/{"nwg2"}) ==
        OwnedSnatState::healthy);
  CHECK(std::filesystem::exists(snat_chain));
  CHECK(std::filesystem::exists(snat_hook));
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("NAT cleanup succeeds when ip6tables is absent") {
  IptablesTestTempDir temp;
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-t nat -S KeenPbrDnsRdr'|'-t nat -S KeenPbrSnat')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  path.set(temp.path().string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  CHECK_NOTHROW(T::apply_preserve_without_nat_for_test());
}

TEST_CASE("transient restore test probe is not cached as unsupported") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "printf x >> \"$KPBR_TEST_PROBE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "echo 'xtables lock is temporarily unavailable' >&2\n"
      "exit 4\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_TEST_PROBE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      testing::restore_test_option_supported_for_test("iptables-restore"),
      TransientFirewallError);
  CHECK_THROWS_AS(
      testing::restore_test_option_supported_for_test("iptables-restore"),
      TransientFirewallError);
  CHECK(read_iptables_test_file(calls) == "xx");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("explicit unsupported restore test option is cached") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "printf x >> \"$KPBR_TEST_PROBE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "echo \"unrecognized option '--test'\" >&2\n"
      "exit 2\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_TEST_PROBE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_FALSE(
      testing::restore_test_option_supported_for_test("iptables-restore"));
  CHECK_FALSE(
      testing::restore_test_option_supported_for_test("iptables-restore"));
  CHECK(read_iptables_test_file(calls) == "x");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("xtables kernel matcher inventory requires an exact registration") {
  IptablesTestTempDir temp;
  const auto inventory = temp.path() / "ip_tables_matches";
  const auto modprobe_calls = temp.path() / "modprobe-calls";
  write_iptables_test_executable(
      temp.path() / "modprobe",
      "#!/bin/sh\n"
      "printf x >> \"$KPBR_TEST_MODPROBE_CALLS\"\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_TEST_MODPROBE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(modprobe_calls.string());
  {
    std::ofstream output(inventory);
    output << "mark\nphysdev_extra\nconntrack\n";
  }

  CHECK_FALSE(testing::xtables_match_registered_for_test(
      inventory.string(), "physdev"));
  CHECK_FALSE(testing::xtables_match_registered_for_test(
      (temp.path() / "missing").string(), "physdev"));

  FirewallGlobalPrefilter bridged_sstp;
  bridged_sstp.bypass_bridge_source_selectors_v4 = {
      {"br0", "sstp-br-link", "172.16.1.0/24"}};
  CHECK_THROWS_WITH_AS(
      testing::iptables_effective_prefilter_for_test(
          bridged_sstp,
          /*effective_ipv6=*/false,
          inventory.string(),
          (temp.path() / "ip6_tables_matches").string()),
      "Cannot exclude clients of a bridged SSTP server: this firmware "
      "kernel does not provide the iptables physdev matcher. The previous "
      "firewall ruleset was kept unchanged.",
      FirewallError);
  CHECK_FALSE(std::filesystem::exists(modprobe_calls));

  FirewallGlobalPrefilter direct_sstp;
  direct_sstp.bypass_source_selectors_v4 = {
      {"sstp0", "172.16.1.0/24"}};
  CHECK_NOTHROW(testing::iptables_effective_prefilter_for_test(
      direct_sstp,
      /*effective_ipv6=*/false,
      (temp.path() / "missing").string(),
      (temp.path() / "ip6_tables_matches").string()));
  CHECK_FALSE(std::filesystem::exists(modprobe_calls));

  {
    std::ofstream output(inventory, std::ios::app);
    output << "physdev\n";
  }
  CHECK(testing::xtables_match_registered_for_test(
      inventory.string(), "physdev"));
  const auto effective =
      testing::iptables_effective_prefilter_for_test(
          bridged_sstp,
          /*effective_ipv6=*/false,
          inventory.string(),
          (temp.path() / "ip6_tables_matches").string());
  REQUIRE(effective.bypass_bridge_source_selectors_v4.size() == 1U);
  CHECK(
      effective.bypass_bridge_source_selectors_v4.front().interface ==
      "br0");
  CHECK(
      effective.bypass_bridge_source_selectors_v4.front().bridge_port ==
      "sstp-br-link");
  CHECK(
      effective.bypass_bridge_source_selectors_v4.front().cidr ==
      "172.16.1.0/24");
}

TEST_CASE("iptables restore wait capability cache is independent per tool") {
  IptablesTestTempDir temp;
  const auto v4_calls = temp.path() / "v4-calls";
  const auto v6_calls = temp.path() / "v6-calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\nprintf x >> \"$KPBR_V4_CALLS\"\nexit 0\n");
  write_iptables_test_executable(
      temp.path() / "ip6tables-restore",
      "#!/bin/sh\nprintf x >> \"$KPBR_V6_CALLS\"\nexit 1\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment v4("KPBR_V4_CALLS");
  IptablesTestEnvironment v6("KPBR_V6_CALLS");
  use_iptables_test_path(path, temp.path());
  v4.set(v4_calls.string());
  v6.set(v6_calls.string());

  testing::reset_restore_wait_option_probe_for_test();
  CHECK(testing::restore_wait_option_supported_for_test("iptables-restore"));
  CHECK_FALSE(testing::restore_wait_option_supported_for_test("ip6tables-restore"));
  CHECK(testing::restore_wait_option_supported_for_test("iptables-restore"));
  CHECK_FALSE(testing::restore_wait_option_supported_for_test("ip6tables-restore"));
  CHECK(read_iptables_test_file(v4_calls) == "x");
  CHECK(read_iptables_test_file(v6_calls) == "x");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("iptables control wait capability and argv are independent per family") {
  IptablesTestTempDir temp;
  const auto v4_calls = temp.path() / "v4-control-calls";
  const auto v6_calls = temp.path() / "v6-control-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_V4_CONTROL_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "  '-w 2 -t filter -S') echo v4-wait; exit 0 ;;\n"
      "esac\n"
      "echo unexpected >&2\n"
      "exit 64\n");
  write_iptables_test_executable(
      temp.path() / "ip6tables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_V6_CONTROL_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo \"ip6tables: unknown option '-w'\" >&2\n"
      "    exit 2 ;;\n"
      "  '-t filter -S') echo v6-legacy; exit 0 ;;\n"
      "esac\n"
      "echo unexpected >&2\n"
      "exit 64\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment v4_calls_env("KPBR_V4_CONTROL_CALLS");
  IptablesTestEnvironment v6_calls_env("KPBR_V6_CONTROL_CALLS");
  use_iptables_test_path(path, temp.path());
  v4_calls_env.set(v4_calls.string());
  v6_calls_env.set(v6_calls.string());

  testing::reset_iptables_control_runner_for_test();
  testing::reset_restore_wait_option_probe_for_test();
  const auto v4_support =
      testing::control_wait_option_supported_for_test("iptables");
  const auto v6_support =
      testing::control_wait_option_supported_for_test("ip6tables");
  REQUIRE(v4_support.has_value());
  REQUIRE(v6_support.has_value());
  CHECK(*v4_support);
  CHECK_FALSE(*v6_support);

  // Both second lookups are cached, while the real commands use the exact
  // argv appropriate for their independently detected binaries.
  CHECK(*testing::control_wait_option_supported_for_test("iptables"));
  CHECK_FALSE(*testing::control_wait_option_supported_for_test("ip6tables"));
  const auto v4 = testing::run_iptables_control_for_test(
      {"iptables", "-t", "filter", "-S"});
  const auto v6 = testing::run_iptables_control_for_test(
      {"ip6tables", "-t", "filter", "-S"});
  CHECK(v4.exit_code == 0);
  CHECK(v4.stdout_output.find("v4-wait") != std::string::npos);
  CHECK(v6.exit_code == 0);
  CHECK(v6.stdout_output.find("v6-legacy") != std::string::npos);
  CHECK(read_iptables_test_file(v4_calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w 2 -t filter -S\n");
  CHECK(read_iptables_test_file(v6_calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-t filter -S\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("busy iptables control wait probe does not poison capability cache") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "control-probe-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "count=0\n"
      "[ -f \"$KPBR_CONTROL_PROBE_CALLS\" ] && "
      "count=$(/bin/cat \"$KPBR_CONTROL_PROBE_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_CONTROL_PROBE_CALLS\"\n"
      "if [ \"$count\" -eq 1 ]; then\n"
      "  echo 'Another app is currently holding the xtables lock' >&2\n"
      "  exit 4\n"
      "fi\n"
      "echo 'iptables: No chain/target/match by that name.' >&2\n"
      "exit 1\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_CONTROL_PROBE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_FALSE(
      testing::control_wait_option_supported_for_test("iptables")
          .has_value());
  const auto recovered =
      testing::control_wait_option_supported_for_test("iptables");
  REQUIRE(recovered.has_value());
  CHECK(*recovered);
  CHECK(*testing::control_wait_option_supported_for_test("iptables"));
  CHECK(read_iptables_test_file(calls) == "2\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("busy control probe uses bounded wait for the current command") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "busy-control-calls";
  write_iptables_test_executable(
      temp.path() / "ip6tables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_BUSY_CONTROL_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'xtables lock is temporarily unavailable' >&2\n"
      "    exit 4 ;;\n"
      "  '-w 2 -t filter -S') echo recovered; exit 0 ;;\n"
      "esac\n"
      "exit 64\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_BUSY_CONTROL_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_restore_wait_option_probe_for_test();
  const auto result = testing::run_iptables_control_for_test(
      {"ip6tables", "-t", "filter", "-S"});
  CHECK(result.exit_code == 0);
  CHECK(result.stdout_output.find("recovered") != std::string::npos);
  CHECK(read_iptables_test_file(calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w 2 -t filter -S\n");
  // Busy was intentionally not cached; a later lookup probes again.
  CHECK_FALSE(
      testing::control_wait_option_supported_for_test("ip6tables")
          .has_value());
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("Keenetic bare wait dialect is detected and bounded externally") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "keenetic-bare-wait-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_BARE_WAIT_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo \"iptables v1.4.21: Bad argument '0'\" >&2\n"
      "    exit 2 ;;\n"
      "  '-w -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "  '-w -t filter -S') echo bare-wait; exit 0 ;;\n"
      "esac\n"
      "echo unexpected >&2\n"
      "exit 64\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_BARE_WAIT_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_iptables_control_runner_for_test();
  testing::reset_restore_wait_option_probe_for_test();
  const auto supported =
      testing::control_wait_option_supported_for_test("iptables");
  REQUIRE(supported.has_value());
  CHECK(*supported);
  CHECK(*testing::control_wait_option_supported_for_test("iptables"));
  const auto result = testing::run_iptables_control_for_test(
      {"iptables", "-t", "filter", "-S"});
  CHECK(result.exit_code == 0);
  CHECK(result.stdout_output.find("bare-wait") != std::string::npos);
  CHECK(read_iptables_test_file(calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w -t filter -S KeenPbrWaitProbe\n"
        "-w -t filter -S\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("Keenetic busy bare probe protects the current command") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "keenetic-busy-bare-calls";
  write_iptables_test_executable(
      temp.path() / "ip6tables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_BUSY_BARE_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo \"ip6tables v1.4.21: Bad argument '0'\" >&2\n"
      "    exit 2 ;;\n"
      "  '-w -t filter -S KeenPbrWaitProbe')\n"
      "    /bin/sleep 3\n"
      "    exit 4 ;;\n"
      "  '-w -t filter -S') echo recovered-after-lock; exit 0 ;;\n"
      "esac\n"
      "exit 64\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_BUSY_BARE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_iptables_control_runner_for_test();
  testing::reset_restore_wait_option_probe_for_test();
  const auto result = testing::run_iptables_control_for_test(
      {"ip6tables", "-t", "filter", "-S"});
  CHECK(result.exit_code == 0);
  CHECK(result.stdout_output.find("recovered-after-lock") !=
        std::string::npos);
  CHECK(read_iptables_test_file(calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w -t filter -S KeenPbrWaitProbe\n"
        "-w -t filter -S\n");
  // The timed-out probe selected bare -w only for that invocation.
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("uncertain bare probe termination blocks the actual command") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "uncertain-bare-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_UNCERTAIN_BARE_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo \"iptables v1.4.21: Bad argument '0'\" >&2\n"
      "    exit 2 ;;\n"
      "  '-w -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    /usr/bin/setsid /bin/sh -c '/bin/sleep 5'\n"
      "    exit 4 ;;\n"
      "  '-w -t filter -S') echo must-not-run; exit 0 ;;\n"
      "esac\n"
      "exit 64\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_UNCERTAIN_BARE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_iptables_control_runner_for_test();
  testing::reset_restore_wait_option_probe_for_test();
  const auto result = testing::run_iptables_control_for_test(
      {"iptables", "-t", "filter", "-S"});
  CHECK(result.timed_out);
  CHECK(result.termination_uncertain);
  CHECK(result.exit_code < 0);
  // Neither the actual command output nor the probe's missing-chain marker
  // may reach semantic absence parsers.
  CHECK(result.stdout_output.empty());
  CHECK(read_iptables_test_file(calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w -t filter -S KeenPbrWaitProbe\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("uncertain actual output is normalized after bare capability cache") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "uncertain-actual-calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_UNCERTAIN_ACTUAL_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo \"iptables v1.4.21: Bad argument '0'\" >&2\n"
      "    exit 2 ;;\n"
      "  '-w -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "  '-w -t filter -S')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    /usr/bin/setsid /bin/sh -c '/bin/sleep 6'\n"
      "    exit 4 ;;\n"
      "esac\n"
      "exit 64\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_UNCERTAIN_ACTUAL_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_iptables_control_runner_for_test();
  testing::reset_restore_wait_option_probe_for_test();
  const auto supported =
      testing::control_wait_option_supported_for_test("iptables");
  REQUIRE(supported.has_value());
  CHECK(*supported);
  const auto result = testing::run_iptables_control_for_test(
      {"iptables", "-t", "filter", "-S"});
  CHECK(result.timed_out);
  CHECK(result.termination_uncertain);
  CHECK(result.exit_code < 0);
  CHECK(result.stdout_output.empty());
  CHECK(read_iptables_test_file(calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w -t filter -S KeenPbrWaitProbe\n"
        "-w -t filter -S\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("uncertain injected control result is normalized at the boundary") {
  std::size_t calls = 0;
  testing::set_iptables_control_runner_for_test(
      [&calls](const std::vector<std::string>&) {
        ++calls;
        return testing::IptablesControlResultForTest{
            "iptables: No chain/target/match by that name.",
            -1,
            false,
            true,
            true,
        };
      });
  const auto result = testing::run_iptables_control_for_test(
      {"iptables", "-t", "filter", "-S"});
  CHECK(calls == 1U);
  CHECK(result.stdout_output.empty());
  CHECK(result.exit_code < 0);
  CHECK(result.timed_out);
  CHECK(result.termination_uncertain);
  testing::reset_iptables_control_runner_for_test();
}

TEST_CASE("legacy iptables restore retries a transient COMMIT race") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ]; then exit 1; fi\n"
      "count=0\n"
      "[ -f \"$KPBR_RESTORE_CALLS\" ] && count=$(/bin/cat \"$KPBR_RESTORE_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_RESTORE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "if [ \"$count\" -lt 3 ]; then\n"
      "  echo 'iptables-restore: line 5 failed' >&2\n"
      "  exit 1\n"
      "fi\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_RESTORE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_NOTHROW(T::publish_dispatcher(
      false, false, FirewallSetGeneration::A));
  CHECK(read_iptables_test_file(calls) == "3\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("wait-capable iptables restore also retries a transient COMMIT race") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ] && [ \"$2\" = 0 ]; then exit 0; fi\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 10 ] || exit 64\n"
      "count=0\n"
      "[ -f \"$KPBR_RESTORE_CALLS\" ] && count=$(/bin/cat \"$KPBR_RESTORE_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_RESTORE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "if [ \"$count\" -eq 1 ]; then\n"
      "  echo 'iptables-restore: line 5 failed' >&2\n"
      "  exit 1\n"
      "fi\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_RESTORE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_NOTHROW(T::publish_dispatcher(
      false, false, FirewallSetGeneration::A));
  CHECK(read_iptables_test_file(calls) == "2\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("wait-capable restore hands an exhausted lock wait to outer recovery") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ] && [ \"$2\" = 0 ]; then exit 0; fi\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 10 ] || exit 64\n"
      "count=0\n"
      "[ -f \"$KPBR_RESTORE_CALLS\" ] && count=$(/bin/cat \"$KPBR_RESTORE_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_RESTORE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "exit 4\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_RESTORE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::publish_dispatcher(false, false, FirewallSetGeneration::A),
      TransientFirewallError);
  CHECK(read_iptables_test_file(calls) == "1\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("exhausted COMMIT retries remain typed as transient") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ]; then exit 1; fi\n"
      "count=0\n"
      "[ -f \"$KPBR_RESTORE_CALLS\" ] && count=$(/bin/cat \"$KPBR_RESTORE_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_RESTORE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "echo 'iptables-restore: line 5 failed' >&2\n"
      "exit 1\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_RESTORE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::publish_dispatcher(false, false, FirewallSetGeneration::A),
      TransientFirewallError);
  CHECK(read_iptables_test_file(calls) == "5\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("legacy iptables restore does not retry a permanent rule error") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ]; then exit 1; fi\n"
      "count=0\n"
      "[ -f \"$KPBR_RESTORE_CALLS\" ] && count=$(/bin/cat \"$KPBR_RESTORE_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_RESTORE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "echo 'iptables-restore: line 4 failed' >&2\n"
      "exit 1\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_RESTORE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::publish_dispatcher(false, false, FirewallSetGeneration::A),
      FirewallError);
  CHECK(read_iptables_test_file(calls) == "1\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("dispatcher inspection retries a transient snapshot failure") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "count=0\n"
      "[ -f \"$KPBR_INSPECT_CALLS\" ] && count=$(/bin/cat \"$KPBR_INSPECT_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_INSPECT_CALLS\"\n"
      "[ \"$count\" -eq 1 ] && exit 4\n"
      "echo '-A KeenPbrTable -j KeenPbrTable_A'\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_INSPECT_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  CHECK(T::inspect_dispatcher(
            "iptables",
            "mangle",
            "KeenPbrTable",
            "KeenPbrTable_A",
            "KeenPbrTable_B") == T::State::A);
  CHECK(read_iptables_test_file(calls) == "2\n");
}

TEST_CASE("iptables restore exit four is retried as a transient resource race") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables-restore",
      "#!/bin/sh\n"
      "if [ \"$1\" = -w ]; then exit 1; fi\n"
      "count=0\n"
      "[ -f \"$KPBR_RESTORE_CALLS\" ] && count=$(/bin/cat \"$KPBR_RESTORE_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_RESTORE_CALLS\"\n"
      "/bin/cat >/dev/null\n"
      "exit 4\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_RESTORE_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::publish_dispatcher(false, false, FirewallSetGeneration::A),
      TransientFirewallError);
  CHECK(read_iptables_test_file(calls) == "5\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("hook reconciliation re-reads after a transient inspection") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "count=0\n"
      "[ -f \"$KPBR_HOOK_CALLS\" ] && count=$(/bin/cat \"$KPBR_HOOK_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_HOOK_CALLS\"\n"
      "[ \"$count\" -eq 1 ] && exit 4\n"
      "echo '-A OUTPUT -j KeenPbrOutput'\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_HOOK_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  CHECK_NOTHROW(T::reconcile_hook(
      "iptables", "mangle", "OUTPUT", "KeenPbrOutput"));
  CHECK(read_iptables_test_file(calls) == "2\n");
}

TEST_CASE("hook reconciliation verifies state after an ambiguous mutation") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  const auto arguments = temp.path() / "arguments";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_HOOK_ARGUMENTS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "count=0\n"
      "[ -f \"$KPBR_HOOK_CALLS\" ] && count=$(/bin/cat \"$KPBR_HOOK_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_HOOK_CALLS\"\n"
      "[ \"$count\" -eq 1 ] && exit 0\n"
      "[ \"$count\" -eq 2 ] && exit 1\n"
      "echo '-A OUTPUT -j KeenPbrOutput'\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_HOOK_CALLS");
  IptablesTestEnvironment arguments_env("KPBR_HOOK_ARGUMENTS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  arguments_env.set(arguments.string());

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_NOTHROW(T::reconcile_hook(
      "iptables", "mangle", "OUTPUT", "KeenPbrOutput"));
  CHECK(read_iptables_test_file(calls) == "3\n");
  CHECK(read_iptables_test_file(arguments) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w 2 -t mangle -S OUTPUT\n"
        "-w 2 -t mangle -A OUTPUT -j KeenPbrOutput\n"
        "-w 2 -t mangle -S OUTPUT\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("vanished hook target is a transient publication race") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_HOOK_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "case \"$*\" in\n"
      "  '-t mangle -S PREROUTING') exit 0 ;;\n"
      "  '-t mangle -A PREROUTING -j KeenPbrTable')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 2\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_HOOK_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::reconcile_hook(
          "iptables", "mangle", "PREROUTING", "KeenPbrTable"),
      TransientFirewallError);
  CHECK(read_iptables_test_file(calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w 2 -t mangle -S PREROUTING\n"
        "-w 2 -t mangle -A PREROUTING -j KeenPbrTable\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("legacy Keenetic iptables reports vanished hook target as transient") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_HOOK_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "case \"$*\" in\n"
      "  '-t mangle -S PREROUTING') exit 0 ;;\n"
      "  '-t mangle -A PREROUTING -j KeenPbrTable')\n"
      "    printf 'iptables v1.4.21: Couldn\\047t load target "
      "\\140KeenPbrTable\\047:No such file or directory\\n' >&2\n"
      "    exit 2\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_HOOK_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::reconcile_hook(
          "iptables", "mangle", "PREROUTING", "KeenPbrTable"),
      TransientFirewallError);
  CHECK(read_iptables_test_file(calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w 2 -t mangle -S PREROUTING\n"
        "-w 2 -t mangle -A PREROUTING -j KeenPbrTable\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("vanished duplicate hook target is a transient publication race") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "printf '%s\\n' \"$*\" >> \"$KPBR_HOOK_CALLS\"\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "case \"$*\" in\n"
      "  '-t mangle -S OUTPUT')\n"
      "    echo '-A OUTPUT -j KeenPbrOutput'\n"
      "    echo '-A OUTPUT -j KeenPbrOutput'\n"
      "    exit 0\n"
      "    ;;\n"
      "  '-t mangle -D OUTPUT -j KeenPbrOutput')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 2\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_HOOK_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::reconcile_hook(
          "iptables", "mangle", "OUTPUT", "KeenPbrOutput"),
      TransientFirewallError);
  CHECK(read_iptables_test_file(calls) ==
        "-w 0 -t filter -S KeenPbrWaitProbe\n"
        "-w 2 -t mangle -S OUTPUT\n"
        "-w 2 -t mangle -D OUTPUT -j KeenPbrOutput\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("hook reconciliation surfaces permanent command failures immediately") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "printf x >> \"$KPBR_HOOK_CALLS\"\n"
      "exit 2\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_HOOK_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::reconcile_hook(
          "iptables", "mangle", "OUTPUT", "KeenPbrOutput"),
      FirewallError);
  CHECK(read_iptables_test_file(calls) == "x");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("generation verification retries a coherent publication mismatch") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "count=0\n"
      "[ -f \"$KPBR_VERIFY_CALLS\" ] && count=$(/bin/cat \"$KPBR_VERIFY_CALLS\")\n"
      "count=$((count + 1))\n"
      "printf '%s\\n' \"$count\" > \"$KPBR_VERIFY_CALLS\"\n"
      "generation=B\n"
      "[ \"$count\" -gt 2 ] && generation=A\n"
      "echo \"-A KeenPbrTable -j KeenPbrTable_${generation}\"\n"
      "echo '-A PREROUTING -j KeenPbrTable'\n"
      "echo \"-A KeenPbrOutput -j KeenPbrOutput_${generation}\"\n"
      "echo '-A OUTPUT -j KeenPbrOutput'\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_VERIFY_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_NOTHROW(T::verify_applied_generation(
      FirewallSetGeneration::A));
  CHECK(read_iptables_test_file(calls) == "4\n");
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("persistent generation verification mismatch stays transient") {
  IptablesTestTempDir temp;
  const auto calls = temp.path() / "calls";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$*\" in\n"
      "  '-w 0 -t filter -S KeenPbrWaitProbe')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "esac\n"
      "[ \"$1\" = -w ] && [ \"$2\" = 2 ] && shift 2\n"
      "printf x >> \"$KPBR_VERIFY_CALLS\"\n"
      "echo '-A KeenPbrTable -j KeenPbrTable_B'\n"
      "echo '-A PREROUTING -j KeenPbrTable'\n"
      "echo '-A KeenPbrOutput -j KeenPbrOutput_B'\n"
      "echo '-A OUTPUT -j KeenPbrOutput'\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment calls_env("KPBR_VERIFY_CALLS");
  use_iptables_test_path(path, temp.path());
  calls_env.set(calls.string());

  testing::reset_restore_wait_option_probe_for_test();
  CHECK_THROWS_AS(
      T::verify_applied_generation(FirewallSetGeneration::A),
      TransientFirewallError);
  CHECK(read_iptables_test_file(calls).size() == 10);
  testing::reset_restore_wait_option_probe_for_test();
}

TEST_CASE("RulesOnly keeps the static generations of the previous apply") {
  IptablesTestTempDir temp;
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "echo '-A KeenPbrTable -j KeenPbrTable_B'\n"
      "echo '-A PREROUTING -j KeenPbrTable'\n"
      "echo '-A KeenPbrOutput -j KeenPbrOutput_B'\n"
      "echo '-A OUTPUT -j KeenPbrOutput'\n");
  IptablesTestEnvironment path("PATH");
  use_iptables_test_path(path, temp.path());

  const auto [target, static_generation, set_name] =
      T::rules_only_prepare_with_live_generation_b();
  // The rules flip away from the live B...
  CHECK(target == FirewallSetGeneration::A);
  // ...while the static sets stay exactly where the previous apply put
  // them. Deriving this from the live rules generation instead produced
  // kpbr4S_* names for sets that never existed.
  CHECK(static_generation == FirewallSetGeneration::A);
  CHECK(set_name == "kpbr4s_meta_whatsapp_ip");
}

TEST_CASE("generation ipset names alternate and stay within the kernel limit") {
  const auto [first, second] = T::generation_set_names();
  CHECK(first == "kpbr4s_abcdefghijklmnopqrstuvwx");
  CHECK(second == "kpbr4S_abcdefghijklmnopqrstuvwx");
  CHECK(first.size() == 31);
  CHECK(second.size() == 31);
}

TEST_CASE("live dispatcher parser distinguishes A B missing and invalid") {
  using State = T::State;
  CHECK(T::parse_live_generation(
            "-A KeenPbrRaw -j KeenPbrRaw_A\n",
            "KeenPbrRaw", "KeenPbrRaw_A", "KeenPbrRaw_B") == State::A);
  CHECK(T::parse_live_generation(
            "-A KeenPbrRaw -j KeenPbrRaw_B\n",
            "KeenPbrRaw", "KeenPbrRaw_A", "KeenPbrRaw_B") == State::B);
  CHECK(T::parse_live_generation(
            "-N KeenPbrRaw\n",
            "KeenPbrRaw", "KeenPbrRaw_A", "KeenPbrRaw_B") ==
        State::Missing);
  CHECK(T::parse_live_generation(
            "-A KeenPbrRaw -j KeenPbrRaw_A\n"
            "-A KeenPbrRaw -j KeenPbrRaw_A\n",
            "KeenPbrRaw", "KeenPbrRaw_A", "KeenPbrRaw_B") ==
        State::Invalid);
  CHECK(T::parse_live_generation(
            "-A KeenPbrRaw -j foreign\n",
            "KeenPbrRaw", "KeenPbrRaw_A", "KeenPbrRaw_B") ==
        State::Invalid);
}

TEST_CASE("target generation stages opposite a valid authoritative dispatcher") {
  using State = T::State;
  CHECK(T::target_generation_for_states(State::A, State::A) ==
        FirewallSetGeneration::B);
  CHECK(T::target_generation_for_states(State::B, State::B) ==
        FirewallSetGeneration::A);
  CHECK(T::target_generation_for_states(State::A, State::Missing) ==
        FirewallSetGeneration::B);
  CHECK(T::target_generation_for_states(State::Missing, State::A) ==
        FirewallSetGeneration::B);
  CHECK(T::target_generation_for_states(State::Missing, State::B) ==
        FirewallSetGeneration::A);
  // A valid counterpart is authoritative even when the other dispatcher is
  // malformed. select_target_generation() first synchronizes the damaged
  // dispatcher to this generation, then stages the opposite slot.
  CHECK(T::target_generation_for_states(State::Invalid, State::A) ==
        FirewallSetGeneration::B);
  CHECK(T::target_generation_for_states(State::B, State::Invalid) ==
        FirewallSetGeneration::A);
}

TEST_CASE("two missing dispatchers safely bootstrap slot A") {
  using State = T::State;
  CHECK(T::target_generation_for_states(
            State::Missing, State::Missing) ==
        FirewallSetGeneration::A);
}

TEST_CASE("target generation fails closed without an authoritative dispatcher") {
  using State = T::State;
  CHECK_THROWS_AS(
      T::target_generation_for_states(
          State::Invalid, State::Missing),
      FirewallError);
  CHECK_THROWS_AS(
      T::target_generation_for_states(
          State::Missing, State::Invalid),
      FirewallError);
  CHECK_THROWS_AS(
      T::target_generation_for_states(
          State::Invalid, State::Invalid),
      FirewallError);
}

TEST_CASE("hook counter only accepts exact unconditional jumps") {
  const std::string rules =
      "-A PREROUTING -j KeenPbrRaw\n"
      "-A PREROUTING -i br0 -j KeenPbrRaw\n"
      "-A PREROUTING -j KeenPbrRawExtra\n"
      "-A PREROUTING -j KeenPbrRaw\n";
  CHECK(T::count_exact_jump(rules, "PREROUTING", "KeenPbrRaw") == 2);
}

TEST_CASE("generation script dispatches prerouting and output independently") {
  const auto first = T::build_generation_script(false);
  CHECK(first.find("-A KeenPbrTable -j KeenPbrTable_A") != std::string::npos);
  CHECK(first.find("-A KeenPbrOutput -j KeenPbrOutput_A") != std::string::npos);
  CHECK(first.find("-A KeenPbrOutput_A -p udp --dport 53") != std::string::npos);
  CHECK(first.find("-A PREROUTING -j KeenPbrTable") == std::string::npos);
  CHECK(first.find("-A OUTPUT -j KeenPbrOutput") == std::string::npos);

  const auto replacement = T::build_generation_script(true);
  CHECK(replacement.find("-F KeenPbrTable") != std::string::npos);
  CHECK(replacement.find("-F KeenPbrOutput") != std::string::npos);
  CHECK(replacement.find("-A KeenPbrTable -j KeenPbrTable_A") != std::string::npos);
  CHECK(replacement.find("-A KeenPbrOutput -j KeenPbrOutput_A") != std::string::npos);
  CHECK(replacement.find("-A PREROUTING -j KeenPbrTable") == std::string::npos);
  CHECK(replacement.find("-R KeenPbrTable") == std::string::npos);
}

TEST_CASE("raw prerouting is isolated and omits unavailable conntrack matching") {
  FirewallGlobalPrefilter prefilter;
  prefilter.skip_established_or_dnat = true;
  prefilter.skip_marked_packets = true;
  const auto [raw, output] =
      T::build_raw_generation_scripts(false, prefilter);

  CHECK(raw.find("*raw\n") != std::string::npos);
  CHECK(raw.find("-A PREROUTING -j KeenPbrRaw") == std::string::npos);
  CHECK(raw.find("-A KeenPbrRaw -j KeenPbrRaw_A") != std::string::npos);
  CHECK(raw.find("--match-set kpbr4s_test dst") != std::string::npos);
  CHECK(raw.find("-m conntrack") == std::string::npos);
  CHECK(raw.find("--ctstate") == std::string::npos);
  CHECK(raw.find("KeenPbrOutput") == std::string::npos);

  CHECK(output.find("*mangle\n") != std::string::npos);
  CHECK(output.find("-A OUTPUT -j KeenPbrOutput") == std::string::npos);
  CHECK(output.find("-A KeenPbrOutput_A -p udp --dport 53") !=
        std::string::npos);
  CHECK(output.find("KeenPbrRaw") == std::string::npos);
}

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

static Rule mark_rule(const std::string &set_name, bool ipv6, uint32_t fwmark,
                      ProtoPortFilter filter = {}) {
  Rule r;
  r.set_name = set_name;
  r.ipv6 = ipv6;
  r.action = Rule::Mark;
  r.fwmark = fwmark;
  r.filter = filter;
  return r;
}

static Rule drop_rule(const std::string &set_name, bool ipv6,
                      ProtoPortFilter filter = {}) {
  Rule r;
  r.set_name = set_name;
  r.ipv6 = ipv6;
  r.action = Rule::Drop;
  r.fwmark = 0;
  r.filter = filter;
  return r;
}

static Rule pass_rule(const std::string &set_name, bool ipv6,
                      ProtoPortFilter filter = {}) {
  Rule r;
  r.set_name = set_name;
  r.ipv6 = ipv6;
  r.action = Rule::Pass;
  r.fwmark = 0;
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
// IpsetRestoreVisitor::on_entry tests

TEST_CASE("RulesOnly NAT requires complete chains and exact hooks") {
  const auto script = T::build_dns_nat_script({});
  const std::string hook = "-A PREROUTING -j KeenPbrDnsRdr\n";
  const std::string live = "-N KeenPbrDnsRdr\n" + hook +
    "-A KeenPbrDnsRdr -p udp -m udp --dport 53 -j REDIRECT --to-ports 53\n"
    "-A KeenPbrDnsRdr -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 53\n";
  const auto matches = [&](const std::string& dump) {
    return nat_reuse::matches(dump, script, "KeenPbrDnsRdr", "KeenPbrSnat");
  };
  CHECK(matches(live));
  CHECK(matches("-A PREROUTING -j Other\n" + live));
  CHECK_FALSE(matches(live + hook));
  CHECK_FALSE(matches(live + "-N KeenPbrSnat\n"));
  CHECK_FALSE(matches(live + "-A KeenPbrDnsRdr -j RETURN\n"));
  CHECK_FALSE(matches(live.substr(0, live.size()-4)));
  CHECK_FALSE(matches(live.substr(live.find(hook))));
  CHECK_FALSE(matches(""));
  CHECK_FALSE(nat_reuse::matches(live, T::build_dns_nat_script({}, true, true),
                                 "KeenPbrDnsRdr", "KeenPbrSnat"));
}

TEST_CASE("ipset restore consumes selected buffers once in original set order") {
  for (const auto spare : {0U, 1024U}) {
    std::map<std::string, std::string> pending{{"v4b","b\n"},{"v6","c\n"},{"v4a","a\n"}};
    pending.at("v4a").reserve(spare);
    std::string script = "create and flush all sets\n";
    append_ipset_elements(script, pending, {"v6"});
    CHECK(script == "create and flush all sets\na\nb\n");
    CHECK(pending.empty());
  }
}
// =============================================================================

TEST_CASE("IpsetRestoreVisitor: IP entry without timeout") {
  std::string buf;
  IpsetRestoreVisitor v(buf, "myset");
  v.on_entry(EntryType::Ip, "10.0.0.1");
  CHECK(buf == "add myset 10.0.0.1 -exist\n");
  CHECK(v.count() == 1);
}

TEST_CASE("IpsetRestoreVisitor: CIDR entry") {
  std::string buf;
  IpsetRestoreVisitor v(buf, "myset");
  v.on_entry(EntryType::Cidr, "192.168.0.0/24");
  CHECK(buf == "add myset 192.168.0.0/24 -exist\n");
  CHECK(v.count() == 1);
}

TEST_CASE("IpsetRestoreVisitor: IPv4 zero prefix expands for hash:net") {
  std::string buf;
  IpsetRestoreVisitor v(buf, "myset");
  v.on_entry(EntryType::Cidr, "0.0.0.0/0");
  CHECK(buf == "add myset 0.0.0.0/1 -exist\n"
                     "add myset 128.0.0.0/1 -exist\n");
  CHECK(v.count() == 2);
}

TEST_CASE("IpsetRestoreVisitor: IPv6 zero prefix expands for hash:net") {
  std::string buf;
  IpsetRestoreVisitor v(buf, "myset");
  v.on_entry(EntryType::Cidr, "::/0");
  CHECK(buf == "add myset ::/1 -exist\n"
                     "add myset 8000::/1 -exist\n");
  CHECK(v.count() == 2);
}

TEST_CASE("IpsetRestoreVisitor: Domain entry is ignored") {
  std::string buf;
  IpsetRestoreVisitor v(buf, "myset");
  v.on_entry(EntryType::Domain, "example.com");
  CHECK(buf.empty());
  CHECK(v.count() == 0);
}

TEST_CASE("IpsetRestoreVisitor: count increments only for IP/CIDR") {
  std::string buf;
  IpsetRestoreVisitor v(buf, "myset");
  v.on_entry(EntryType::Ip, "1.2.3.4");
  v.on_entry(EntryType::Domain, "example.com");
  v.on_entry(EntryType::Cidr, "10.0.0.0/8");
  CHECK(v.count() == 2);
}

// =============================================================================
// build_ipset_create_line tests
// =============================================================================

TEST_CASE("build_ipset_create_line: IPv4 without timeout") {
  auto line = T::build_ipset_create_line("myset", "inet", 0);
  CHECK(line == "create myset hash:net family inet -exist\n");
}

TEST_CASE("build_ipset_create_line: IPv4 with timeout 60") {
  auto line = T::build_ipset_create_line("myset", "inet", 60);
  CHECK(line == "create myset hash:net family inet timeout 60 -exist\n");
}

TEST_CASE("build_ipset_create_line: IPv6 without timeout") {
  auto line = T::build_ipset_create_line("myset", "inet6", 0);
  CHECK(line == "create myset hash:net family inet6 -exist\n");
}

TEST_CASE("build_ipset_create_line: capacity options precede timeout") {
  const auto line = T::build_ipset_create_line(
      "myset", "inet", 60, false, 2048, 131072);
  CHECK(line ==
        "create myset hash:net family inet hashsize 2048 maxelem 131072 "
        "timeout 60 -exist\n");
}

TEST_CASE("configured ipset capacity applies to static and dynamic sets") {
  CHECK(T::create_ipset_line_from_config(
            "kpbr4s_static", AF_INET, 0, 2048, 131072) ==
        "create kpbr4s_static hash:net family inet hashsize 2048 maxelem "
        "131072 -exist\n");
  CHECK(T::create_ipset_line_from_config(
            "kpbr4d_dynamic", AF_INET, 300, 2048, 131072) ==
        "create kpbr4d_dynamic hash:net family inet hashsize 2048 maxelem "
        "131072 timeout 300 -exist\n");
}

TEST_CASE("ipset hashsize uses kernel power-of-two normalization") {
  CHECK(*T::normalize_ipset_hashsize(1) == 64);
  CHECK(*T::normalize_ipset_hashsize(1024) == 1024);
  CHECK(*T::normalize_ipset_hashsize(1025) == 2048);
  CHECK(*T::normalize_ipset_hashsize(2147483648U) == 2147483648U);
  CHECK_FALSE(T::normalize_ipset_hashsize(4294967295U).has_value());
}

TEST_CASE("UDP peer ipset is exact and expiring") {
  auto line = T::build_ipset_create_line(
      "kpbr4m_meta_whatsapp_ip", "inet", 90, true);
  CHECK(line ==
        "create kpbr4m_meta_whatsapp_ip hash:ip,port,ip family inet timeout 90 -exist\n");
}

TEST_CASE("UDP peer mark is exact and does not persist conntrack state") {
  FirewallRuleCriteria criteria;
  criteria.src_udp_peer_set_name = "kpbr4m_meta_whatsapp_ip";
  criteria.proto = L4Proto::Udp;
  criteria.persist_conntrack_mark = false;
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000U;

  const auto script = T::build_ipt_script_for_rule(
      false,
      T::RuleDesc::Mark,
      0x00070000U,
      criteria,
      /*list_backed=*/false,
      0x00FF0000U,
      prefilter);
  CHECK(script.find(
      "--match-set kpbr4m_meta_whatsapp_ip src,dst,dst") !=
      std::string::npos);
  CHECK(script.find("-p udp") != std::string::npos);
  CHECK(script.find("--set-xmark 0x70000/0xff0000") !=
        std::string::npos);
  CHECK(script.find("CONNMARK --save-mark") == std::string::npos);
}

TEST_CASE(
    "UDP peer classifier verification accepts canonical iptables -S order") {
  const std::string set_name = "kpbr4m_meta_whatsapp_ip";
  const std::vector<std::string> expected{
      "-A KeenPbrTable_A -m set --match-set " + set_name +
          " src,dst,dst -p udp -j MARK --set-xmark 0x70000/0xff0000",
      "-A KeenPbrTable_A -m set --match-set " + set_name +
          " src,dst,dst -p udp -j RETURN",
  };
  const std::string live =
      "-N KeenPbrTable_A\n"
      "-A KeenPbrTable_A -p udp -m set --match-set " + set_name +
      " src,dst,dst -j MARK --set-xmark 0x70000/0xff0000\n"
      "-A KeenPbrTable_A -p udp -m set --match-set " + set_name +
      " src,dst,dst -j RETURN\n";

  CHECK(T::classifier_rules_present(live, set_name, expected));
}

TEST_CASE("UDP peer classifier rejects duplicate or altered authority") {
  const std::string set_name = "kpbr4m_meta_whatsapp_ip";
  const std::vector<std::string> expected{
      "-A KeenPbrTable_A -m set --match-set " + set_name +
          " src,dst,dst -p udp -j MARK --set-xmark 0x70000/0xff0000",
      "-A KeenPbrTable_A -m set --match-set " + set_name +
          " src,dst,dst -p udp -j RETURN",
  };
  const std::string live =
      "-A KeenPbrTable_A -p udp -m set --match-set " + set_name +
      " src,dst,dst -j MARK --set-xmark 0x70000/0xff0000\n"
      "-A KeenPbrTable_A -p udp -m set --match-set " + set_name +
      " src,dst,dst -j RETURN\n";

  SUBCASE("exact duplicate") {
    CHECK_FALSE(T::classifier_rules_present(
        live + "-A KeenPbrTable_A -p udp -m set --match-set " + set_name +
            " src,dst,dst -j RETURN\n",
        set_name,
        expected));
  }
  SUBCASE("different mark") {
    CHECK_FALSE(T::classifier_rules_present(
        live + "-A KeenPbrTable_A -p udp -m set --match-set " + set_name +
            " src,dst,dst -j MARK --set-xmark 0x80000/0xff0000\n",
        set_name,
        expected));
  }
  SUBCASE("different dimensions") {
    CHECK_FALSE(T::classifier_rules_present(
        live + "-A KeenPbrTable_A -p udp -m set --match-set " + set_name +
            " src,dst -j RETURN\n",
        set_name,
        expected));
  }
}

TEST_CASE(
    "RAW UDP peer proof requires exact bypass before conntrack save") {
  const std::string set_name = "kpbr4m_meta_whatsapp_ip";
  const std::string expected =
      "-A KeenPbrRawCt -p udp -m set --match-set " + set_name +
      " src,dst,dst -j RETURN";
  const std::string bypass =
      "-A KeenPbrRawCt -m set --match-set " + set_name +
      " src,dst,dst -p udp -j RETURN\n";
  const std::string save =
      "-A KeenPbrRawCt -m conntrack --ctdir ORIGINAL "
      "-m mark ! --mark 0/0xff0000 -j CONNMARK --save-mark "
      "--nfmask 0xff0000 --ctmask 0xff0000\n";

  CHECK(T::raw_conntrack_bypass_precedes_save(
      bypass + save, set_name, expected));
  CHECK_FALSE(T::raw_conntrack_bypass_precedes_save(
      save + bypass, set_name, expected));
  CHECK_FALSE(T::raw_conntrack_bypass_precedes_save(
      save, set_name, expected));
  CHECK_FALSE(T::raw_conntrack_bypass_precedes_save(
      bypass +
          "-A KeenPbrRawCt -p udp -m set --match-set " + set_name +
          " src,dst -j RETURN\n" + save,
      set_name,
      expected));
}

TEST_CASE("ipset reconcile: only dnsmasq names are dynamic") {
  CHECK(T::is_dynamic_set_name("kpbr4d_domains"));
  CHECK(T::is_dynamic_set_name("kpbr6d_domains"));
  CHECK_FALSE(T::is_dynamic_set_name("kpbr4_static"));
  CHECK_FALSE(T::is_dynamic_set_name("foreign_kpbr4d_domains"));
}

TEST_CASE("ipset reconcile: dynamic schema accepts terse ipset XML") {
  CHECK(T::dynamic_set_schema_compatible(
      R"(<?xml version="1.0" encoding="utf-8"?>
<ipsets>
  <ipset name="kpbr4d_domains">
    <type>hash:net</type>
    <revision>7</revision>
    <header>
      <family>inet</family>
      <hashsize>1024</hashsize>
      <maxelem>65536</maxelem>
      <timeout>300</timeout>
      <references>1</references>
    </header>
  </ipset>
</ipsets>)",
      "kpbr4d_domains", "inet", 300));
  CHECK(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="kpbr6d_domains"><type>hash:net</type><header><family>inet6</family><hashsize>1024</hashsize><maxelem>65536</maxelem></header></ipset></ipsets>)",
      "kpbr6d_domains", "inet6", 0));
}

TEST_CASE("ipset inventory: every header arrives in one read") {
  // The point of the whole change. `ipset list -t -o xml` without a set name
  // reports them all, so a preflight over twenty lists across two families
  // costs one fork/exec instead of forty - and it runs twice per apply.
  const auto schemas = T::parse_live_set_schemas(
      R"(<ipsets>
  <ipset name="kpbr4d_domains"><type>hash:net</type><header>
    <family>inet</family><hashsize>1024</hashsize><maxelem>65536</maxelem>
    <timeout>300</timeout></header></ipset>
  <ipset name="kpbr6d_domains"><type>hash:net</type><header>
    <family>inet6</family><hashsize>2048</hashsize><maxelem>65536</maxelem>
    </header></ipset>
  <ipset name="foreign_set"><type>hash:ip</type><header>
    <family>inet</family><hashsize>64</hashsize><maxelem>1024</maxelem>
    </header></ipset>
</ipsets>)");

  REQUIRE(schemas.has_value());
  REQUIRE(schemas->size() == 3);
  CHECK(schemas->at("kpbr4d_domains")->family == "inet");
  CHECK(schemas->at("kpbr4d_domains")->timeout == 300);
  CHECK(schemas->at("kpbr6d_domains")->hashsize == 2048);
  CHECK(schemas->at("kpbr6d_domains")->timeout == 0);
  // Somebody else's set is read and kept: the preflight looks its own names up
  // by key rather than assuming everything present belongs to us.
  CHECK(schemas->at("foreign_set")->type == "hash:ip");

  CHECK(T::live_set_schema_compatible(*schemas->at("kpbr4d_domains"),
                                      "kpbr4d_domains", "inet", 300));
  CHECK(T::live_set_schema_compatible(*schemas->at("kpbr6d_domains"),
                                      "kpbr6d_domains", "inet6", 0));
  CHECK_FALSE(T::live_set_schema_compatible(*schemas->at("kpbr4d_domains"),
                                            "kpbr4d_domains", "inet6", 300));
}

TEST_CASE("ipset teardown: one script for every set we own") {
  // Ownership filtering happens before serialization, not inside this helper.
  CHECK(T::build_set_teardown_script(
            {"kpbr4_static", "kpbr6d_domains", "explicitly_created"}) ==
        "flush kpbr4_static\ndestroy kpbr4_static\n"
        "flush kpbr6d_domains\ndestroy kpbr6d_domains\n"
        "flush explicitly_created\ndestroy explicitly_created\n");
}

TEST_CASE("ipset teardown: unsafe restore names never publish a partial script") {
  for (const std::string name :
       {"", "kpbr4_bad name", "kpbr4_bad\tname", "kpbr4_bad\rname",
        "kpbr4_bad\nflush foreign_set", "kpbr4_quoted'name",
        "kpbr4_back\\slash", "kpbr4_#comment", "kpbr4_double\"quote"}) {
    CAPTURE(name);
    CHECK(T::build_set_teardown_script({"kpbr4_valid", name}).empty());
  }
  CHECK(T::build_set_teardown_script(
            {"kpbr4_valid", std::string("bad\0name", 8)}).empty());
}

TEST_CASE("ipset teardown: empty input has no script") {
  CHECK(T::build_set_teardown_script({}).empty());
}

TEST_CASE("ipset teardown: many known and live names use one unique restore") {
  IpsetCleanupTestHarness tools;
  std::vector<std::string> known;
  std::string inventory = "foreign_set\n_NDM_HTSP_MAC_BLOCK\n";
  for (int index = 0; index < 40; ++index) {
    const std::string name = "kpbr4s_test_" + std::to_string(index);
    known.push_back(name);
    inventory += name + "\n";
  }
  inventory += "kpbr6_static\nkpbr6_static\nexplicitly_created\n";
  known.push_back("explicitly_created");
  tools.write("before", inventory);

  T::cleanup_saved_sets_for_test(known, false);

  CHECK(tools.lines("calls") ==
        std::vector<std::string>{"list -name", "restore -exist"});
  const auto script = tools.lines("restore-script");
  CHECK(script.size() == 84);
  for (const auto& name : known) {
    CHECK(std::count(script.begin(), script.end(), "flush " + name) == 1);
    CHECK(std::count(script.begin(), script.end(), "destroy " + name) == 1);
  }
  CHECK(std::count(script.begin(), script.end(), "destroy kpbr6_static") == 1);
  CHECK(tools.script().find("foreign_set") == std::string::npos);
  CHECK(tools.script().find("_NDM_") == std::string::npos);
}

TEST_CASE("ipset teardown: complete inventory excludes staged names not yet created") {
  IpsetCleanupTestHarness tools;
  tools.write("before", "kpbr6_live\nforeign_set\n");

  T::cleanup_saved_sets_for_test(
      {"kpbr4_staged_absent", "explicitly_staged_absent"}, false);

  CHECK(tools.lines("calls") ==
        std::vector<std::string>{"list -name", "restore -exist"});
  CHECK(tools.script() == "flush kpbr6_live\ndestroy kpbr6_live\n");
}

TEST_CASE("ipset teardown: preservation filters dynamic known and live sets") {
  IpsetCleanupTestHarness tools;
  tools.write("before", "kpbr4_static\nkpbr4d_domains\nkpbr6d_domains\n"
                        "foreign_set\n");

  T::cleanup_saved_sets_for_test(
      {"kpbr4_static", "kpbr4d_domains"}, true);

  CHECK(tools.lines("calls") ==
        std::vector<std::string>{"list -name", "restore -exist"});
  CHECK(tools.script() == "flush kpbr4_static\ndestroy kpbr4_static\n");
}

TEST_CASE("ipset teardown: empty selection never starts a mutation") {
  IpsetCleanupTestHarness tools;
  SUBCASE("no known names and no live sweep means no exec at all") {
    T::cleanup_saved_sets_for_test({}, false, false);
    CHECK(tools.lines("calls").empty());
  }
  SUBCASE("foreign inventory is read but never mutated") {
    tools.write("before", "foreign_set\n_NDM_HTSP_MAC_BLOCK\n");
    T::cleanup_saved_sets_for_test({}, false);
    CHECK(tools.lines("calls") == std::vector<std::string>{"list -name"});
  }
  SUBCASE("only preserved dynamic sets need no restore") {
    tools.write("before", "kpbr4d_domains\nkpbr6d_domains\n");
    T::cleanup_saved_sets_for_test({"kpbr4d_domains"}, true);
    CHECK(tools.lines("calls") == std::vector<std::string>{"list -name"});
  }
  CHECK(tools.script().empty());
}

TEST_CASE("ipset teardown: failed restore still reaches every later name") {
  IpsetCleanupTestHarness tools;
  tools.write("before", "kpbr4_stuck\nkpbr6_later\n");
  tools.write("fail-restore", "");

  T::cleanup_saved_sets_for_test({}, false);

  CHECK(tools.lines("calls") == std::vector<std::string>{
      "list -name", "restore -exist", "flush kpbr4_stuck",
      "destroy kpbr4_stuck", "flush kpbr6_later", "destroy kpbr6_later"});
  CHECK(tools.script() == "flush kpbr4_stuck\ndestroy kpbr4_stuck\n"
                          "flush kpbr6_later\ndestroy kpbr6_later\n");
}

TEST_CASE("ipset teardown: failed inventory does not strand known created sets") {
  IpsetCleanupTestHarness tools;
  SUBCASE("unavailable inventory") {
    tools.write("before", "");
  }
  SUBCASE("failed command returned only a partial inventory") {
    tools.write("before", "kpbr6_partial\n");
  }
  tools.write("fail-before", "");

  T::cleanup_saved_sets_for_test({"kpbr4_known"}, false);

  CHECK(tools.lines("calls") ==
        std::vector<std::string>{"list -name", "restore -exist"});
  CHECK(tools.script() == "flush kpbr4_known\ndestroy kpbr4_known\n");
}

TEST_CASE("ipset teardown: skipping live sweep still batches known created sets") {
  IpsetCleanupTestHarness tools;
  tools.write("before", "kpbr6_must_not_be_read\n");

  T::cleanup_saved_sets_for_test({"kpbr4_known", "kpbr6_known"}, false, false);

  CHECK(tools.lines("calls") == std::vector<std::string>{"restore -exist"});
  CHECK(tools.script() == "flush kpbr4_known\ndestroy kpbr4_known\n"
                          "flush kpbr6_known\ndestroy kpbr6_known\n");
}

TEST_CASE("ipset teardown: unusual known names retain exact argv fallback") {
  IpsetCleanupTestHarness tools;

  T::cleanup_saved_sets_for_test(
      {"tracked name", "tracked'name", "tracked\\name"}, false, false);

  CHECK(tools.lines("calls") == std::vector<std::string>{
      "flush tracked name", "destroy tracked name",
      "flush tracked'name", "destroy tracked'name",
      "flush tracked\\name", "destroy tracked\\name"});
  // Even the space-bearing name arrives as one argument, never restore text.
  CHECK(tools.lines("arg-counts") ==
        std::vector<std::string>{"2", "2", "2", "2", "2", "2"});
  CHECK(tools.script().empty());
}

TEST_CASE("ipset teardown: strict cleanup relies on a fresh final observation") {
  IpsetCleanupTestHarness tools;
  tools.write("before", "kpbr4_stuck\nkpbr6_later\nforeign_set\n");
  auto expected = FirewallOwnedCleanupState::verified_absent;
  bool fallback = false;
  SUBCASE("successful batch and no remaining managed names") {
    tools.write("after", "foreign_set\n");
  }
  SUBCASE("successful command cannot conceal a still referenced set") {
    tools.write("after", "kpbr4_stuck\nforeign_set\n");
    expected = FirewallOwnedCleanupState::owned_artifacts_present;
  }
  SUBCASE("failed final inventory cannot prove absence") {
    tools.write("after", "");
    tools.write("fail-after", "");
    expected = FirewallOwnedCleanupState::observation_failed;
  }
  SUBCASE("fallback reaches later names but preserves the referenced-set verdict") {
    tools.write("after", "kpbr4_stuck\n");
    tools.write("fail-restore", "");
    expected = FirewallOwnedCleanupState::owned_artifacts_present;
    fallback = true;
  }

  const auto result = T::cleanup_saved_sets_strict_for_test();

  CHECK(result.state == expected);
  if (fallback) {
    CHECK(tools.lines("calls") == std::vector<std::string>{
        "list -name", "restore -exist", "flush kpbr4_stuck",
        "destroy kpbr4_stuck", "flush kpbr6_later", "destroy kpbr6_later",
        "list -name"});
  } else {
    CHECK(tools.lines("calls") == std::vector<std::string>{
        "list -name", "restore -exist", "list -name"});
  }
  CHECK(tools.script().find("foreign_set") == std::string::npos);
}

TEST_CASE("ipset inventory: a firmware set we cannot read is not our problem") {
  // Copied from the owner's router, where this exact document broke an apply.
  // `ipset list -t -o xml` reports every set on the box - 163 of them there,
  // and the firmware's hash:mac set carries no <family>, because MAC sets have
  // none. Refusing the whole document over it made both preflights throw,
  // which failed the cold-boot firewall COMMIT and left routing inactive.
  //
  // Somebody else's unreadable set is recorded as unreadable and skipped; ours
  // is still an error, which the caller decides.
  const auto schemas = T::parse_live_set_schemas(
      R"(<ipsets>
<ipset name="_NDM_HTSP_MAC_BLOCK">
<type>hash:mac</type>
<revision>0</revision>
<header><hashsize>512</hashsize><maxelem>512</maxelem>
<memsize>160</memsize>
<references>2</references>
</header>
</ipset>
<ipset name="kpbr4s_meta_whatsapp_ip">
<type>hash:net</type>
<revision>6</revision>
<header><family>inet</family><hashsize>1024</hashsize><maxelem>65536</maxelem>
<memsize>2208</memsize>
<references>4</references>
</header>
</ipset>
</ipsets>)");

  REQUIRE(schemas.has_value());
  REQUIRE(schemas->size() == 2);
  // Present, and honestly marked as something we could not read.
  REQUIRE(schemas->count("_NDM_HTSP_MAC_BLOCK") == 1);
  CHECK_FALSE(schemas->at("_NDM_HTSP_MAC_BLOCK").has_value());
  // Ours parsed, next to it, in the same pass.
  REQUIRE(schemas->at("kpbr4s_meta_whatsapp_ip").has_value());
  CHECK(schemas->at("kpbr4s_meta_whatsapp_ip")->family == "inet");
  CHECK(schemas->at("kpbr4s_meta_whatsapp_ip")->hashsize == 1024);
  CHECK(T::live_set_schema_compatible(*schemas->at("kpbr4s_meta_whatsapp_ip"),
                                      "kpbr4s_meta_whatsapp_ip", "inet", 0));
}

TEST_CASE("ipset inventory: a router with no sets is not a failure") {
  const auto schemas = T::parse_live_set_schemas("<ipsets></ipsets>");

  REQUIRE(schemas.has_value());
  CHECK(schemas->empty());
}

TEST_CASE("ipset inventory: anything unexpected refuses the whole document") {
  // Fail-closed, and for a specific reason: a preflight that silently saw
  // fewer sets than the kernel has would approve a schema it never read. A
  // partial map is worse than none.
  CHECK_FALSE(T::parse_live_set_schemas(
                  R"(<ipsets><ipset name="a"><type>hash:net</type><header>
       <family>inet</family><hashsize>1024</hashsize><maxelem>65536</maxelem>
       </header></ipset><stray/></ipsets>)")
                  .has_value());

  // Two sets under one name is not something the kernel produces, so it is
  // something else - and picking either would be a guess.
  CHECK_FALSE(T::parse_live_set_schemas(
                  R"(<ipsets>
       <ipset name="dup"><type>hash:net</type><header><family>inet</family>
         <hashsize>1024</hashsize><maxelem>65536</maxelem></header></ipset>
       <ipset name="dup"><type>hash:net</type><header><family>inet6</family>
         <hashsize>1024</hashsize><maxelem>65536</maxelem></header></ipset>
     </ipsets>)")
                  .has_value());

  CHECK_FALSE(T::parse_live_set_schemas("").has_value());
  CHECK_FALSE(T::parse_live_set_schemas("<ipsets>").has_value());
}

TEST_CASE("ipset inventory: an unreadable set costs that set, not the report") {
  // The line this file learned the hard way. These are set-level problems, and
  // the sets they belong to are usually not ours: refusing the whole document
  // over one made every apply fail. The entry is kept and marked unreadable, so
  // a caller that cares about that name still refuses it.
  const auto bad_number = T::parse_live_set_schemas(
      R"(<ipsets><ipset name="a"><type>hash:net</type><header>
       <family>inet</family><hashsize>10x24</hashsize><maxelem>65536</maxelem>
       </header></ipset></ipsets>)");
  REQUIRE(bad_number.has_value());
  REQUIRE(bad_number->count("a") == 1);
  CHECK_FALSE(bad_number->at("a").has_value());

  const auto no_capacity = T::parse_live_set_schemas(
      R"(<ipsets><ipset name="a"><type>hash:net</type><header>
       <family>inet</family></header></ipset></ipsets>)");
  REQUIRE(no_capacity.has_value());
  CHECK_FALSE(no_capacity->at("a").has_value());

  // And the caller still refuses it, which is what keeps the old contract:
  // an unreadable set of ours is not quietly accepted.
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="a"><type>hash:net</type><header>
       <family>inet</family></header></ipset></ipsets>)",
      "a", "inet", 0));
}

TEST_CASE("ipset inventory: the single-set form stays as strict as it was") {
  // dynamic_set_schema_compatible now goes through the same parser, and must
  // keep refusing a document that describes anything other than this one set.
  const std::string two_sets =
      R"(<ipsets>
       <ipset name="kpbr4d_domains"><type>hash:net</type><header>
         <family>inet</family><hashsize>1024</hashsize><maxelem>65536</maxelem>
         </header></ipset>
       <ipset name="other"><type>hash:net</type><header>
         <family>inet</family><hashsize>1024</hashsize><maxelem>65536</maxelem>
         </header></ipset>
     </ipsets>)";

  CHECK_FALSE(T::dynamic_set_schema_compatible(two_sets, "kpbr4d_domains",
                                               "inet", 0));
}

TEST_CASE("ipset schema validates configured capacity") {
  const auto xml = [](uint32_t hashsize, uint32_t maxelem) {
    return "<ipsets><ipset name=\"kpbr4d_domains\"><type>hash:net</type>"
           "<header><family>inet</family><hashsize>" +
           std::to_string(hashsize) + "</hashsize><maxelem>" +
           std::to_string(maxelem) +
           "</maxelem></header></ipset></ipsets>";
  };

  CHECK(T::dynamic_set_schema_compatible(
      xml(256, 131072), "kpbr4d_domains", "inet", 0, 129, 131072));
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      xml(128, 131072), "kpbr4d_domains", "inet", 0, 129, 131072));
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      xml(256, 65536), "kpbr4d_domains", "inet", 0, 129, 131072));
}

TEST_CASE("ipset reconcile: dynamic schema rejects incompatible live sets") {
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="kpbr4d_domains"><type>hash:ip</type><header><family>inet</family><timeout>300</timeout></header></ipset></ipsets>)",
      "kpbr4d_domains", "inet", 300));
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="kpbr4d_domains"><type>hash:net</type><header><family>inet6</family><timeout>300</timeout></header></ipset></ipsets>)",
      "kpbr4d_domains", "inet", 300));
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="kpbr4d_domains"><type>hash:net</type><header><family>inet</family><timeout>60</timeout></header></ipset></ipsets>)",
      "kpbr4d_domains", "inet", 300));
}

TEST_CASE("ipset reconcile: dynamic schema rejects malformed or ambiguous XML") {
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="kpbr4d_domains"><type>hash:net</type><header><family>inet</family></ipset></ipsets>)",
      "kpbr4d_domains", "inet", 0));
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="kpbr4d_domains"><type>hash:net</type><type>hash:ip</type><header><family>inet</family></header></ipset></ipsets>)",
      "kpbr4d_domains", "inet", 0));
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="kpbr4d_domains"><type>hash:net</type><header><family>inet</family><timeout>-1</timeout></header></ipset></ipsets>)",
      "kpbr4d_domains", "inet", 0));
  CHECK_FALSE(T::dynamic_set_schema_compatible(
      R"(<ipsets><ipset name="kpbr4d_domains"><type>hash:net</type><header><family>inet</family></header></ipset><ipset name="foreign"><type>hash:net</type><header><family>inet</family></header></ipset></ipsets>)",
      "kpbr4d_domains", "inet", 0));
}

// =============================================================================
// build_ipt_script tests
// =============================================================================

TEST_CASE("build_ipt_script: IPv4 mark rule") {
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100)});
  CHECK(s.find("*mangle") != std::string::npos);
  CHECK(s.find(":KeenPbrTable") != std::string::npos);
  CHECK(s.find("-A PREROUTING -j KeenPbrTable") != std::string::npos);
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -j MARK "
               "--set-xmark 0x100/0xffffffff") != std::string::npos);
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -j RETURN") !=
        std::string::npos);
  CHECK(s.size() >= 7);
  CHECK(s.substr(s.size() - 7) == "COMMIT\n");
}

TEST_CASE("build_ipt_script: IPv4 drop rule") {
  auto s = T::build_ipt_script(false, {drop_rule("blacklist", false)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set blacklist dst -j DROP") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: IPv4 pass rule") {
  auto s = T::build_ipt_script(false, {pass_rule("allowlist", false)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set allowlist dst -j RETURN") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: IPv6 mark rule") {
  auto s = T::build_ipt_script(true, {mark_rule("v6set", true, 0x200)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set v6set dst -j MARK "
               "--set-xmark 0x200/0xffffffff") != std::string::npos);
  CHECK(s.find("-A KeenPbrTable -m set --match-set v6set dst -j RETURN") !=
        std::string::npos);
  CHECK(s.substr(s.size() - 7) == "COMMIT\n");
}

TEST_CASE("build_ipt_script: ipv6=false filters out IPv6 rules") {
  auto s = T::build_ipt_script(false, {mark_rule("v4set", false, 0x100),
                                       mark_rule("v6set", true, 0x200)});
  CHECK(s.find("v4set") != std::string::npos);
  CHECK(s.find("v6set") == std::string::npos);
}

TEST_CASE("build_ipt_script: ipv6=true filters out IPv4 rules") {
  auto s = T::build_ipt_script(true, {mark_rule("v4set", false, 0x100),
                                      mark_rule("v6set", true, 0x200)});
  CHECK(s.find("v6set") != std::string::npos);
  CHECK(s.find("v4set") == std::string::npos);
}

TEST_CASE("build_ipt_script: zero fwmark") {
  auto s = T::build_ipt_script(false, {mark_rule("zeroset", false, 0)});
  CHECK(s.find("--set-xmark 0x0/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: multiple rules appear in order") {
  auto s = T::build_ipt_script(
      false, {mark_rule("first", false, 0x1), drop_rule("second", false)});
  auto pos_first = s.find("first");
  auto pos_second = s.find("second");
  CHECK(pos_first != std::string::npos);
  CHECK(pos_second != std::string::npos);
  CHECK(pos_first < pos_second);
}

TEST_CASE("build_ipt_script: empty rules still build KeenPbrTable scaffold") {
  auto s = T::build_ipt_script(false, {});
  CHECK(s.find("*mangle\n") != std::string::npos);
  CHECK(s.find(":KeenPbrTable - [0:0]\n") != std::string::npos);
  CHECK(s.find("-A PREROUTING -j KeenPbrTable\n") != std::string::npos);
  CHECK(s.find("-A KeenPbrTable ") == std::string::npos);
  // The OUTPUT scaffold for router-originated traffic is always materialized.
  CHECK(s.find(":KeenPbrOutput - [0:0]\n") != std::string::npos);
  CHECK(s.find("-A OUTPUT -j KeenPbrOutput\n") != std::string::npos);
  CHECK(s == "*mangle\n:KeenPbrTable - [0:0]\n-A PREROUTING -j KeenPbrTable\n"
             ":KeenPbrOutput - [0:0]\n-A OUTPUT -j KeenPbrOutput\nCOMMIT\n");
}

TEST_CASE("create_output_mark_rule: rules land in KeenPbrOutput without iface guard") {
  FirewallRuleCriteria criteria;
  criteria.proto = L4Proto::TcpUdp;
  criteria.dst_port = "53";
  criteria.dst_addr = {"8.8.8.8"};

  FirewallGlobalPrefilter prefilter;
  prefilter.skip_marked_packets = true;
  prefilter.inbound_interfaces = std::vector<std::string>{"br0", "br1"};
  auto s = T::build_output_mark_script(0x20000, criteria, prefilter);

  // The OUTPUT chain rules must not carry inbound-interface matches.
  CHECK(s.find("-A KeenPbrOutput -d 8.8.8.8 -p udp --dport 53 -j MARK") != std::string::npos);
  CHECK(s.find("-A KeenPbrOutput -d 8.8.8.8 -p tcp --dport 53 -j MARK") != std::string::npos);
  CHECK(s.find("-A KeenPbrOutput -i ") == std::string::npos);
  CHECK(s.find("-A KeenPbrOutput -m mark ! --mark 0x0/0xffffffff -j ACCEPT") != std::string::npos);
  // Nothing about the detour rule leaks into the PREROUTING chain.
  CHECK(s.find("-A KeenPbrTable -d 8.8.8.8") == std::string::npos);
}

TEST_CASE("build_dns_nat_script: REDIRECT rules cover udp and tcp per inbound interface") {
  FirewallGlobalPrefilter prefilter;
  prefilter.inbound_interfaces = std::vector<std::string>{"br0"};
  auto s = T::build_dns_nat_script(prefilter);
  CHECK(s.find(
            "*nat\n:KeenPbrDnsRdr - [0:0]\n-F KeenPbrDnsRdr\n") !=
        std::string::npos);
  CHECK(s.find("-A PREROUTING -j KeenPbrDnsRdr\n") == std::string::npos);
  CHECK(s.find("-A KeenPbrDnsRdr -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53\n") != std::string::npos);
  CHECK(s.find("-A KeenPbrDnsRdr -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 53\n") != std::string::npos);
  CHECK(s.substr(s.size() - 7) == "COMMIT\n");
}

TEST_CASE("build_dns_nat_script: no inbound interfaces redirects from any interface") {
  auto s = T::build_dns_nat_script({});
  CHECK(s.find("-A KeenPbrDnsRdr -p udp --dport 53 -j REDIRECT --to-ports 53\n") != std::string::npos);
  CHECK(s.find("-i ") == std::string::npos);
}

TEST_CASE("build_dns_nat_script: exact UDP peer 53 bypass precedes DNS redirect") {
  const std::map<std::string, std::pair<int, uint32_t>> peer_sets{
      {"kpbr4_call_peer", {AF_INET, 90U}},
      {"kpbr6_call_peer", {AF_INET6, 90U}}};
  const auto v4 = T::build_dns_nat_script(
      {}, true, false, {}, false, 0xFFFFFFFFu, {}, peer_sets);
  const auto bypass = v4.find(
      "-A KeenPbrDnsRdr -p udp --dport 53 -m set --match-set "
      "kpbr4_call_peer src,dst,dst -j RETURN\n");
  const auto redirect = v4.find(
      "-A KeenPbrDnsRdr -p udp --dport 53 -j REDIRECT --to-ports 53\n");
  REQUIRE(bypass != std::string::npos);
  REQUIRE(redirect != std::string::npos);
  CHECK(bypass < redirect);
  CHECK(v4.find("kpbr6_call_peer") == std::string::npos);
  CHECK(v4.find("-p tcp --dport 53 -m set") == std::string::npos);
}

TEST_CASE("build_dns_nat_script: internal VPN bypass precedes every DNS redirect") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_inbound_interfaces = {"nwg0", "nwg1"};
  const auto s = T::build_dns_nat_script(prefilter);

  const auto first_bypass =
      s.find("-A KeenPbrDnsRdr -i nwg0 -j RETURN\n");
  const auto second_bypass =
      s.find("-A KeenPbrDnsRdr -i nwg1 -j RETURN\n");
  const auto udp_redirect =
      s.find("-A KeenPbrDnsRdr -p udp --dport 53 -j REDIRECT --to-ports 53\n");
  const auto tcp_redirect =
      s.find("-A KeenPbrDnsRdr -p tcp --dport 53 -j REDIRECT --to-ports 53\n");

  REQUIRE(first_bypass != std::string::npos);
  REQUIRE(second_bypass != std::string::npos);
  REQUIRE(udp_redirect != std::string::npos);
  REQUIRE(tcp_redirect != std::string::npos);
  CHECK(first_bypass < udp_redirect);
  CHECK(second_bypass < udp_redirect);
  CHECK(first_bypass < tcp_redirect);
  CHECK(second_bypass < tcp_redirect);
}

TEST_CASE("build_dns_nat_script: service source pools extend and bypass DNS scope") {
  FirewallGlobalPrefilter prefilter;
  prefilter.inbound_interfaces =
      std::vector<std::string>{"br0"};
  prefilter.include_source_cidrs_v4 = {"172.20.8.0/23"};
  prefilter.bypass_source_selectors_v4 = {
      {"br0", "172.16.1.0/24"}};

  const auto s = T::build_dns_nat_script(prefilter);
  const auto bypass =
      s.find(
          "-A KeenPbrDnsRdr -i br0 -s 172.16.1.0/24 -j RETURN\n");
  const auto included =
      s.find("-A KeenPbrDnsRdr -s 172.20.8.0/23 -p udp --dport 53 -j REDIRECT --to-ports 53\n");
  REQUIRE(bypass != std::string::npos);
  REQUIRE(included != std::string::npos);
  CHECK(bypass < included);
  CHECK(s.find("-A KeenPbrDnsRdr -i br0 -p udp") !=
        std::string::npos);

  const auto ipv6 = T::build_dns_nat_script(
      prefilter,
      /*dns_redirect=*/true,
      /*router_origin_snat=*/false,
      {},
      /*ipv6=*/true);
  CHECK(ipv6.find("172.20.8.0/23") == std::string::npos);
  CHECK(ipv6.find("172.16.1.0/24") == std::string::npos);
}

TEST_CASE(
    "iptables addressless IKE bypass affects DNS redirect but not routing") {
  FirewallGlobalPrefilter prefilter;
  prefilter.dns_redirect_bypass_source_selectors_v4 = {
      {"xfrms1", "172.20.8.0/23"}};

  const auto dns = T::build_dns_nat_script(prefilter);
  const auto dns_bypass = dns.find(
      "-A KeenPbrDnsRdr -i xfrms1 -s 172.20.8.0/23 -j RETURN\n");
  const auto dns_redirect = dns.find(
      "-A KeenPbrDnsRdr -p udp --dport 53 -j REDIRECT "
      "--to-ports 53\n");
  REQUIRE(dns_bypass != std::string::npos);
  REQUIRE(dns_redirect != std::string::npos);
  CHECK(dns_bypass < dns_redirect);

  const auto routing = T::build_ipt_script(
      false,
      {mark_rule("kpbr4_local", false, 0x10000)},
      prefilter);
  CHECK(routing.find("xfrms1") == std::string::npos);
  CHECK(routing.find("172.20.8.0/23") == std::string::npos);
  CHECK(routing.find("kpbr4_local") != std::string::npos);
}

TEST_CASE(
    "iptables OpenConnect keeps only verified local DNS destinations before "
    "the global redirect") {
  FirewallGlobalPrefilter prefilter;
  prefilter.dns_redirect_local_destination_selectors_v4 = {
      {"oc7", "192.168.77.1/32"}};
  prefilter.dns_redirect_local_destination_selectors_v6 = {
      {"oc8", "2001:db8:77::1/128"}};

  const auto dns = T::build_dns_nat_script(prefilter);
  const auto udp_bypass = dns.find(
      "-A KeenPbrDnsRdr -i oc7 -d 192.168.77.1/32 "
      "-p udp --dport 53 -j RETURN\n");
  const auto tcp_bypass = dns.find(
      "-A KeenPbrDnsRdr -i oc7 -d 192.168.77.1/32 "
      "-p tcp --dport 53 -j RETURN\n");
  const auto udp_redirect = dns.find(
      "-A KeenPbrDnsRdr -p udp --dport 53 -j REDIRECT "
      "--to-ports 53\n");
  const auto tcp_redirect = dns.find(
      "-A KeenPbrDnsRdr -p tcp --dport 53 -j REDIRECT "
      "--to-ports 53\n");
  REQUIRE(udp_bypass != std::string::npos);
  REQUIRE(tcp_bypass != std::string::npos);
  REQUIRE(udp_redirect != std::string::npos);
  REQUIRE(tcp_redirect != std::string::npos);
  CHECK(udp_bypass < udp_redirect);
  CHECK(tcp_bypass < tcp_redirect);
  CHECK(dns.find("2001:db8:77::1") == std::string::npos);
  // Only the confirmed local router address is exempt. DNS to any external
  // destination on oc7 still reaches the global redirect below it.
  CHECK(dns.find("-A KeenPbrDnsRdr -i oc7 -j RETURN") ==
        std::string::npos);

  const auto dns_v6 = T::build_dns_nat_script(
      prefilter,
      /*dns_redirect=*/true,
      /*router_origin_snat=*/false,
      {},
      /*ipv6=*/true);
  CHECK(dns_v6.find(
      "-A KeenPbrDnsRdr -i oc8 -d 2001:db8:77::1/128 "
      "-p udp --dport 53 -j RETURN\n") != std::string::npos);
  CHECK(dns_v6.find("192.168.77.1") == std::string::npos);
}

TEST_CASE("iptables policy rules classify verified service source pools") {
  FirewallGlobalPrefilter prefilter;
  prefilter.inbound_interfaces =
      std::vector<std::string>{"br0"};
  prefilter.include_source_cidrs_v4 = {"172.20.8.0/23"};
  prefilter.bypass_source_selectors_v4 = {
      {"xfrms1", "172.16.1.0/24"}};
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00ff0000;

  const auto s = T::build_ipt_script(
      false,
      {mark_rule("kpbr4_local", false, 0x10000)},
      prefilter);

  const auto bypass =
      s.find(
          "-A KeenPbrTable -i xfrms1 -s 172.16.1.0/24 -j RETURN\n");
  const auto restore = s.find("CONNMARK --restore-mark");
  REQUIRE(bypass != std::string::npos);
  REQUIRE(restore != std::string::npos);
  CHECK(bypass < restore);
  CHECK(s.find("-A KeenPbrTable ! -i br0 -j RETURN") ==
        std::string::npos);
  CHECK(s.find(
            "-A KeenPbrTable -m set --match-set kpbr4_local dst -i br0") !=
        std::string::npos);
  CHECK(s.find(
            "-A KeenPbrTable -m set --match-set kpbr4_local dst -s 172.20.8.0/23") !=
        std::string::npos);
  CHECK(s.find(
            "-A KeenPbrTable -m set --match-set kpbr4_local dst -j MARK") ==
        std::string::npos);
}

TEST_CASE("iptables OpenConnect OFF returns only from owned chains before marks and DNS") {
  Config cfg;
  cfg.route = RouteConfig{};
  InternalVpnRuntimeTarget target;
  target.stable_id = "ndms-service:oc-server";
  target.match_kind = InternalVpnRuntimeMatchKind::source_pool;
  target.verified_ingress_interfaces = {"oc17"};
  target.source_cidrs_v4 = {"172.29.9.0/24"};
  target.source_cidrs_v6 = {"fd77:9::/64"};

  for (const bool process_clients : {false, true}) {
    target.process_clients = process_clients;
    auto prefilter = build_firewall_global_prefilter_for_runtime_targets(
        cfg, {target});
    prefilter.restore_conntrack_mark = true;
    prefilter.conntrack_mark_mask = 0x00ff0000;
    const auto raw_scripts = T::build_raw_prerouting_scripts_both_families(prefilter);
    IptablesFirewall firewall;
    firewall.set_fwmark_mask(prefilter.conntrack_mark_mask);
    firewall.create_mark_rule(0x60000);
    for (const bool ipv6 : {false, true}) {
      const auto rule = mark_rule("vpn_destination", ipv6, 0x60000);
      const auto cidr = ipv6 ? "fd77:9::/64" : "172.29.9.0/24";
      const auto selector = std::string{" -i oc17 -s "} + cidr;
      const std::vector<std::pair<std::string, std::string>> scripts = {
          {"KeenPbrRaw_A", ipv6 ? raw_scripts.second : raw_scripts.first},
          {"KeenPbrTable", T::build_ipt_script(ipv6, {rule}, prefilter)},
          {"KeenPbrRawCt", T::raw_conntrack_for(firewall, ipv6, prefilter)},
          {"KeenPbrDnsRdr", T::build_dns_nat_script(
              prefilter, true, false, {}, ipv6)},
      };
      for (const auto& [chain, script] : scripts) {
        const auto bypass = script.find("-A " + chain + selector + " -j RETURN\n");
        if (process_clients) {
          CHECK(bypass == std::string::npos);
        } else {
          REQUIRE(bypass != std::string::npos);
          for (const auto* action : {"-j MARK", "CONNMARK --restore-mark",
                                     "-j REDIRECT"}) {
            const auto position = script.find(action);
            if (position != std::string::npos) CHECK(bypass < position);
          }
        }
        // ACCEPT here would terminate the shared iptables hook and could
        // prevent later nfqws processing. Both modes leave it untouched.
        CHECK(script.find(selector + " -j ACCEPT") == std::string::npos);
      }
    }
  }
}

TEST_CASE("iptables pooled VPN bypass fails closed without exact ingress") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_source_selectors_v4 = {
      {"", "172.16.1.0/24"}};

  const auto routing = T::build_ipt_script(
      false,
      {mark_rule("kpbr4_local", false, 0x10000)},
      prefilter);
  const auto dns = T::build_dns_nat_script(prefilter);
  CHECK(
      routing.find("-s 172.16.1.0/24 -j RETURN") ==
      std::string::npos);
  CHECK(
      dns.find("-s 172.16.1.0/24 -j RETURN") ==
      std::string::npos);
}

TEST_CASE(
    "iptables bridged SSTP bypass always matches L3 bridge and physdev port") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_bridge_source_selectors_v4 = {
      {"br1", "sstp-br-link", "172.16.1.0/24"}};
  prefilter.bypass_bridge_source_selectors_v6 = {
      {"br1", "sstp-br-link", "2001:db8:16::/64"}};

  const auto exact_rule = std::string{
      "-i br1 -m physdev --physdev-in sstp-br-link "
      "-s 172.16.1.0/24 -j RETURN\n"};
  const auto weak_rule = std::string{
      "-i br1 -s 172.16.1.0/24 -j RETURN\n"};

  const auto routing = T::build_ipt_script(
      false,
      {mark_rule("kpbr4_local", false, 0x10000)},
      prefilter);
  CHECK(
      routing.find("-A KeenPbrTable " + exact_rule) !=
      std::string::npos);
  CHECK(routing.find("-A KeenPbrTable " + weak_rule) ==
        std::string::npos);

  const auto raw =
      T::build_raw_generation_scripts(false, prefilter).first;
  CHECK(
      raw.find("-A KeenPbrRaw_A " + exact_rule) !=
      std::string::npos);
  CHECK(raw.find("-A KeenPbrRaw_A " + weak_rule) ==
        std::string::npos);

  const auto dns = T::build_dns_nat_script(prefilter);
  const auto exact_dns =
      dns.find("-A KeenPbrDnsRdr " + exact_rule);
  const auto redirect =
      dns.find("-A KeenPbrDnsRdr -p udp --dport 53 "
               "-j REDIRECT --to-ports 53\n");
  REQUIRE(exact_dns != std::string::npos);
  REQUIRE(redirect != std::string::npos);
  CHECK(exact_dns < redirect);
  CHECK(dns.find("-A KeenPbrDnsRdr " + weak_rule) ==
        std::string::npos);

  const auto exact_rule_v6 = std::string{
      "-i br1 -m physdev --physdev-in sstp-br-link "
      "-s 2001:db8:16::/64 -j RETURN\n"};
  const auto weak_rule_v6 = std::string{
      "-i br1 -s 2001:db8:16::/64 -j RETURN\n"};
  const auto routing_v6 = T::build_ipt_script(
      true,
      {mark_rule("kpbr6_local", true, 0x10000)},
      prefilter);
  CHECK(
      routing_v6.find("-A KeenPbrTable " + exact_rule_v6) !=
      std::string::npos);
  CHECK(routing_v6.find("-A KeenPbrTable " + weak_rule_v6) ==
        std::string::npos);

  const auto dns_v6 = T::build_dns_nat_script(
      prefilter,
      /*dns_redirect=*/true,
      /*router_origin_snat=*/false,
      {},
      /*ipv6=*/true);
  const auto exact_dns_v6 =
      dns_v6.find("-A KeenPbrDnsRdr " + exact_rule_v6);
  const auto redirect_v6 =
      dns_v6.find("-A KeenPbrDnsRdr -p udp --dport 53 "
                  "-j REDIRECT --to-ports 53\n");
  REQUIRE(exact_dns_v6 != std::string::npos);
  REQUIRE(redirect_v6 != std::string::npos);
  CHECK(exact_dns_v6 < redirect_v6);
  CHECK(dns_v6.find("-A KeenPbrDnsRdr " + weak_rule_v6) ==
        std::string::npos);
}

TEST_CASE("build_dns_nat_script: router-origin traffic is masqueraded") {
  auto s = T::build_dns_nat_script({}, /*dns_redirect=*/false,
                                   /*router_origin_snat=*/true);
  CHECK(s.find(
            ":KeenPbrSnat - [0:0]\n-F KeenPbrSnat\n") !=
        std::string::npos);
  CHECK(s.find("-A POSTROUTING -j KeenPbrSnat\n") == std::string::npos);
  CHECK(s.find("-A KeenPbrSnat -m mark --mark 0x1000000/0x1000000 -j MASQUERADE\n") != std::string::npos);
  CHECK(s.find("KeenPbrDnsRdr") == std::string::npos);
}

TEST_CASE("build_dns_nat_script: tunnel interfaces masquerade forwarded traffic") {
  // Clients of a VPN server on the router are not a network the firmware
  // masquerades for these interfaces, so keen-pbr has to do it itself.
  auto s = T::build_dns_nat_script({}, /*dns_redirect=*/false,
                                   /*router_origin_snat=*/true,
                                   {"nwg2", "mooo_vless"},
                                   /*ipv6=*/false,
                                   /*fwmark_mask=*/0x00FF0000u);
  CHECK(s.find(
            "-A KeenPbrSnat -o nwg2 -m mark ! "
            "--mark 0x0/0xff0000 -j MASQUERADE\n") != std::string::npos);
  CHECK(s.find(
            "-A KeenPbrSnat -o mooo_vless -m mark ! "
            "--mark 0x0/0xff0000 -j MASQUERADE\n") !=
        std::string::npos);
  CHECK(s.find("-A KeenPbrSnat -o nwg2 -j MASQUERADE\n") ==
        std::string::npos);
}

TEST_CASE("create_tunnel_snat_rules: deduplicates interfaces") {
  CHECK(T::tunnel_snat_interface_count({"nwg2", "nwg2", "nwg3"}) == 2);
}

TEST_CASE("source-egress SNAT matches an authoritative pool and egress") {
  const std::vector<FirewallSourceEgressSnatSelector> selectors{
      {"eth3", "172.16.1.0/24"},
      {"eth4", "fd00:16:1::/64"},
  };

  const auto ipv4 = T::build_dns_nat_script(
      {},
      /*dns_redirect=*/false,
      /*router_origin_snat=*/true,
      {},
      /*ipv6=*/false,
      /*fwmark_mask=*/0x00FF0000u,
      selectors);
  CHECK(ipv4.find(
            "-A KeenPbrSnat -s 172.16.1.0/24 -o eth3 "
            "-j MASQUERADE\n") != std::string::npos);
  CHECK(ipv4.find("fd00:16:1::/64") == std::string::npos);
  CHECK(ipv4.find(
            "-s 172.16.1.0/24 -o eth3 -m mark") == std::string::npos);

  const auto ipv6 = T::build_dns_nat_script(
      {},
      /*dns_redirect=*/false,
      /*router_origin_snat=*/true,
      {},
      /*ipv6=*/true,
      /*fwmark_mask=*/0x00FF0000u,
      selectors);
  CHECK(ipv6.find(
            "-A KeenPbrSnat -s fd00:16:1::/64 -o eth4 "
            "-j MASQUERADE\n") != std::string::npos);
  CHECK(ipv6.find("172.16.1.0/24") == std::string::npos);
}

TEST_CASE("source-egress SNAT selectors are filtered sorted and deduplicated") {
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

TEST_CASE("owned SNAT inspection distinguishes healthy missing and unknown") {
  IptablesTestTempDir temp;
  const auto mode = temp.path() / "snat-state";
  write_iptables_test_executable(
      temp.path() / "iptables",
      "#!/bin/sh\n"
      "case \"$(cat \"$KPBR_SNAT_STATE\" 2>/dev/null)\" in\n"
      "  healthy)\n"
      "    case \"$*\" in\n"
      "      '-t nat -S POSTROUTING')\n"
      "        echo '-A POSTROUTING -j KeenPbrSnat' ;;\n"
      "      '-t nat -S KeenPbrSnat')\n"
      "        printf '%s\\n' '-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' ;;\n"
      "    esac\n"
      "    exit 0\n"
      "    ;;\n"
      "  interface)\n"
      "    case \"$*\" in\n"
      "      '-t nat -S POSTROUTING')\n"
      "        echo '-A POSTROUTING -j KeenPbrSnat' ;;\n"
      "      '-t nat -S KeenPbrSnat')\n"
      "        printf '%s\\n' '-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' "
      "'-A KeenPbrSnat -o nwg2 -m mark ! "
      "--mark 0x0/0xff0000 -j MASQUERADE' ;;\n"
      "    esac\n"
      "    exit 0\n"
      "    ;;\n"
      "  source-egress)\n"
      "    case \"$*\" in\n"
      "      '-t nat -S POSTROUTING')\n"
      "        echo '-A POSTROUTING -j KeenPbrSnat' ;;\n"
      "      '-t nat -S KeenPbrSnat')\n"
      "        printf '%s\\n' '-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' "
      "'-A KeenPbrSnat -s 172.16.1.0/24 -o eth3 "
      "-j MASQUERADE' ;;\n"
      "    esac\n"
      "    exit 0\n"
      "    ;;\n"
      "  interfaces-reversed)\n"
      "    case \"$*\" in\n"
      "      '-t nat -S POSTROUTING')\n"
      "        echo '-A POSTROUTING -j KeenPbrSnat' ;;\n"
      "      '-t nat -S KeenPbrSnat')\n"
      "        printf '%s\\n' '-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' "
      "'-A KeenPbrSnat -o nwg3 -m mark ! "
      "--mark 0x0/0xff0000 -j MASQUERADE' "
      "'-A KeenPbrSnat -o nwg2 -m mark ! "
      "--mark 0x0/0xff0000 -j MASQUERADE' ;;\n"
      "    esac\n"
      "    exit 0\n"
      "    ;;\n"
      "  empty)\n"
      "    case \"$*\" in\n"
      "      '-t nat -S POSTROUTING')\n"
      "        echo '-A POSTROUTING -j KeenPbrSnat' ;;\n"
      "      '-t nat -S KeenPbrSnat') echo '-N KeenPbrSnat' ;;\n"
      "    esac\n"
      "    exit 0\n"
      "    ;;\n"
      "  extra)\n"
      "    case \"$*\" in\n"
      "      '-t nat -S POSTROUTING')\n"
      "        echo '-A POSTROUTING -j KeenPbrSnat' ;;\n"
      "      '-t nat -S KeenPbrSnat')\n"
      "        printf '%s\\n' '-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' "
      "'-A KeenPbrSnat -j ACCEPT' ;;\n"
      "    esac\n"
      "    exit 0\n"
      "    ;;\n"
      "  conditional-hook)\n"
      "    case \"$*\" in\n"
      "      '-t nat -S POSTROUTING')\n"
      "        echo '-A POSTROUTING -p tcp -j KeenPbrSnat' ;;\n"
      "      '-t nat -S KeenPbrSnat')\n"
      "        printf '%s\\n' '-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' ;;\n"
      "    esac\n"
      "    exit 0\n"
      "    ;;\n"
      "  missing)\n"
      "    case \"$*\" in\n"
      "      '-t nat -S POSTROUTING') exit 0 ;;\n"
      "      '-t nat -S KeenPbrSnat')\n"
      "        echo 'iptables: No chain/target/match by that name.' >&2\n"
      "        exit 1 ;;\n"
      "    esac\n"
      "    ;;\n"
      "  *)\n"
      "    echo 'xtables lock is temporarily unavailable' >&2\n"
      "    exit 4\n"
      "    ;;\n"
      "esac\n"
      "exit 0\n");
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment state_env("KPBR_SNAT_STATE");
  use_iptables_test_path(path, temp.path());
  state_env.set(mode.string());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  {
    std::ofstream out(mode);
    out << "healthy";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true) == OwnedSnatState::healthy);
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/false) == OwnedSnatState::stale);
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            {"nwg2"},
            0x00FF0000u) == OwnedSnatState::missing);
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            {},
            0x00FF0000u,
            {{"eth3", "172.16.1.0/24"}}) == OwnedSnatState::missing);
  {
    std::ofstream out(mode);
    out << "interface";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            {"nwg2"},
            0x00FF0000u) == OwnedSnatState::healthy);
  {
    std::ofstream out(mode);
    out << "source-egress";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            {},
            0x00FF0000u,
            {{"eth3", "172.16.1.0/24"}}) == OwnedSnatState::healthy);
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            {},
            0x00FF0000u) == OwnedSnatState::missing);
  {
    std::ofstream out(mode);
    out << "interfaces-reversed";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            {"nwg2", "nwg3"},
            0x00FF0000u) == OwnedSnatState::missing);
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true,
            {"nwg3", "nwg2"},
            0x00FF0000u) == OwnedSnatState::healthy);
  {
    std::ofstream out(mode);
    out << "empty";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true) == OwnedSnatState::missing);
  {
    std::ofstream out(mode);
    out << "extra";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true) == OwnedSnatState::missing);
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/false) == OwnedSnatState::stale);
  {
    std::ofstream out(mode);
    out << "conditional-hook";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true) == OwnedSnatState::missing);
  {
    std::ofstream out(mode);
    out << "missing";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true) == OwnedSnatState::missing);
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/false) == OwnedSnatState::healthy);
  {
    std::ofstream out(mode);
    out << "unknown";
  }
  CHECK(T::inspect_owned_snat_state(
            /*expected=*/true) == OwnedSnatState::unknown);
}

TEST_CASE("owned SNAT family aggregation is fail closed") {
  CHECK(T::combine_owned_snat_states(
            OwnedSnatState::healthy,
            OwnedSnatState::healthy) == OwnedSnatState::healthy);
  CHECK(T::combine_owned_snat_states(
            OwnedSnatState::stale,
            OwnedSnatState::healthy) == OwnedSnatState::stale);
  CHECK(T::combine_owned_snat_states(
            OwnedSnatState::stale,
            OwnedSnatState::missing) == OwnedSnatState::missing);
  CHECK(T::combine_owned_snat_states(
            OwnedSnatState::missing,
            OwnedSnatState::unknown) == OwnedSnatState::unknown);
}

TEST_CASE("owned SNAT inspection includes the last managed IPv6 family") {
  IptablesTestTempDir temp;
  const std::string executable =
      "#!/bin/sh\n"
      "state=\"$KPBR_SNAT_V4_STATE\"\n"
      "case \"${0##*/}\" in ip6tables) state=\"$KPBR_SNAT_V6_STATE\" ;; esac\n"
      "case \"$state:$*\" in\n"
      "  'healthy:-t nat -S POSTROUTING')\n"
      "    echo '-A POSTROUTING -j KeenPbrSnat' ;;\n"
      "  'healthy:-t nat -S KeenPbrSnat')\n"
      "    printf '%s\\n' '-N KeenPbrSnat' "
      "'-A KeenPbrSnat -m mark --mark "
      "0x1000000/0x1000000 -j MASQUERADE' ;;\n"
      "  'missing:-t nat -S POSTROUTING') exit 0 ;;\n"
      "  'missing:-t nat -S KeenPbrSnat')\n"
      "    echo 'iptables: No chain/target/match by that name.' >&2\n"
      "    exit 1 ;;\n"
      "  unknown:*) echo 'xtables lock unavailable' >&2; exit 4 ;;\n"
      "esac\n"
      "exit 0\n";
  write_iptables_test_executable(temp.path() / "iptables", executable);
  write_iptables_test_executable(temp.path() / "ip6tables", executable);
  IptablesTestEnvironment path("PATH");
  IptablesTestEnvironment ipv4("KPBR_SNAT_V4_STATE");
  IptablesTestEnvironment ipv6("KPBR_SNAT_V6_STATE");
  use_iptables_test_path(path, temp.path());
  IptablesFailurePathGuard failure_path(temp.path() / "last-failure");

  ipv4.set("healthy");
  ipv6.set("missing");
  CHECK(T::inspect_owned_snat_families(
            /*ipv4_expected=*/true,
            /*ipv6_expected=*/true,
            /*ipv6_managed=*/true) == OwnedSnatState::missing);

  ipv4.set("missing");
  ipv6.set("unknown");
  CHECK(T::inspect_owned_snat_families(
            /*ipv4_expected=*/true,
            /*ipv6_expected=*/true,
            /*ipv6_managed=*/true) == OwnedSnatState::unknown);

  // Unsupported/unmanaged IPv6 must not turn a valid IPv4-only contract into
  // an inspection failure.
  ipv4.set("healthy");
  ipv6.set("unknown");
  CHECK(T::inspect_owned_snat_families(
            /*ipv4_expected=*/true,
            /*ipv6_expected=*/false,
            /*ipv6_managed=*/false) == OwnedSnatState::healthy);
}

TEST_CASE("create_output_mark_rule: carries the router-origin bit for masquerading") {
  FirewallRuleCriteria criteria;
  criteria.proto = L4Proto::Udp;
  criteria.dst_port = "53";
  criteria.dst_addr = {"8.8.8.8"};
  auto s = T::build_output_mark_script_with_snat(0x20000, criteria, 0x00FF0000);
  // Without the extra bit the packet would leave the tunnel with the source
  // address picked before the mark existed and never get an answer back.
  CHECK(s.find("-j MARK --set-xmark 0x1020000/0x1ff0000") != std::string::npos);
}

TEST_CASE("build_ipt_script: global prefilter RETURN lines are emitted before route rules") {
  auto s = T::build_ipt_script(
      false,
      {mark_rule("myset", false, 0x100)},
      prefilter_with_interfaces({"br0"}));

  const std::string dnat =
      "-A KeenPbrTable -m conntrack --ctstate DNAT -j RETURN\n";
  const std::string marked =
      "-A KeenPbrTable -m mark ! --mark 0x0/0xffffffff -j ACCEPT\n";
  const std::string iface =
      "-A KeenPbrTable ! -i br0 -j RETURN\n";
  const std::string mark =
      "-A KeenPbrTable -m set --match-set myset dst -j MARK --set-xmark 0x100/0xffffffff\n";

  const auto dnat_pos = s.find(dnat);
  const auto marked_pos = s.find(marked);
  const auto iface_pos = s.find(iface);
  const auto mark_pos = s.find(mark);
  REQUIRE(dnat_pos != std::string::npos);
  REQUIRE(marked_pos != std::string::npos);
  REQUIRE(iface_pos != std::string::npos);
  REQUIRE(mark_pos != std::string::npos);
  CHECK(s.find("--ctstate RELATED,ESTABLISHED") == std::string::npos);
  CHECK(dnat_pos < marked_pos);
  CHECK(marked_pos < iface_pos);
  CHECK(iface_pos < mark_pos);
}

TEST_CASE("build_ipt_script: restores and saves only keen-pbr conntrack mark bits") {
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto s = T::build_ipt_script(
      false,
      {mark_rule("myset", false, 0x00120000)},
      prefilter);

  const std::string restore =
      "-A KeenPbrTable -m conntrack --ctdir ORIGINAL "
      "-m connmark ! --mark 0/0xff0000 "
      "-j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000\n";
  const std::string restored_return =
      "-A KeenPbrTable -m conntrack --ctdir ORIGINAL "
      "-m connmark ! --mark 0/0xff0000 -j RETURN\n";
  const std::string classify =
      "-A KeenPbrTable -m set --match-set myset dst "
      "-j MARK --set-xmark 0x120000/0xffffffff\n";
  const std::string persist =
      "-A KeenPbrTable -m set --match-set myset dst "
      "-j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000\n";

  const auto restore_pos = s.find(restore);
  const auto return_pos = s.find(restored_return);
  const auto classify_pos = s.find(classify);
  const auto persist_pos = s.find(persist);
  REQUIRE(restore_pos != std::string::npos);
  REQUIRE(return_pos != std::string::npos);
  REQUIRE(classify_pos != std::string::npos);
  REQUIRE(persist_pos != std::string::npos);
  CHECK(restore_pos < return_pos);
  CHECK(return_pos < classify_pos);
  CHECK(classify_pos < persist_pos);
  CHECK(s.find("--ctdir REPLY") == std::string::npos);
}

TEST_CASE("build_ipt_script: internal VPN bypass precedes conntrack restore and classification") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_inbound_interfaces = {"nwg0"};
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto s = T::build_ipt_script(
      false,
      {mark_rule("myset", false, 0x00120000)},
      prefilter);

  const auto bypass =
      s.find("-A KeenPbrTable -i nwg0 -j RETURN\n");
  const auto restore =
      s.find("-A KeenPbrTable -m conntrack --ctdir ORIGINAL "
             "-m connmark ! --mark 0/0xff0000 "
             "-j CONNMARK --restore-mark");
  const auto classify =
      s.find("-A KeenPbrTable -m set --match-set myset dst "
             "-j MARK --set-xmark 0x120000/0xffffffff\n");

  REQUIRE(bypass != std::string::npos);
  REQUIRE(restore != std::string::npos);
  REQUIRE(classify != std::string::npos);
  CHECK(bypass < restore);
  CHECK(bypass < classify);
}

TEST_CASE("raw PREROUTING never references conntrack state or CONNMARK") {
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto [raw, output] =
      T::build_raw_generation_scripts(false, prefilter);

  CHECK(raw.find("CONNMARK") == std::string::npos);
  CHECK(raw.find("--ctdir") == std::string::npos);
  CHECK(output.find(
            "CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000") !=
        std::string::npos);
  CHECK(output.find(
            "CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000") !=
        std::string::npos);
}

TEST_CASE("raw PREROUTING uses a mangle conntrack companion for flow stickiness") {
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto first = T::build_raw_conntrack_script(false, prefilter);
  CHECK(first.find(":KeenPbrRawCt - [0:0]") != std::string::npos);
  CHECK(first.find("-A PREROUTING -j KeenPbrRawCt") ==
        std::string::npos);
  CHECK(first.find(
            "CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000") !=
        std::string::npos);
  CHECK(first.find(
            "CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000") !=
        std::string::npos);
  CHECK(first.find("--ctdir REPLY") == std::string::npos);

  const auto replace = T::build_raw_conntrack_script(true, prefilter);
  CHECK(replace.find("-F KeenPbrRawCt") != std::string::npos);
  CHECK(replace.find("-A PREROUTING -j KeenPbrRawCt") ==
        std::string::npos);
}

TEST_CASE("raw conntrack companion bypasses internal VPN before restore") {
  FirewallGlobalPrefilter prefilter;
  prefilter.bypass_inbound_interfaces = {"nwg0"};
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto script = T::build_raw_conntrack_script(false, prefilter);
  const auto bypass =
      script.find("-A KeenPbrRawCt -i nwg0 -j RETURN\n");
  const auto restore =
      script.find("-A KeenPbrRawCt -m conntrack --ctdir ORIGINAL "
                  "-m connmark ! --mark 0/0xff0000 "
                  "-j CONNMARK --restore-mark");

  REQUIRE(bypass != std::string::npos);
  REQUIRE(restore != std::string::npos);
  CHECK(bypass < restore);
}

TEST_CASE("RulesOnly pins static set names to the live generation") {
  const auto [pinned, unpinned] = T::static_set_names_with_split_generations();
  // The rules go to slot B, the sets they name stay in slot A: lowercase
  // 's' is A, uppercase 'S' is B.
  CHECK(pinned == "kpbr4s_list");
  CHECK(unpinned == "kpbr4S_list");
}

TEST_CASE("iptables RulesOnly refuses a batch loader") {
  CHECK(T::rules_only_loader_refused());
}

TEST_CASE("raw PREROUTING builders split a dual-family rule by family") {
  const auto [v4, v6] = T::build_raw_prerouting_scripts_both_families();

  // Same chain scaffold in both families: the raw table is per netfilter
  // family, so the names may repeat without colliding.
  CHECK(v4.find(":KeenPbrRaw - [0:0]") != std::string::npos);
  CHECK(v6.find(":KeenPbrRaw - [0:0]") != std::string::npos);
  CHECK(v4.find("-A KeenPbrRaw -j KeenPbrRaw_A") != std::string::npos);
  CHECK(v6.find("-A KeenPbrRaw -j KeenPbrRaw_A") != std::string::npos);

  // The set-less UDP/443 mark rule exists in both families, so both scripts
  // must carry their own copy of it.
  CHECK(v4.find("--dport 443") != std::string::npos);
  CHECK(v6.find("--dport 443") != std::string::npos);
  const bool v4_marks =
      v4.find("MARK --set-xmark") != std::string::npos ||
      v4.find("MARK --set-mark") != std::string::npos;
  const bool v6_marks =
      v6.find("MARK --set-xmark") != std::string::npos ||
      v6.find("MARK --set-mark") != std::string::npos;
  CHECK(v4_marks);
  CHECK(v6_marks);
}

TEST_CASE("the v6 raw conntrack companion keeps its own transient sets") {
  // The transient-set RETURN must name the v6 set in the v6 companion; a
  // family mixup here would exempt the wrong family's flows from ctmark
  // persistence.
  const auto script = T::build_raw_conntrack_script_v6_transient();
  CHECK(script.find(
            "-A KeenPbrRawCt -p udp -m set --match-set "
            "kpbr6m_meta_whatsapp_ip src,dst,dst -j RETURN\n") !=
        std::string::npos);
  CHECK(script.find(
            "CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000") !=
        std::string::npos);
}

TEST_CASE("the v4 raw conntrack companion ignores v6 transient sets") {
  // The same v6-set rule must NOT appear in the v4 companion: before the
  // family split the filter read `!rule.ipv6`, and a v6-only overlay would
  // have been silently dropped from both.
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;
  IptablesFirewall fw;
  fw.create_ipset("kpbr6m_meta_whatsapp_ip", AF_INET6);
  FirewallRuleCriteria criteria;
  criteria.src_udp_peer_set_name = "kpbr6m_meta_whatsapp_ip";
  criteria.proto = L4Proto::Udp;
  criteria.persist_conntrack_mark = false;
  fw.create_mark_rule(0x00070000U, criteria);
  const auto v4 = T::raw_conntrack_for(fw, false, prefilter);
  CHECK(v4.find("kpbr6m_meta_whatsapp_ip") == std::string::npos);
}

TEST_CASE("raw conntrack companion does not persist expiring UDP peer marks") {
  FirewallGlobalPrefilter prefilter;
  prefilter.restore_conntrack_mark = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto script = T::build_raw_conntrack_script(
      false, prefilter, /*include_transient_udp_peer=*/true);
  const auto transient_return = script.find(
      "-A KeenPbrRawCt -p udp -m set --match-set "
      "kpbr4m_meta_whatsapp_ip src,dst,dst -j RETURN\n");
  const auto save = script.find(
      "CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000");
  REQUIRE(transient_return != std::string::npos);
  REQUIRE(save != std::string::npos);
  CHECK(transient_return < save);
}

TEST_CASE("build_ipt_script: skip_marked_packets prefilter can be disabled") {
  FirewallGlobalPrefilter prefilter;
  prefilter.skip_established_or_dnat = true;
  prefilter.skip_marked_packets = false;

  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100)}, prefilter);
  CHECK(s.find("-m mark ! --mark 0x0/0xffffffff -j ACCEPT") == std::string::npos);
}

TEST_CASE("iptables skip-marked guards bypass foreign NDMS marks") {
  FirewallGlobalPrefilter prefilter;
  prefilter.skip_marked_packets = true;
  prefilter.conntrack_mark_mask = 0x00FF0000;

  const auto legacy = T::build_ipt_script(
      false, {mark_rule("myset", false, 0x00120000)}, prefilter);
  CHECK(legacy.find(
            "-A KeenPbrTable -m mark ! --mark 0x0/0xffffffff -j ACCEPT\n") !=
        std::string::npos);
  CHECK(legacy.find(
            "-A KeenPbrOutput -m mark ! --mark 0x0/0xffffffff -j ACCEPT\n") !=
        std::string::npos);

  const auto generation = T::build_generation_script(false, prefilter);
  CHECK(generation.find(
            "-A KeenPbrTable_A -m mark ! --mark 0x0/0xffffffff -j ACCEPT\n") !=
        std::string::npos);
  CHECK(generation.find(
            "-A KeenPbrOutput_A -m mark ! --mark 0x0/0xffffffff -j ACCEPT\n") !=
        std::string::npos);

  const auto [raw, output] =
      T::build_raw_generation_scripts(false, prefilter);
  CHECK(raw.find(
            "-A KeenPbrRaw_A -m mark ! --mark 0x0/0xffffffff -j ACCEPT\n") !=
        std::string::npos);
  CHECK(output.find(
            "-A KeenPbrOutput_A -m mark ! --mark 0x0/0xffffffff -j ACCEPT\n") !=
        std::string::npos);

  for (const auto* script : {&legacy, &generation, &raw, &output}) {
    CHECK(script->find(
              "-m mark ! --mark 0x0/0xff0000 -j ACCEPT\n") ==
          std::string::npos);
  }
}

TEST_CASE("build_ipt_script: multi-interface prefilter expands route rules with -i matches") {
  auto s = T::build_ipt_script(
      false,
      {pass_rule("allowlist", false)},
      prefilter_with_interfaces({"br0", "wg0"}, false));

  CHECK(s.find("-A KeenPbrTable -m set --match-set allowlist dst -i br0 -j RETURN\n") !=
        std::string::npos);
  CHECK(s.find("-A KeenPbrTable -m set --match-set allowlist dst -i wg0 -j RETURN\n") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: config-derived prefilter keeps route rule body unchanged") {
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

  const auto prefilter = build_firewall_global_prefilter(cfg);
  auto s = T::build_ipt_script(false, {mark_rule("kpbr4_local", false, 0x100)}, prefilter);

  const std::string iface = "-A KeenPbrTable ! -i br0 -j RETURN\n";
  const std::string mark =
      "-A KeenPbrTable -m set --match-set kpbr4_local dst -j MARK --set-xmark 0x100/0xffffffff\n";
  const auto iface_pos = s.find(iface);
  const auto mark_pos = s.find(mark);
  REQUIRE(iface_pos != std::string::npos);
  REQUIRE(mark_pos != std::string::npos);
  CHECK(iface_pos < mark_pos);
}

TEST_CASE("build_ipt_script: config rejects interface restore injection before serialization") {
  CHECK_THROWS(parse_valid_config(
      "{\"route\":{\"inbound_interfaces\":[\"br0\\n-A KeenPbrTable -j DROP\"],"
      "\"rules\":[]}}"));
}

TEST_CASE("build_ipt_script_for_rule: masked mark rule uses set-xmark") {
  FirewallRuleCriteria criteria;
  auto s = T::build_ipt_script_for_rule(false, Rule::Mark, 0x00010000, criteria,
                                        true, 0x00FF0000);
  CHECK(s.find("-A KeenPbrTable -m set --match-set pairwise_set dst -j MARK --set-xmark 0x10000/0xff0000\n") !=
        std::string::npos);
  CHECK(s.find("[0:0] -A") == std::string::npos);
}

TEST_CASE("build_ipt_script: config-derived prefilter omits interface guard when inbound list is empty") {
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

  const auto prefilter = build_firewall_global_prefilter(cfg);
  auto s = T::build_ipt_script(false, {mark_rule("kpbr4_local", false, 0x100)}, prefilter);

  CHECK(s.find("! -i ") == std::string::npos);
  CHECK(s.find("-A KeenPbrTable -m set --match-set kpbr4_local dst -j MARK --set-xmark 0x100/0xffffffff\n") !=
        std::string::npos);
}

// =============================================================================
// build_proto_port_fragment tests
// =============================================================================

TEST_CASE("build_proto_port_fragment: empty filter → empty string") {
  CHECK(T::build_proto_port_fragment("", "", "") == "");
}

TEST_CASE("build_proto_port_fragment: tcp + single dest_port") {
  auto frag = T::build_proto_port_fragment("tcp", "", "443");
  CHECK(frag == " -p tcp --dport 443");
}

TEST_CASE("build_proto_port_fragment: udp + port range") {
  auto frag = T::build_proto_port_fragment("udp", "", "8000-9000");
  CHECK(frag == " -p udp --dport 8000:9000");
}

TEST_CASE("build_proto_port_fragment: tcp + port list → multiport") {
  auto frag = T::build_proto_port_fragment("tcp", "", "80,443");
  CHECK(frag == " -p tcp -m multiport --dports 80,443");
}

TEST_CASE("build_proto_port_fragment: src_port + dest_port → sport and dport") {
  auto frag = T::build_proto_port_fragment("tcp", "1024-65535", "80");
  CHECK(frag == " -p tcp --sport 1024:65535 --dport 80");
}

TEST_CASE("build_proto_port_fragment: proto only, no ports") {
  auto frag = T::build_proto_port_fragment("udp", "", "");
  CHECK(frag == " -p udp");
}

// =============================================================================
// build_ipt_script with proto/port filter tests
// =============================================================================

TEST_CASE("build_ipt_script: tcp + single dest_port in rule") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "443";
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -p tcp --dport "
               "443 -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: dscp matcher is emitted") {
  ProtoPortFilter f;
  f.dscp = 46;
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -m dscp --dscp "
               "46 -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: udp + port range in rule") {
  ProtoPortFilter f;
  f.proto = L4Proto::Udp;
  f.dst_port = "8000-9000";
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set bl dst -p udp --dport "
               "8000:9000 -j DROP") != std::string::npos);
}

TEST_CASE("build_ipt_script: tcp/udp + port list → two rules") {
  ProtoPortFilter f;
  f.proto = L4Proto::TcpUdp;
  f.dst_port = "80,443";
  // create_mark_rule expands tcp/udp, so we simulate by passing two rules
  // already expanded
  ProtoPortFilter ftcp;
  ftcp.proto = L4Proto::Tcp;
  ftcp.dst_port = "80,443";
  ProtoPortFilter fudp;
  fudp.proto = L4Proto::Udp;
  fudp.dst_port = "80,443";
  auto s = T::build_ipt_script(false, {mark_rule("s", false, 0x10, ftcp),
                                       mark_rule("s", false, 0x10, fudp)});
  CHECK(s.find("-p tcp -m multiport --dports 80,443") != std::string::npos);
  CHECK(s.find("-p udp -m multiport --dports 80,443") != std::string::npos);
}

TEST_CASE("build_ipt_script: oversized multiport list is split at 15 slots") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16";
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  CHECK(s.find("--dports 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 -j DROP") !=
        std::string::npos);
  CHECK(s.find("--dports 16 -j DROP") != std::string::npos);
}

TEST_CASE("build_ipt_script: multiport ranges consume two slots") {
  ProtoPortFilter f;
  f.proto = L4Proto::Udp;
  f.dst_port = "1-2,3-4,5-6,7-8,9-10,11-12,13-14,15-16";
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  CHECK(s.find("--dports 1:2,3:4,5:6,7:8,9:10,11:12,13:14 -j DROP") !=
        std::string::npos);
  CHECK(s.find("--dports 15:16 -j DROP") != std::string::npos);
}

TEST_CASE("build_ipt_script: oversized negated multiport list remains AND") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16";
  f.negate_dst_port = true;
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  CHECK(s.find("-m multiport ! --dports "
               "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 "
               "-m multiport ! --dports 16 -j DROP") != std::string::npos);
}

TEST_CASE("build_ipt_script: source list preserves single destination port") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.src_port = "80,443";
  f.dst_port = "8443";
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  CHECK(s.find("-m multiport --sports 80,443 --dport 8443 -j DROP") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: destination list preserves single source port") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.src_port = "1024";
  f.dst_port = "80,443";
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  CHECK(s.find("--sport 1024 -m multiport --dports 80,443 -j DROP") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: oversized positive port lists cross product") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.src_port = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16";
  f.dst_port =
      "101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116";
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  const std::string src_a =
      "-m multiport --sports 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15";
  const std::string src_b = "-m multiport --sports 16";
  const std::string dst_a =
      "-m multiport --dports "
      "101,102,103,104,105,106,107,108,109,110,111,112,113,114,115";
  const std::string dst_b = "-m multiport --dports 116";
  CHECK(s.find(src_a + " " + dst_a + " -j DROP") != std::string::npos);
  CHECK(s.find(src_a + " " + dst_b + " -j DROP") != std::string::npos);
  CHECK(s.find(src_b + " " + dst_a + " -j DROP") != std::string::npos);
  CHECK(s.find(src_b + " " + dst_b + " -j DROP") != std::string::npos);
}

TEST_CASE("build_ipt_script: negated chunks combine with positive alternatives") {
  ProtoPortFilter f;
  f.proto = L4Proto::Udp;
  f.src_port = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16";
  f.negate_src_port = true;
  f.dst_port =
      "101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116";
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  const std::string excluded =
      "-m multiport ! --sports 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 "
      "-m multiport ! --sports 16";
  CHECK(s.find(excluded + " -m multiport --dports "
                          "101,102,103,104,105,106,107,108,109,110,111,112,"
                          "113,114,115 -j DROP") != std::string::npos);
  CHECK(s.find(excluded + " -m multiport --dports 116 -j DROP") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: positive chunks combine with negated destination") {
  ProtoPortFilter f;
  f.proto = L4Proto::Udp;
  f.src_port = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16";
  f.dst_port =
      "101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116";
  f.negate_dst_port = true;
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  const std::string excluded =
      "-m multiport ! --dports "
      "101,102,103,104,105,106,107,108,109,110,111,112,113,114,115 "
      "-m multiport ! --dports 116";
  CHECK(s.find("-m multiport --sports "
               "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 " +
               excluded + " -j DROP") != std::string::npos);
  CHECK(s.find("-m multiport --sports 16 " + excluded + " -j DROP") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: any proto + src_port expands to tcp and udp rules") {
  ProtoPortFilter f;
  f.proto = L4Proto::Any;
  f.src_port = "11111";
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -p tcp --sport "
               "11111 -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -p udp --sport "
               "11111 -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst --sport 11111")
        == std::string::npos);
}

TEST_CASE(
    "build_ipt_script: no proto, no ports → no extra flags (regression)") {
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -j MARK "
               "--set-xmark 0x100/0xffffffff") != std::string::npos);
  CHECK(s.find("-p ") == std::string::npos);
  CHECK(s.find("--dport") == std::string::npos);
}

// =============================================================================
// build_ipt_script with src_addr / dest_addr tests
// =============================================================================

TEST_CASE("build_ipt_script: single src_addr → -s flag") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.10.0/24"};
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -s "
               "192.168.10.0/24 -j MARK --set-xmark 0x100/0xffffffff") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: single dest_addr → -d flag") {
  ProtoPortFilter f;
  f.dst_addr = {"10.0.0.0/8"};
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -d 10.0.0.0/8 -j "
               "MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: src_addr + dest_addr → both flags") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.1.0/24"};
  f.dst_addr = {"8.8.8.0/24"};
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -s 192.168.1.0/24 "
               "-d 8.8.8.0/24 -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: src_addr + tcp/udp + dest_port → addr and proto "
          "present") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.1.0/24"};
  f.proto = L4Proto::Tcp;
  f.dst_port = "443";
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -s 192.168.1.0/24 "
               "-p tcp --dport 443 -j MARK --set-xmark 0x100/0xffffffff") !=
        std::string::npos);
}

TEST_CASE("build_ipt_script: drop rule with src_addr → -s flag on DROP") {
  ProtoPortFilter f;
  f.src_addr = {"10.10.0.0/16"};
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set bl dst -s 10.10.0.0/16 -j "
               "DROP") != std::string::npos);
}

// =============================================================================
// build_proto_port_fragment negation tests
// =============================================================================

TEST_CASE(
    "build_proto_port_fragment: negated dest_port (single) → ! --dport 443") {
  auto frag = T::build_proto_port_fragment("tcp", "", "443", false, true);
  CHECK(frag == " -p tcp ! --dport 443");
}

TEST_CASE(
    "build_proto_port_fragment: negated port range → ! --dport 8000:9000") {
  auto frag = T::build_proto_port_fragment("udp", "", "8000-9000", false, true);
  CHECK(frag == " -p udp ! --dport 8000:9000");
}

TEST_CASE("build_proto_port_fragment: negated multiport list → -m multiport ! "
          "--dports 80,443") {
  auto frag = T::build_proto_port_fragment("tcp", "", "80,443", false, true);
  CHECK(frag == " -p tcp -m multiport ! --dports 80,443");
}

TEST_CASE("build_proto_port_fragment: negated src_port only → ! --sport 1024") {
  auto frag = T::build_proto_port_fragment("tcp", "1024", "", true, false);
  CHECK(frag == " -p tcp ! --sport 1024");
}

TEST_CASE(
    "build_proto_port_fragment: both ports negated → sport and dport") {
  auto frag =
      T::build_proto_port_fragment("tcp", "1024-65535", "80", true, true);
  CHECK(frag == " -p tcp ! --sport 1024:65535 ! --dport 80");
}

TEST_CASE(
    "build_proto_port_fragment: mixed negation → sport and dport") {
  auto frag = T::build_proto_port_fragment("tcp", "1024", "443", true, false);
  CHECK(frag == " -p tcp ! --sport 1024 --dport 443");
}

// =============================================================================
// build_ipt_script negation tests
// =============================================================================

TEST_CASE("build_ipt_script: negated src_addr → ! -s flag") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.1.0/24"};
  f.negate_src_addr = true;
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst ! -s "
               "192.168.1.0/24 -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: negated dest_addr → ! -d flag") {
  ProtoPortFilter f;
  f.dst_addr = {"10.0.0.0/8"};
  f.negate_dst_addr = true;
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst ! -d 10.0.0.0/8 "
               "-j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: negated dest_port in full rule") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "443";
  f.negate_dst_port = true;
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set myset dst -p tcp ! --dport "
               "443 -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: combined negated src_addr + negated dest_port") {
  ProtoPortFilter f;
  f.src_addr = {"192.168.1.0/24"};
  f.negate_src_addr = true;
  f.proto = L4Proto::Tcp;
  f.dst_port = "443";
  f.negate_dst_port = true;
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f)});
  CHECK(
      s.find("-A KeenPbrTable -m set --match-set myset dst ! -s 192.168.1.0/24 "
             "-p tcp ! --dport 443 -j MARK --set-xmark 0x100/0xffffffff") !=
      std::string::npos);
}

TEST_CASE("build_ipt_script: drop rule with negated src_addr") {
  ProtoPortFilter f;
  f.src_addr = {"10.10.0.0/16"};
  f.negate_src_addr = true;
  auto s = T::build_ipt_script(false, {drop_rule("bl", false, f)});
  CHECK(s.find("-A KeenPbrTable -m set --match-set bl dst ! -s 10.10.0.0/16 -j "
               "DROP") != std::string::npos);
}

// =============================================================================
// Multiple CIDR / port negation tests
// (expand_and_push emits one rule per CIDR; each carries the shared negate
// flag)
// =============================================================================

TEST_CASE(
    "build_ipt_script: two negated src_addrs → two rules each with ! -s") {
  // Simulate what expand_and_push produces for negate_src_addr + two CIDRs
  ProtoPortFilter f1;
  f1.src_addr = {"192.168.1.0/24"};
  f1.negate_src_addr = true;
  ProtoPortFilter f2;
  f2.src_addr = {"10.0.0.0/8"};
  f2.negate_src_addr = true;
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, f1),
                                       mark_rule("myset", false, 0x100, f2)});
  CHECK(s.find("! -s 192.168.1.0/24") != std::string::npos);
  CHECK(s.find("! -s 10.0.0.0/8") != std::string::npos);
  // Both are mark rules
  CHECK(s.find("! -s 192.168.1.0/24 -j MARK") != std::string::npos);
  CHECK(s.find("! -s 10.0.0.0/8 -j MARK") != std::string::npos);
}

TEST_CASE(
    "build_ipt_script: two negated dst_addrs → two rules each with ! -d") {
  ProtoPortFilter f1;
  f1.dst_addr = {"8.8.8.0/24"};
  f1.negate_dst_addr = true;
  ProtoPortFilter f2;
  f2.dst_addr = {"1.1.1.0/24"};
  f2.negate_dst_addr = true;
  auto s = T::build_ipt_script(
      false, {drop_rule("bl", false, f1), drop_rule("bl", false, f2)});
  CHECK(s.find("! -d 8.8.8.0/24") != std::string::npos);
  CHECK(s.find("! -d 1.1.1.0/24") != std::string::npos);
}

TEST_CASE("build_proto_port_fragment: negated src port list → -m multiport ! "
          "--sports 80,8080") {
  auto frag = T::build_proto_port_fragment("tcp", "80,8080", "", true, false);
  CHECK(frag == " -p tcp -m multiport ! --sports 80,8080");
}

TEST_CASE(
    "build_proto_port_fragment: negated src port range → ! --sport 8000:9000") {
  auto frag = T::build_proto_port_fragment("tcp", "8000-9000", "", true, false);
  CHECK(frag == " -p tcp ! --sport 8000:9000");
}

// =============================================================================
// Mixed negation documentation tests
// (current design: negation is per-list, determined by the first element)
// =============================================================================

TEST_CASE(
    "build_ipt_script: non-negated and negated src_addrs in separate rules") {
  // A non-negated CIDR and a negated CIDR produce independent rules — each can
  // match different traffic, so there is no contradiction.
  ProtoPortFilter fpos;
  fpos.src_addr = {"172.16.0.0/12"};
  ProtoPortFilter fneg;
  fneg.src_addr = {"10.0.0.0/8"};
  fneg.negate_src_addr = true;
  auto s = T::build_ipt_script(false, {mark_rule("myset", false, 0x100, fpos),
                                       mark_rule("myset", false, 0x100, fneg)});
  CHECK(s.find(" -s 172.16.0.0/12") != std::string::npos);
  CHECK(s.find("! -s 10.0.0.0/8") != std::string::npos);
}

// =============================================================================
// Static / dynamic set split tests
// =============================================================================

TEST_CASE("static set naming: kpbr4_ prefix, no timeout") {
  auto line = T::build_ipset_create_line("kpbr4_mylist", "inet", 0);
  CHECK(line == "create kpbr4_mylist hash:net family inet -exist\n");
}

TEST_CASE("dynamic set naming: kpbr4d_ prefix, no timeout when ttl_ms=0") {
  auto line = T::build_ipset_create_line("kpbr4d_mylist", "inet", 0);
  CHECK(line == "create kpbr4d_mylist hash:net family inet -exist\n");
}

TEST_CASE("dynamic set naming: kpbr4d_ prefix, with timeout when ttl_ms set") {
  auto line = T::build_ipset_create_line("kpbr4d_mylist", "inet", 3600);
  CHECK(line == "create kpbr4d_mylist hash:net family inet timeout 3600 -exist\n");
}

TEST_CASE("dynamic set naming: kpbr6d_ IPv6 with timeout") {
  auto line = T::build_ipset_create_line("kpbr6d_mylist", "inet6", 86400);
  CHECK(line == "create kpbr6d_mylist hash:net family inet6 timeout 86400 -exist\n");
}

TEST_CASE("dual-set mark rules: both static and dynamic sets get mark rules") {
  auto s = T::build_ipt_script(false, {mark_rule("kpbr4_mylist", false, 0x100),
                                       mark_rule("kpbr4d_mylist", false, 0x100)});
  CHECK(s.find("--match-set kpbr4_mylist dst -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
  CHECK(s.find("--match-set kpbr4d_mylist dst -j MARK --set-xmark 0x100/0xffffffff") != std::string::npos);
}

TEST_CASE("dual-set drop rules: both static and dynamic sets get drop rules") {
  auto s = T::build_ipt_script(false, {drop_rule("kpbr4_mylist", false),
                                       drop_rule("kpbr4d_mylist", false)});
  CHECK(s.find("--match-set kpbr4_mylist dst -j DROP") != std::string::npos);
  CHECK(s.find("--match-set kpbr4d_mylist dst -j DROP") != std::string::npos);
}

TEST_CASE("dual-set IPv6 mark rules: kpbr6_ and kpbr6d_ both matched") {
  auto s = T::build_ipt_script(true, {mark_rule("kpbr6_mylist", true, 0x200),
                                      mark_rule("kpbr6d_mylist", true, 0x200)});
  CHECK(s.find("--match-set kpbr6_mylist dst -j MARK --set-xmark 0x200/0xffffffff") != std::string::npos);
  CHECK(s.find("--match-set kpbr6d_mylist dst -j MARK --set-xmark 0x200/0xffffffff") != std::string::npos);
}

// Helper for direct (no-set) mark rules
static Rule direct_mark_rule(bool ipv6, uint32_t fwmark, ProtoPortFilter filter = {}) {
  Rule r;
  r.set_name = "";
  r.ipv6 = ipv6;
  r.direct = true;
  r.action = Rule::Mark;
  r.fwmark = fwmark;
  r.filter = filter;
  return r;
}

// =============================================================================
// create_direct_mark_rule / build_ipt_script with direct=true tests
// =============================================================================

TEST_CASE("build_ipt_script: direct mark rule IPv4 UDP dst port 53") {
  ProtoPortFilter f;
  f.proto = L4Proto::Udp;
  f.dst_port = "53";
  f.dst_addr = {"10.8.0.1"};
  auto s = T::build_ipt_script(false, {direct_mark_rule(false, 0x10000, f)});
  // Must NOT contain --match-set
  CHECK(s.find("--match-set") == std::string::npos);
  // Must contain dst addr and port
  CHECK(s.find("-d 10.8.0.1") != std::string::npos);
  CHECK(s.find("--dport 53") != std::string::npos);
  CHECK(s.find("-j MARK --set-xmark 0x10000/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: direct mark rule IPv4 TCP dst port 53") {
  ProtoPortFilter f;
  f.proto = L4Proto::Tcp;
  f.dst_port = "53";
  f.dst_addr = {"10.8.0.1"};
  auto s = T::build_ipt_script(false, {direct_mark_rule(false, 0x10000, f)});
  CHECK(s.find("--match-set") == std::string::npos);
  CHECK(s.find("-d 10.8.0.1") != std::string::npos);
  CHECK(s.find("-p tcp --dport 53") != std::string::npos);
  CHECK(s.find("-j MARK --set-xmark 0x10000/0xffffffff") != std::string::npos);
}

TEST_CASE("build_ipt_script: direct mark rule has no set_name reference") {
  ProtoPortFilter f;
  f.proto = L4Proto::Udp;
  f.dst_addr = {"192.0.2.1"};
  auto s = T::build_ipt_script(false, {direct_mark_rule(false, 0x20000, f)});
  CHECK(s.find("--match-set") == std::string::npos);
  CHECK(s.find("-d 192.0.2.1") != std::string::npos);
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
  const char *iptables_spec;
  bool negated;
};

struct AddrVariant {
  const char *name;
  std::vector<std::string> addrs;
  bool negated;
};

struct PairwiseIptablesCase {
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
    {"empty", PortShape::Empty, "", "", false},
    {"single", PortShape::Single, "443", "443", false},
    {"multi", PortShape::Multi, "80,443", "80,443", false},
    {"range", PortShape::Range, "8000-9000", "8000:9000", false},
    {"neg_single", PortShape::Single, "53", "53", true},
    {"neg_multi", PortShape::Multi, "53,123", "53,123", true},
    {"neg_range", PortShape::Range, "10000-10010", "10000:10010", true},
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

size_t selector_count(const PairwiseIptablesCase &tc) {
  size_t count = 0;
  count += tc.src_port.shape != PortShape::Empty ? 1 : 0;
  count += tc.dst_port.shape != PortShape::Empty ? 1 : 0;
  count += tc.src_addr.addrs.empty() ? 0 : 1;
  count += tc.dst_addr.addrs.empty() ? 0 : 1;
  return count;
}

bool has_negated_selector(const PairwiseIptablesCase &tc) {
  return tc.src_port.negated || tc.dst_port.negated || tc.src_addr.negated ||
         tc.dst_addr.negated;
}

bool has_positive_selector(const PairwiseIptablesCase &tc) {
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

FirewallRuleCriteria build_pairwise_filter(const PairwiseIptablesCase &tc) {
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

std::string format_fwmark(uint32_t fwmark) {
  std::ostringstream os;
  os << "0x" << std::hex << std::nouppercase << fwmark;
  return os.str();
}

std::vector<L4Proto> expand_proto(L4Proto proto,
                                  const PortVariant &src_port,
                                  const PortVariant &dst_port) {
  if (proto == L4Proto::Any &&
      (src_port.shape != PortShape::Empty || dst_port.shape != PortShape::Empty)) {
    return {L4Proto::Tcp, L4Proto::Udp};
  }
  if (proto == L4Proto::TcpUdp) {
    return {L4Proto::Tcp, L4Proto::Udp};
  }
  return {proto};
}

std::string expected_proto_port_fragment(L4Proto proto,
                                         const PortVariant &src_port,
                                         const PortVariant &dst_port) {
  if (proto == L4Proto::Any && src_port.shape == PortShape::Empty &&
      dst_port.shape == PortShape::Empty) {
    return "";
  }

  std::string frag;
  if (proto != L4Proto::Any) {
    frag += " -p ";
    frag += l4_proto_name(proto);
  }

  const bool has_src = src_port.shape != PortShape::Empty;
  const bool has_dst = dst_port.shape != PortShape::Empty;
  const bool src_list = src_port.shape == PortShape::Multi;
  const bool dst_list = dst_port.shape == PortShape::Multi;

  if (has_src || has_dst) {
    if (src_list || dst_list) {
      if (src_list) {
        frag += " -m multiport";
        if (src_port.negated) frag += " !";
        frag += " --sports ";
        frag += src_port.iptables_spec;
      } else if (has_src) {
        if (src_port.negated) frag += " !";
        frag += " --sport ";
        frag += src_port.iptables_spec;
      }
      if (dst_list) {
        frag += " -m multiport";
        if (dst_port.negated) frag += " !";
        frag += " --dports ";
        frag += dst_port.iptables_spec;
      } else if (has_dst) {
        if (dst_port.negated) frag += " !";
        frag += " --dport ";
        frag += dst_port.iptables_spec;
      }
    } else {
      if (has_src) {
        if (src_port.negated) frag += " !";
        frag += " --sport ";
        frag += src_port.iptables_spec;
      }
      if (has_dst) {
        if (dst_port.negated) frag += " !";
        frag += " --dport ";
        frag += dst_port.iptables_spec;
      }
    }
  }

  return frag;
}

std::vector<std::string> expected_rule_lines(const PairwiseIptablesCase &tc,
                                             uint32_t fwmark) {
  std::vector<std::string> lines;
  const std::vector<std::string> src_addrs =
      tc.src_addr.addrs.empty() ? std::vector<std::string>{""}
                                : tc.src_addr.addrs;
  const std::vector<std::string> dst_addrs =
      tc.dst_addr.addrs.empty() ? std::vector<std::string>{""}
                                : tc.dst_addr.addrs;

  for (L4Proto proto : expand_proto(tc.proto.proto, tc.src_port, tc.dst_port)) {
    const std::string proto_port_frag =
        expected_proto_port_fragment(proto, tc.src_port, tc.dst_port);
    for (const auto &src_addr : src_addrs) {
      for (const auto &dst_addr : dst_addrs) {
        std::string prefix = "-A KeenPbrTable";
        if (tc.mode == PairwiseRuleMode::ListBacked) {
          prefix += " -m set --match-set pairwise_set dst";
        }

        if (!src_addr.empty()) {
          prefix += tc.src_addr.negated ? " ! -s " : " -s ";
          prefix += src_addr;
        }
        if (!dst_addr.empty()) {
          prefix += tc.dst_addr.negated ? " ! -d " : " -d ";
          prefix += dst_addr;
        }

        prefix += proto_port_frag;

        if (tc.action == PairwiseAction::Mark) {
          lines.push_back("[0:0] " + prefix + " -j MARK --set-xmark " + format_fwmark(fwmark) +
                          "/0xffffffff" +
                          "\n");
          lines.push_back(prefix + " -j RETURN\n");
        } else if (tc.action == PairwiseAction::Drop) {
          lines.push_back(prefix + " -j DROP\n");
        } else {
          lines.push_back(prefix + " -j RETURN\n");
        }
      }
    }
  }

  return lines;
}

std::vector<std::string> extract_rule_lines(const std::string &script) {
  std::vector<std::string> lines;
  std::istringstream input(script);
  std::string line;
  while (std::getline(input, line)) {
    if (line.rfind("-A KeenPbrTable", 0) == 0) {
      lines.push_back(line + "\n");
    }
  }
  return lines;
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

std::vector<PairwiseIptablesCase> generate_pairwise_cases() {
  std::vector<PairwiseIptablesCase> cases;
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
