#pragma once

#include "../cache/cache_manager.hpp"
#include "../config/config.hpp"
#include "../routing/firewall_state.hpp"
#include "../routing/fib_lookup.hpp"
#include "../firewall/rule_counter_evidence.hpp"
#include "../health/routing_http_probe.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace keen_pbr3 {

using RoutingTestDeadline = std::chrono::steady_clock::time_point;
inline constexpr auto kRoutingTestOperationTimeout =
    std::chrono::seconds{45};
inline constexpr auto kRoutingTestResponseSendTimeout =
    std::chrono::seconds{5};
inline constexpr auto kRoutingTestClientResponseTimeout =
    std::chrono::seconds{60};
static_assert(
    kRoutingTestOperationTimeout +
        kRoutingTestResponseSendTimeout <
    kRoutingTestClientResponseTimeout,
    "routing test server deadlines must finish before the client timeout");

class RoutingTestTimeoutError final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

enum class RoutingMatchEvaluation {
    Matched,
    NotMatched,
    InsufficientContext,
};

const char* routing_match_evaluation_code(
    RoutingMatchEvaluation evaluation) noexcept;

enum class RoutingFibVerdict {
    Resolved,
    Unroutable,
    Unavailable,
    NotApplicable,
};

const char* routing_fib_verdict_code(RoutingFibVerdict verdict) noexcept;

// Read-only evidence from the kernel for the exact mark published by the
// realized firewall rule. `fwmark` is absent for ordinary unmarked routing and
// when packet context did not identify one realized rule.
struct RoutingFibResult {
    RoutingFibVerdict verdict{RoutingFibVerdict::Unavailable};
    std::optional<std::uint32_t> fwmark;
    std::optional<std::uint32_t> table;
    std::string interface;
    std::string detail;
};

// The routing test may evaluate independent resolved addresses on two worker
// threads. Injected implementations must therefore be safe for concurrent
// calls. Production entry points pass the stateless raw-netlink adapter
// explicitly; the empty default keeps pure unit tests off the host FIB.
using RoutingFibLookup = std::function<FibAnswer(const FibQuery&)>;

struct ListMatchInfo {
    std::string list_name;
    std::string via; // specific entry that triggered match: an IP, CIDR, or domain
};

struct TestRoutingEntry {
    std::string ip;
    std::optional<ListMatchInfo> list_match;
    // Membership is independent of a routing rule using the list.
    std::vector<ListMatchInfo> list_matches;
    std::string expected_outbound; // rule outbound tag, or "(default)"
    std::string actual_outbound;   // tag, "(default)", or "(unknown)" if kernel check unavailable
    bool ok;
    RoutingMatchEvaluation evaluation{RoutingMatchEvaluation::NotMatched};
    std::vector<std::string> unknown_conditions;
    RoutingFibResult fib;
    // Exact positions in the captured active rule array, not an outbound-tag
    // lookup. Default routing and inconclusive evaluations have no index.
    std::optional<std::size_t> expected_rule_index;
    std::optional<std::size_t> actual_rule_index;
    // Optional WebUI-only observation, tied to the captured realized rule.
    // These are classifier totals, not traffic counters for this IP/site.
    std::optional<FirewallClassifierEvidence> firewall_counters;
    // Family-specific leaf of the matched group, from the published mark.
    std::optional<std::string> group_member;
    std::optional<std::string> probe_reason;
    std::optional<std::string> probe_outbound;
};

struct RuleIpDiagnostic {
    std::string ip;
    bool in_lists{false};
    std::optional<ListMatchInfo> list_match;
    // true/false when checked against live firewall set, null when unavailable.
    std::optional<bool> in_ipset;
    RoutingMatchEvaluation evaluation{RoutingMatchEvaluation::NotMatched};
    std::vector<std::string> unknown_conditions;
};

struct RuleDiagnostic {
    int rule_index{0};
    RouteRule rule;
    std::string outbound;
    std::string interface_name; // "-" when unknown/not applicable
    bool target_in_lists{false};
    std::optional<ListMatchInfo> target_match;
    std::vector<RuleIpDiagnostic> ip_rows;
};

struct TestRoutingResult {
    std::string target;
    bool is_domain{false};
    std::vector<std::string> resolved_ips;
    std::vector<TestRoutingEntry> entries;
    std::vector<RuleDiagnostic> rule_diagnostics;
    bool no_matching_rule{false};
    std::optional<std::string> dns_error;
    std::vector<std::string> warnings;
    bool unapplied_draft{false};
    std::string dns_source{"literal"}; // literal/configured_resolver/system_resolver
    // The explicitly queried resolver, not an upstream behind local dnsmasq.
    std::optional<std::string> dns_server;
    std::uint32_t fwmark_mask{0};
    // Explicit one-address router observation, never part of a device lookup.
    std::optional<RoutingHttpProbe> http_probe;
    std::vector<std::string> dns_unresolved;
    std::optional<std::string> probe_list;
    std::optional<std::string> client_dns_scope;
    std::vector<std::string> client_dns_servers;
};

// Keep the CLI's read-only snapshot small. No raw config or client addresses.
nlohmann::json routing_cli_payload(const TestRoutingResult& result);

// Compute expected (config+cache) and actual (kernel ipset/nftset) routing for
// target. Daemon callers pass the backend captured with realized_rule_states;
// offline callers may omit it and retain tool autodetection.
TestRoutingResult compute_test_routing(const Config& config,
                                        const CacheManager& cache,
                                        const std::string& target,
                                        const std::vector<RuleState>* realized_rule_states = nullptr,
                                        std::optional<RoutingTestDeadline> deadline = std::nullopt,
                                        std::optional<FirewallBackend> realized_firewall_backend = std::nullopt,
                                        RoutingFibLookup fib_lookup = {},
                                        const OutboundMarkMap* realized_marks = nullptr,
                                        const std::string& source_ip = {});

#ifdef KEEN_PBR3_TESTING
// Deterministic failure seams for exception-safety regressions. Each injected
// failure is consumed once.
void inject_test_routing_worker_creation_failure(std::size_t worker_index);
void inject_test_routing_dns_socket_failure();
#endif

// Print table and return 0 if all entries match, 1 otherwise.
int run_test_routing_command(const Config& config,
                              const CacheManager& cache,
                              const std::string& target);

// Render a test-routing response obtained from the daemon control socket.
int run_test_routing_command(const nlohmann::json& response);

} // namespace keen_pbr3
