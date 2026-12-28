#include <doctest/doctest.h>
#include "firewall/iptables.hpp"
#include "config/device_dns.hpp"
#include "firewall/nftables.hpp"

namespace keen_pbr3 {
class DnsClientScopeTest {
public:
    static auto ipt(const FirewallGlobalPrefilter& filter, bool v6 = false) {
        return IptablesFirewall::build_dns_nat_script(filter, true, false, {}, v6);
    }
    static auto nft(const FirewallGlobalPrefilter& filter) {
        return NftablesFirewall::build_dns_redirect_rules_json(filter);
    }
};

TEST_CASE("DNS scope is explicit, bounded and exact") {
    using Hosts = std::vector<std::string>;
    CHECK(dns_clients::valid(std::nullopt));
    CHECK_FALSE(dns_clients::valid(Hosts{}));
    CHECK_FALSE(dns_clients::valid(Hosts(33, "192.168.10.1")));
    for (const std::string bad : {"0.0.0.0", "127.0.0.1", "ff01::1", "::", "::1",
                                  "10.0.0.1/24", "10.0.0.1 -j RETURN", "::ffff:10.0.0.1"})
        CHECK_FALSE(dns_clients::valid(Hosts{bad}));
    CHECK_FALSE(dns_clients::valid(Hosts{std::string("10.0.0.1\0bad",12)}));
    CHECK_FALSE(dns_clients::valid(Hosts{"fd00::1","fd00:0:0::1"}));
    CHECK(dns_clients::in_pool("fd00::2", "fd00::/126"));
    CHECK_FALSE(dns_clients::in_pool("fd00::4", "fd00::/126"));
    CHECK_FALSE(dns_clients::in_pool("10.0.0.1", "10.0.0.0/33"));
}

TEST_CASE("Only selected clients get DNS redirect on both firewall backends") {
    using T = DnsClientScopeTest;
    FirewallGlobalPrefilter filter;
    filter.inbound_interfaces = std::vector<std::string>{"br0"};
    CHECK(T::nft(filter).size() == 2);
    CHECK(T::ipt(filter).find("-i br0 -p udp") != std::string::npos);
    filter.dns_only_clients = std::vector<std::string>{"192.168.10.7","fd00::123"};
    const auto v4 = T::ipt(filter);
    CHECK(v4.find("-i br0 -s 192.168.10.7 -p udp") != std::string::npos);
    CHECK(v4.find("-i br0 -p") == std::string::npos);
    CHECK(v4.find("fd00") == std::string::npos);
    const auto v6 = T::ipt(filter, true);
    CHECK(v6.find("-i br0 -s fd00::123 -p tcp") != std::string::npos);
    CHECK(v6.find("192.168.") == std::string::npos);
    const auto rules = T::nft(filter);
    REQUIRE(rules.size() == 4);
    for (const auto& cmd : rules) {
        const auto& expr = cmd.at("add").at("rule").at("expr");
        const auto& match = expr[0].at("match");
        const auto& src = match.at("left").at("payload");
        CHECK(src.at("field") == "saddr");
        CHECK(match.at("right") == (src.at("protocol") == "ip" ? "192.168.10.7" : "fd00::123"));
        CHECK(expr.at(1).at("match").at("right") == "br0");
        CHECK(expr.back().contains("redirect"));
    }
    filter.dns_only_clients->pop_back();
    CHECK(T::ipt(filter,true).find("REDIRECT") == std::string::npos);
    CHECK(T::nft(filter).size() == 2);
    filter.include_source_cidrs_v4 = {"192.168.11.0/24"};
    CHECK(T::ipt(filter).find("-s 192.168.11.0/24") == std::string::npos);
    CHECK(T::ipt(filter).find("Rdr -s 192.168.10.7") == std::string::npos);
    filter.dns_only_clients->clear();
    CHECK_THROWS(T::ipt(filter));
    CHECK_THROWS(T::nft(filter));
}
TEST_CASE("Explicit servers replace only the assigned DNS redirects") {
    using T = DnsClientScopeTest;
    auto dns = nlohmann::json::parse(R"({
        "servers":[{"tag":"quad","address":"9.9.9.9:53"},
                   {"tag":"v6","address":"[2606:4700:4700::1111]:53"}],
        "client_dns_enforcement":{"enabled":true,
            "only_clients":["192.168.10.7","192.168.10.8","fd00::7"],
            "device_servers":[{"client":"192.168.10.7","server":"quad"},
                              {"client":"fd00::7","server":"v6"}]}})").get<DnsConfig>();
    auto& policy = *dns.client_dns_enforcement;
    FirewallGlobalPrefilter filter;
    filter.inbound_interfaces = std::vector<std::string>{"br0"};
    filter.dns_only_clients = policy.only_clients;
    filter.device_dns_relays = dns_clients::device_relays(dns_clients::make_policy(dns),
        {{"192.168.10.1",24},{"fd00::1",64}});
    const auto v4 = T::ipt(filter);
    CHECK(v4.find("-s 192.168.10.7 -p udp --dport 53 -j DNAT --to-destination 192.168.10.1:15500") != std::string::npos);
    CHECK(v4.find("-s 192.168.10.7 -p tcp --dport 53 -j DNAT --to-destination 192.168.10.1:15500") != std::string::npos);
    CHECK(v4.find("9.9.9.9") == std::string::npos);
    CHECK(v4.find("-s 192.168.10.8 -p udp --dport 53 -j REDIRECT") != std::string::npos);
    CHECK(v4.find("-i br0 -p") == std::string::npos);
    CHECK(T::ipt(filter,true).find("--to-destination [fd00::1]:15501") != std::string::npos);
    auto rules = T::nft(filter);
    REQUIRE(rules.size() == 6);
    for (const auto& cmd : rules) {
        const auto& expr = cmd.at("add").at("rule").at("expr");
        const auto host = expr.front().at("match").at("right").get<std::string>();
        if (host == "192.168.10.8") {
            CHECK(expr.back().contains("redirect"));
        } else {
            CHECK(expr.back().at("dnat").at("addr") == filter.device_dns_relays.at(host).address);
            CHECK(expr.back().at("dnat").at("port") == filter.device_dns_relays.at(host).port);
            CHECK(expr.back().at("dnat").at("family") == (host == "fd00::7" ? "ip6" : "ip"));
        }
    }
    filter.device_dns_relays.at("192.168.10.7").address = "9.9.9.9 -j RETURN";
    CHECK_THROWS(T::ipt(filter));
    CHECK_THROWS(T::nft(filter));
    auto& server = dns.servers->at(0);
    for (const auto* address : {"::1", "127.0.0.1", "10.0.0.1", "1.1.1.1:5353",
                                "169.254.169.254", "2606:4700:4700::1111"}) {
        server.address = address;
        CHECK_THROWS(dns_clients::make_policy(dns));
    }
    server.address = "9.9.9.9";
    server.detour = "vpn";
    CHECK_THROWS(dns_clients::make_policy(dns));
    server.detour.reset();
    server.type = api::DnsServerType::DOH;
    CHECK_THROWS(dns_clients::make_policy(dns));
    server.type = api::DnsServerType::STATIC;
    policy.device_servers->push_back(policy.device_servers->at(0));
    CHECK_THROWS(dns_clients::make_policy(dns));
    policy.device_servers->pop_back();
    policy.device_servers->at(0).client = "192.168.10.99";
    CHECK_THROWS(dns_clients::make_policy(dns));
    policy.only_clients.reset();
    CHECK_THROWS(dns_clients::make_policy(dns));
}

TEST_CASE("DoH assignments use isolated local sockets and do not point at public port 53") {
    const auto dns = nlohmann::json::parse(R"({
        "servers":[{"tag":"secure","type":"doh","address":"https://example.test/dns-query","ips":["9.9.9.9"]}],
        "client_dns_enforcement":{"enabled":true,
            "only_clients":["192.168.10.7","192.168.10.8","fd00::7","192.168.10.9"],
            "device_servers":[{"client":"192.168.10.7","server":"secure"},
                              {"client":"192.168.10.8","server":"secure"},
                              {"client":"fd00::7","server":"secure"}]}})").get<DnsConfig>();
    const auto policy = dns_clients::make_policy(dns);
    REQUIRE(policy.plain.empty());
    CHECK_THROWS(dns_clients::device_relays(policy, {}));
    CHECK_THROWS(dns_clients::local_address({{"192.168.10.1",24},{"192.168.10.2",24}}, "192.168.10.7"));
    FirewallGlobalPrefilter filter;
    filter.inbound_interfaces = std::vector<std::string>{"br0"};
    filter.dns_only_clients = dns.client_dns_enforcement->only_clients;
    filter.device_dns_relays = dns_clients::device_relays(policy, {{"192.168.10.1",24},{"fd00::1",64}});
    using T = DnsClientScopeTest;
    const auto rules = T::ipt(filter);
    CHECK(rules.find("-s 192.168.10.7 -p udp --dport 53 -j DNAT --to-destination 192.168.10.1:15500") != std::string::npos);
    CHECK(rules.find("-s 192.168.10.8 -p tcp --dport 53 -j DNAT --to-destination 192.168.10.1:15500") != std::string::npos);
    CHECK(rules.find("-s 192.168.10.9 -p tcp --dport 53 -j REDIRECT") != std::string::npos);
    CHECK(T::ipt(filter,true).find("--to-destination [fd00::1]:15501") != std::string::npos);
    const auto nft = T::nft(filter);
    REQUIRE(nft.size() == 8);
    for (const auto& cmd : nft) {
        const auto& expr = cmd.at("add").at("rule").at("expr");
        const auto host = expr.front().at("match").at("right").get<std::string>();
        if (host == "192.168.10.9") CHECK(expr.back().contains("redirect"));
        else CHECK(expr.back().at("dnat").at("port") == filter.device_dns_relays.at(host).port);
    }
    filter.device_dns_relays.at("fd00::7").port = 53;
    CHECK_THROWS(T::nft(filter));
    CHECK_THROWS(T::ipt(filter,true));
}
} // namespace keen_pbr3
