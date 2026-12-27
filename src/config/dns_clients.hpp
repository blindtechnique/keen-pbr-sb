#pragma once

#include <arpa/inet.h>
#include <charconv>
#include <cstdint>
#include <optional>
#include <map>
#include <algorithm>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace keen_pbr3::dns_clients {

using Selection = std::optional<std::vector<std::string>>;

// A missing selector preserves legacy network-wide enforcement. A present
// selector must never become "all" through an empty or malformed entry.
inline int family(const std::string& ip) {
    if (ip.size() > 45 || ip.find('\0') != std::string::npos) return AF_UNSPEC;
    in_addr v4{};
    if (inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
        const auto first = ntohl(v4.s_addr) >> 24;
        return first && first != 127 && first < 224 ? AF_INET : AF_UNSPEC;
    }
    in6_addr v6{};
    return inet_pton(AF_INET6, ip.c_str(), &v6) == 1 &&
           !IN6_IS_ADDR_MULTICAST(&v6) && !IN6_IS_ADDR_LOOPBACK(&v6) &&
           !IN6_IS_ADDR_UNSPECIFIED(&v6) && !IN6_IS_ADDR_V4MAPPED(&v6)
        ? AF_INET6 : AF_UNSPEC;
}

inline bool valid(const Selection& clients) {
    if (!clients) return true;
    if (clients->empty() || clients->size() > 32) return false;
    std::set<std::string> seen;
    for (const auto& ip : *clients) {
        const auto af = family(ip);
        in6_addr data{};
        char text[INET6_ADDRSTRLEN]{};
        if (af == AF_UNSPEC || inet_pton(af, ip.c_str(), &data) != 1 ||
            !inet_ntop(af, &data, text, sizeof(text)) || !seen.insert(text).second) return false;
    }
    return true;
}

// iptables cannot match two -s options. Intersect source-only ingress pools
// with exact client addresses, never extend the original eligible subnets.
inline bool in_pool(const std::string& host, const std::string& pool) {
    const auto af = family(host);
    const auto slash = pool.find('/');
    unsigned char a[16]{}, b[16]{};
    if (af == AF_UNSPEC || inet_pton(af, host.c_str(), a) != 1 ||
        inet_pton(af, pool.substr(0, slash).c_str(), b) != 1) return false;
    const unsigned max = af == AF_INET ? 32 : 128;
    unsigned bits = max;
    if (slash != std::string::npos) {
        const auto end = pool.data() + pool.size();
        const auto result = std::from_chars(pool.data() + slash + 1, end, bits);
        if (result.ec != std::errc{} || result.ptr != end || bits > max) return false;
    }
    for (unsigned i = 0; i < bits; ++i)
        if ((a[i/8] ^ b[i/8]) & (0x80u >> (i%8))) return false;
    return true;
}

using Targets = std::map<std::string, std::string>;

// A dedicated local socket pair per (server, LAN address), separate
// from the loopback ports used by dnsmasq. Never a URL in a firewall rule.
inline constexpr std::uint16_t relay_first = 15500;
struct Relay {
    std::string address;
    std::uint16_t port{};
};
using Relays = std::map<std::string, Relay>;

inline bool valid_relays(const Selection& clients, const Relays& relays) {
    for (const auto& [host, relay] : relays) {
        if (!clients || std::find(clients->begin(), clients->end(), host) == clients->end() ||
            relay.port < relay_first || relay.port >= relay_first + 32 ||
            family(host) != family(relay.address) || family(relay.address) == AF_UNSPEC ||
            in_pool(host, relay.address)) return false;
    }
    return true;
}

inline bool external_server(const std::string& ip) {
    // A LAN resolver could reply directly to the client without the reverse
    // NAT path. Require off-LAN unicast, never loopback or a link-local target.
    if (family(ip) == AF_INET6) return in_pool(ip, "2000::/3") &&
        !in_pool(ip, "2001:db8::/32") && !in_pool(ip, "3fff::/20");
    if (family(ip) != AF_INET) return false;
    for (const auto* pool : {"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
                             "172.16.0.0/12", "192.168.0.0/16", "192.0.0.0/24",
                             "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24"})
        if (in_pool(ip, pool)) return false;
    return true;
}

inline bool valid_targets(const Selection& clients, const Targets& targets) {
    for (const auto& [host, address] : targets) {
        if (!clients || std::find(clients->begin(), clients->end(), host) == clients->end() ||
            family(host) != family(address) || !external_server(address) ||
            in_pool(host, address)) return false;
    }
    return true;
}
} // namespace keen_pbr3::dns_clients
