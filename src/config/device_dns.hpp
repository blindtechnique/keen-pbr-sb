#pragma once

#include "config.hpp"
#include "dns_clients.hpp"
#include "../dns/dns_server.hpp"
#include <algorithm>
#include <map>
#include <ifaddrs.h>
#include <memory>
#include <net/if.h>
#include <stdexcept>

namespace keen_pbr3::dns_clients {

// Plain addresses and encrypted upstreams must never share a fallback.
struct DevicePolicy {
    Targets plain;
    std::map<std::string, std::string> doh; // client -> tag
};

inline DevicePolicy make_policy(const DnsConfig& dns) {
    DevicePolicy result;
    if (!dns.client_dns_enforcement) return result;
    const auto& policy = *dns.client_dns_enforcement;
    if (!policy.device_servers || policy.device_servers->empty()) return result;
    if (!policy.only_clients || !valid(policy.only_clients) || !dns.servers ||
        policy.device_servers->size() > 32)
        throw std::invalid_argument("Select the clients before assigning DNS servers");
    std::set<std::string> seen;
    for (const auto& mapping : *policy.device_servers) {
        const auto server = std::find_if(dns.servers->begin(), dns.servers->end(),
            [&](const auto& row) { return row.tag == mapping.server; });
        if (server == dns.servers->end() || mapping.server.empty() || !server->address ||
            !seen.insert(mapping.client).second ||
            std::find(policy.only_clients->begin(), policy.only_clients->end(), mapping.client)
                == policy.only_clients->end())
            throw std::invalid_argument("Choose one configured DNS server per selected address");
        const auto type = server->type.value_or(api::DnsServerType::STATIC);
        if (type == api::DnsServerType::DOH) {
            // URL, pins, bootstrap and detour validation belongs to make_doh_plan.
            if (server->address->compare(0, 8, "https://") != 0)
                throw std::invalid_argument("An HTTPS endpoint is required");
            result.doh.emplace(mapping.client, mapping.server);
            continue;
        }
        if (type != api::DnsServerType::STATIC || !server->detour.value_or("").empty())
            throw std::invalid_argument("Choose DoH or static DNS without a detour");
        const auto parsed = parse_dns_address_str(*server->address);
        if (parsed.port != 53) throw std::invalid_argument("Use port 53 for plain DNS");
        result.plain.emplace(mapping.client, parsed.ip);
    }
    if (!valid_targets(policy.only_clients, result.plain))
        throw std::invalid_argument("Choose an external static DNS server of the same family");
    if (!policy.enabled.value_or(false)) result = {};
    return result;
}

struct LocalPrefix {
    std::string address;
    unsigned bits;
};

// Select only a directly connected subnet. Never bind to ANY or guess a
// default gateway; two equally specific LANs are ambiguous.
inline std::string local_address(const std::vector<LocalPrefix>& interfaces, const std::string& client) {
    std::set<std::string> addresses;
    unsigned longest = 0;
    for (const auto& entry : interfaces) {
        if (!entry.bits || entry.bits < longest || family(entry.address) != family(client) ||
            in_pool(entry.address, "fe80::/10") || in_pool(entry.address, "169.254.0.0/16") ||
            !in_pool(client, entry.address + "/" + std::to_string(entry.bits))) continue;
        if (in_pool(client, entry.address))
            throw std::invalid_argument("Cannot assign device DNS to the router itself");
        if (entry.bits > longest) addresses.clear();
        longest = entry.bits;
        addresses.insert(entry.address);
    }
    if (addresses.size() != 1)
        throw std::invalid_argument("No unique directly connected address for device DNS");
    return *addresses.begin();
}

inline std::vector<LocalPrefix> local_prefixes() {
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0) throw std::runtime_error("Cannot enumerate device DNS addresses");
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> guard(list, freeifaddrs);
    std::vector<LocalPrefix> result;
    for (auto* i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || !i->ifa_netmask || !(i->ifa_flags & IFF_UP) ||
            (i->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT))) continue;
        const auto af = i->ifa_addr->sa_family;
        if ((af != AF_INET && af != AF_INET6) || af != i->ifa_netmask->sa_family) continue;
        const auto bytes = [af](sockaddr* sa) -> const unsigned char* {
            if (af == AF_INET) return reinterpret_cast<const unsigned char*>(
                &reinterpret_cast<sockaddr_in*>(sa)->sin_addr);
            return reinterpret_cast<sockaddr_in6*>(sa)->sin6_addr.s6_addr;
        };
        char buf[INET6_ADDRSTRLEN]{};
        if (!inet_ntop(af, bytes(i->ifa_addr), buf, sizeof(buf))) continue;
        const auto* mask = bytes(i->ifa_netmask);
        const auto width = af == AF_INET ? 32u : 128u;
        unsigned bits = 0;
        while (bits < width && (mask[bits/8] & (0x80u >> (bits%8)))) ++bits;
        if (bits && bits < width) result.push_back({buf, bits});
    }
    return result;
}

inline Relays device_relays(const DevicePolicy& policy, const std::vector<LocalPrefix>& prefixes) {
    Relays result;
    std::map<std::pair<std::string,std::string>, std::uint16_t> ports;
    const auto assign = [&](const std::string& client, const std::string& key) {
        const auto address = local_address(prefixes, client);
        const auto port = ports.emplace(std::make_pair(key, address),
            static_cast<std::uint16_t>(relay_first + ports.size())).first->second;
        result.emplace(client, Relay{address, port});
    };
    for (const auto& [client, tag] : policy.doh) assign(client, "doh:" + tag);
    for (const auto& [client, ip] : policy.plain) assign(client, "plain:" + ip);
    return result;
}

inline Relays device_relays(const DevicePolicy& policy) {
    return policy.doh.empty() && policy.plain.empty() ? Relays{} : device_relays(policy, local_prefixes());
}
} // namespace keen_pbr3::dns_clients
