#pragma once

#include "../config/device_dns.hpp"
#include "doh_plan.hpp"
#include <iterator>

namespace keen_pbr3 {

inline void append_device_dns(std::vector<DnsBalancerGroup>& groups,
                              const DohPlan& doh_plan,
                              const dns_clients::DevicePolicy& devices,
                              const dns_clients::Relays& relays) {
    static_assert(kDnsProxyFirstPort + kDnsProxyPortCount <= dns_clients::relay_first);
    // Never share these sockets with dnsmasq: the LAN source identifies
    // the policy, while dnsmasq requests always arrive over loopback.
    for (const auto& [client, relay] : relays) {
        const auto plain = devices.plain.find(client);
        DnsBalancerGroup next;
        if (plain != devices.plain.end()) {
            next.upstreams.push_back(DnsBalancerUpstream::plain(plain->second));
        } else {
            const auto slot = doh_plan.ports.at(devices.doh.at(client)) - kDnsProxyFirstPort;
            next = doh_plan.groups.at(slot);
        }
        auto group = std::find_if(groups.begin(), groups.end(),
            [&](const auto& row) { return row.port == relay.port; });
        if (group == groups.end()) {
            if (groups.size() >= kDnsBalancerMaxGroups)
                throw DnsError("Too many DNS proxy groups", "config.dns.proxy_limit");
            next.port = relay.port;
            next.lan_address = relay.address;
            groups.push_back(std::move(next));
            group = std::prev(groups.end());
        } else if (group->lan_address != relay.address || group->upstreams != next.upstreams) {
            throw DnsError("Conflicting device DNS assignments", "config.dns.device_server");
        }
        group->clients.push_back(client);
    }
}
} // namespace keen_pbr3
