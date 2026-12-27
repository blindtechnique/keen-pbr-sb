#pragma once

#include "../lists/domain_index.hpp"
#include "../netfilter/set_writer.hpp"
#include "dns_wire.hpp"

#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace keen_pbr3 {

// One immutable index shared by all assigned clients, built from precisely
// the same stream as dnsmasq. The reserved first id selects the managed
// resolver for explicit DNS rules; it never creates a firewall set.
struct DeviceDnsPolicy {
    struct Target {
        std::string v4, v6;
        uint32_t minimum_ttl{};
    };
    using Id = DomainIndex::ListId;
    static constexpr Id managed = 0;
    DomainIndex index;
    std::vector<Target> targets;
    bool suppress_aaaa{};
    std::string router_ip{"127.0.0.1"};
    uint16_t router_port{53};

    bool use_router(std::string_view name) const {
        std::vector<Id> ids;
        index.lookup(name, ids);
        return !ids.empty() && ids.front() == managed;
    }

    // Called only for a complete, validated answer. Views in adds refer to
    // the immutable targets, never to a cache or the caller's DNS buffer.
    bool collect(const dns_wire::ParsedResponse& answer, std::vector<nfnl::SetAdd>& adds) const {
        std::vector<Id> ids, aliases;
        index.lookup(answer.qname, ids);
        for (const auto& alias : answer.cname_chain) {
            index.lookup(alias, aliases);
            ids.insert(ids.end(), aliases.begin(), aliases.end());
        }
        std::sort(ids.begin(), ids.end());
        ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
        for (const Id id : ids) {
            if (id == managed) continue;
            if (id >= targets.size()) return false;
            const auto& target = targets[id];
            const auto first = adds.size();
            for (const auto& rr : answer.addresses) {
                const auto& name = rr.family == 4 ? target.v4 : target.v6;
                if (name.empty() || !dns_wire::is_learnable_address(rr.family, rr.addr.data())) continue;
                // Match intercept: timeout-less sets require permanent entries.
                const auto ttl = target.minimum_ttl == 0 ? 0u :
                    std::min(86400u, std::max(target.minimum_ttl, rr.ttl));
                const auto existing = std::find_if(adds.begin() + first, adds.end(),
                    [&](const auto& a) { return a.family == rr.family && a.addr == rr.addr; });
                if (existing != adds.end()) {
                    existing->timeout_s = std::max(existing->timeout_s, ttl);
                    continue;
                }
                if (adds.size() >= 512) return false;
                adds.push_back({name, rr.family, rr.addr, ttl, target.minimum_ttl == 0});
            }
        }
        return true;
    }
};

struct DeviceDnsPolicyBuilder {
    DomainIndex::Builder index;
    DeviceDnsPolicy policy;
    DeviceDnsPolicyBuilder() {
        index.add_list(""); // reserved managed id; real lists have non-empty names
        policy.targets.emplace_back();
    }
    DeviceDnsPolicy::Id route(const std::string& list, DeviceDnsPolicy::Target target) {
        const auto id = index.add_list(list);
        if (policy.targets.size() <= id) policy.targets.resize(id + 1);
        policy.targets[id] = std::move(target);
        return id;
    }
    void pin(std::string_view name) { index.add_domain(DeviceDnsPolicy::managed, name); }
    std::shared_ptr<const DeviceDnsPolicy> finish() && {
        policy.index = std::move(index).build();
        return std::make_shared<const DeviceDnsPolicy>(std::move(policy));
    }
};
} // namespace keen_pbr3
