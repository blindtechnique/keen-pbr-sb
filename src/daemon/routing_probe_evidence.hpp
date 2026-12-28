#pragma once

#include "../cmd/test_routing.hpp"
#include "../health/tunnel_probe_report.hpp"
#include <algorithm>
#include <arpa/inet.h>

namespace keen_pbr3 {

// Only join a recorded write to an exact hit from this active list/file.
// A configured list may combine a file, inline entries and other sources.
inline void attach_probe_evidence(TestRoutingResult& result, const Config& config) {
    result.probe_list.reset();
    for (auto& entry : result.entries) {
        entry.probe_reason.reset();
        entry.probe_outbound.reset();
    }
    if (!config.tunnel_probe || !config.tunnel_probe->list || !config.lists) return;
    const auto& id = *config.tunnel_probe->list;
    const auto list = config.lists->find(id);
    if (id.empty() || list == config.lists->end() || !list->second.file) return;
    std::optional<std::vector<ProbeAddition>> additions;
    for (auto& entry : result.entries) {
        const auto match = std::find_if(entry.list_matches.begin(), entry.list_matches.end(),
            [&](const ListMatchInfo& item) { return item.list_name == id; });
        if (match == entry.list_matches.end()) continue;
        result.probe_list = id;
        entry.probe_reason = "membership";
        if (!additions) additions = recent_probe_additions(id, *list->second.file);
        const auto event = std::find_if(additions->begin(), additions->end(),
            [&](const ProbeAddition& addition) { return addition.host == match->via; });
        if (event == additions->end()) continue;
        unsigned char address[16];
        const bool literal = ::inet_pton(AF_INET, event->host.c_str(), address) == 1 ||
                             ::inet_pton(AF_INET6, event->host.c_str(), address) == 1;
        entry.probe_reason = literal ? "ip_registry" :
                             event->registry_required ? "registry" : "connectivity";
        entry.probe_outbound = event->outbound;
    }
}

} // namespace keen_pbr3
