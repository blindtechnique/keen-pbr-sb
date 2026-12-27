#pragma once

#include "../health/routing_http_probe.hpp"
#include <arpa/inet.h>
#include <nlohmann/json.hpp>
#include <stdexcept>

namespace keen_pbr3 {

// IPC and HTTP share the same target, source and origin restrictions.
inline std::string routing_source(const std::string& target, const std::string& source) {
    unsigned char address[16]{};
    char canonical[INET6_ADDRSTRLEN]{};
    const int af = inet_pton(AF_INET, source.c_str(), address) == 1 ? AF_INET : AF_INET6;
    if (source.find('\0') != std::string::npos ||
        inet_pton(af, source.c_str(), address) != 1 ||
        !inet_ntop(af, address, canonical, sizeof(canonical)))
        throw std::invalid_argument("Invalid source_ip or incompatible probe");
    if (inet_pton(af == AF_INET ? AF_INET6 : AF_INET, target.c_str(), address) == 1)
        throw std::invalid_argument("Source and destination address families differ");
    return canonical;
}

inline RoutingProbeOptions routing_probe_options(const std::string& target,
                                                  const nlohmann::json& item) {
    if (!item.is_object()) throw std::invalid_argument("Invalid http_probe");
    for (auto it = item.begin(); it != item.end(); ++it) {
        if (!it->is_string() || (it.key() != "url" && it.key() != "family" &&
            it.key() != "path" && it.key() != "outbound"))
            throw std::invalid_argument("Invalid http_probe field");
    }
    RoutingProbeOptions options{item.value("url", ""), item.value("family", ""),
                                item.value("path", ""), item.value("outbound", "")};
    if (!valid_routing_probe_options(target, options))
        throw std::invalid_argument("Invalid http_probe options");
    return options;
}

} // namespace keen_pbr3
