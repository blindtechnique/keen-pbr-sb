#pragma once

#include "../config/config.hpp"
#include "differential_probe.hpp"
#include <cstdint>
#include <functional>
#include <istream>
#include <optional>
#include <string>
#include <vector>

namespace keen_pbr3 {

using IpObservation = api::TunnelProbeIpObservation;
struct IpProbeTarget {
    std::string host;
    std::string address;
};

// No DNS fallback. Match a recent TLS failure to exactly one original
// conntrack tuple. Only client-originated TCP/443 is supported.
std::optional<IpProbeTarget> observed_https_target(
    const std::vector<std::string>& lines, std::istream& flows, std::uint64_t now_ms);
// Only validated parse_video_history rows, not client requests or DNS answers.
std::vector<IpProbeTarget> observed_video_targets(
    const nlohmann::json& rows, std::uint64_t now_ms);
bool public_probe_ip(const std::string& ip);
bool local_probe_endpoint(const Config& config, const std::string& ip);
bool independently_confirmed_ip(const std::string& ip, std::uint64_t now_ms);
bool confirmed_in_ip_records(const std::string& data, const std::string& ip, std::uint64_t now_ms);

class IpObservations {
public:
    void reset() { rows_.clear(); }
    void expire(std::uint64_t now);
    void observe(const IpProbeTarget& target, const std::string& outbound, std::uint64_t now);
    IpObservation* next(std::uint64_t now, const std::function<bool(const IpObservation&)>& eligible);
    const auto& rows() const { return rows_; }
    // True means ready for an independent lookup, never permission to append.
    static bool record(IpObservation& item, const DifferentialProbeReport& report,
                       bool observe_only, std::uint64_t now);
private:
    std::vector<IpObservation> rows_;
};

} // namespace keen_pbr3
