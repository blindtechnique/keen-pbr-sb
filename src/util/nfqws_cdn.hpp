#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>

namespace keen_pbr3 {

// The reporter runs unprivileged. Treat everything in its directory as input,
// never as a command, a path, or permission to change persistent policy.
nlohmann::json parse_cdn_report(const std::string& text, const std::string& generation,
                                std::int64_t now);
// Optional read-only companion to the same snapshot. Not a source of trial targets.
nlohmann::json parse_video_history(const std::string& text, const std::string& generation,
                                   std::int64_t published);
std::string cdn_command(const nlohmann::json& report, const nlohmann::json& request,
                        std::int64_t uptime_ms);
bool publish_cdn_command(const std::string& command, std::int64_t acknowledged,
                         const std::string& path = "/var/run/keen-pbr-cdn-control");
std::int64_t cdn_uptime_ms() noexcept;

} // namespace keen_pbr3
