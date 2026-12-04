#pragma once
#include "component_feed_index.hpp"
#include <nlohmann/json.hpp>
#include <set>
#include <stdexcept>

namespace keen_pbr3 {

// Browser selects an opaque version, never an URL, architecture or digest.
// Reject incomplete/misnamed assets rather than silently changing platform.
inline nlohmann::json nfqws_release_choices(const nlohmann::json& releases,
                                            const std::string& arch) {
    if (arch != "aarch64-3.10" && arch != "mips-3.4" && arch != "mipsel-3.4")
        throw std::runtime_error("Unsupported Entware architecture");
    auto choices = nlohmann::json::array();
    std::set<std::string> seen;
    for (const auto& r : releases) {
        const auto tag = r.value("tag_name", "");
        if (r.value("draft", true) || tag.size() < 2 || tag.size() > 64 || tag[0] != 'v' ||
            tag[1] < '0' || tag[1] > '9' ||
            tag.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.+-") != std::string::npos)
            continue;
        const auto version = tag.substr(1);
        const auto name = "nfqws2-keenetic_" + version + "_" + arch + ".ipk";
        const auto url = "https://github.com/nfqws/nfqws2-keenetic/releases/download/" + tag + "/" + name;
        for (const auto& a : r.at("assets")) {
            const auto digest = a.value("digest", nlohmann::json(nullptr));
            const auto size = a.value("size", std::uint64_t{0});
            if (a.value("name", "") != name || a.value("state", "") != "uploaded" ||
                a.value("browser_download_url", "") != url || !size || size > 16 * 1024 * 1024 ||
                !digest.is_string()) continue;
            const auto hash = digest.get<std::string>();
            if (hash.size() != 71 || hash.compare(0, 7, "sha256:") ||
                hash.find_first_not_of("0123456789abcdef", 7) != std::string::npos) continue;
            if (!seen.insert(version).second) throw std::runtime_error("Ambiguous nfqws release");
            choices.push_back({{"version", version}, {"prerelease", r.value("prerelease", false)},
                               {"filename", name}, {"url", url}, {"size", size}, {"sha256", hash.substr(7)}});
        }
        if (choices.size() == 10) break;
    }
    return choices;
}
} // namespace keen_pbr3
