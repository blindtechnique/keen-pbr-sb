#pragma once

#include "../util/nfqws_config.hpp"
#include "../util/nfqws_edit_state.hpp"
#include "../util/nfqws_validator.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <set>
#include <nlohmann/json.hpp>

namespace keen_pbr3::nfqws_catalog {
namespace fs = std::filesystem;

inline bool generated_default_strategy(const std::string& name) {
    return name.rfind("default (", 0) == 0;
}

inline bool natural_less(const std::string& lhs, const std::string& rhs) {
    std::size_t left = 0;
    std::size_t right = 0;
    while (left < lhs.size() && right < rhs.size()) {
        const auto lch = static_cast<unsigned char>(lhs[left]);
        const auto rch = static_cast<unsigned char>(rhs[right]);
        if (std::isdigit(lch) && std::isdigit(rch)) {
            std::size_t lend = left;
            std::size_t rend = right;
            while (lend < lhs.size() && std::isdigit(static_cast<unsigned char>(lhs[lend]))) ++lend;
            while (rend < rhs.size() && std::isdigit(static_cast<unsigned char>(rhs[rend]))) ++rend;
            auto lsignificant = left;
            auto rsignificant = right;
            while (lsignificant + 1 < lend && lhs[lsignificant] == '0') ++lsignificant;
            while (rsignificant + 1 < rend && rhs[rsignificant] == '0') ++rsignificant;
            const auto ldigits = lend - lsignificant;
            const auto rdigits = rend - rsignificant;
            if (ldigits != rdigits) return ldigits < rdigits;
            const auto numeric_compare = lhs.compare(lsignificant, ldigits, rhs, rsignificant, rdigits);
            if (numeric_compare != 0) return numeric_compare < 0;
            left = lend;
            right = rend;
            continue;
        }
        const auto lower_left = static_cast<unsigned char>(std::tolower(lch));
        const auto lower_right = static_cast<unsigned char>(std::tolower(rch));
        if (lower_left != lower_right) return lower_left < lower_right;
        ++left;
        ++right;
    }
    return lhs.size() < rhs.size();
}

inline void append_files(nlohmann::json& files, const fs::path& directory,
                  const std::string& category, const std::string& suffix,
                  bool removable) {
    std::error_code ec;
    if (!fs::is_directory(directory, ec)) return;
    for (const auto& entry : fs::directory_iterator(directory, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        const auto name = entry.path().filename().string();
        if (name.size() < suffix.size() || name.substr(name.size() - suffix.size()) != suffix) continue;
        if (category == "log" && name.rfind("nfqws", 0) != 0) continue;
        files.push_back({{"name", name}, {"category", category},
                         {"removable", removable}, {"size", entry.file_size(ec)}});
    }
}

inline std::set<std::string> deleted_strategies(const fs::path& user) {
    std::set<std::string> result;
    std::error_code ec;
    const auto directory = user / ".deleted";
    if (!fs::is_directory(directory, ec)) return result;
    for (const auto& entry : fs::directory_iterator(directory, ec))
        if (entry.is_regular_file(ec)) result.insert(entry.path().filename().string());
    return result;
}

template<class Read, class Valid>
nlohmann::json list_strategies(const std::vector<std::string>& wan_interfaces,
                               const fs::path& builtin, const fs::path& user,
                               Read read_file, Valid valid_name) {
    nlohmann::json result = nlohmann::json::array();
    const auto deleted = deleted_strategies(user);
    std::set<std::string> names;
    std::error_code ec;
    if (fs::is_directory(builtin, ec)) {
        for (const auto& entry : fs::directory_iterator(builtin, ec)) {
            if (!entry.is_directory(ec)) continue;
            const auto name = entry.path().filename().string();
            const auto config = entry.path() / "nfqws2.conf";
            if (!valid_name(name, true) || deleted.count(name) || !fs::is_regular_file(config, ec)) continue;
            const auto override_path = user / (name + ".conf");
            const bool overridden = fs::is_regular_file(override_path, ec);
            const auto packaged_content = read_file(config);
            const auto content =
                overridden ? read_file(override_path) : packaged_content;
            // Applying a built-in creates an override that may differ only by
            // the generated WAN list or our owned telemetry arguments. Keep
            // that exact semantic copy canonical, but never let a copied
            // marker hide a real user edit as an approved profile.
            bool canonical = true;
            if (overridden) {
                const auto expected = nfqws_config_with_isp_interfaces(packaged_content, wan_interfaces);
                canonical = nfqws_config_matches_packaged_strategy(
                    nfqws_config_without_version_metadata(content),
                    nfqws_config_without_version_metadata(packaged_content),
                    nfqws_config_without_version_metadata(expected));
            }
            result.push_back({{"name", name}, {"builtin", true}, {"overridden", overridden},
                              {"canonical", canonical}, {"content", content}});
            names.insert(name);
        }
    }
    if (fs::is_directory(user, ec)) {
        for (const auto& entry : fs::directory_iterator(user, ec)) {
            if (!entry.is_regular_file(ec) || entry.path().extension() != ".conf") continue;
            const auto name = entry.path().stem().string();
            if (!valid_name(name, true) || names.count(name) || deleted.count(name)) continue;
            const auto content = read_file(entry.path());
            const bool snapshot = nfqws_edits::snapshot(name, content);
            result.push_back({{"name", name}, {"builtin", false}, {"overridden", false},
                              {"canonical", false}, {"rollback_snapshot", snapshot},
                              {"content", content}});
        }
    }
    std::sort(result.begin(), result.end(), [](const auto& lhs, const auto& rhs) {
        return natural_less(lhs.at("name").template get_ref<const std::string&>(),
                            rhs.at("name").template get_ref<const std::string&>());
    });
    return result;
}

inline std::string active_strategy_name(const std::string& active,
                                 const nlohmann::json& strategies,
                                 const std::vector<std::string>& wan_interfaces) {
    std::string fallback;
    for (const auto& strategy : strategies) {
        const auto& name = strategy.at("name").get_ref<const std::string&>();
        const auto& saved = strategy.at("content").get_ref<const std::string&>();
        // Match against the same directory and WAN snapshot used for display.
        const bool automatic = generated_default_strategy(name) ||
            (strategy.value("builtin", false) && !strategy.value("overridden", false));
        if (!nfqws_config_matches_packaged_strategy(
                active, saved, automatic
                    ? nfqws_config_with_isp_interfaces(saved, wan_interfaces) : saved)) continue;

        // Keep the normal display order for ties. Only an unmodified automatic
        // copy is a fallback; a user can also name or edit a before-edit-* file.
        if (!nfqws_edits::snapshot(name, saved)) return name;
        if (fallback.empty()) fallback = name;
    }
    return fallback;
}
} // namespace keen_pbr3::nfqws_catalog
