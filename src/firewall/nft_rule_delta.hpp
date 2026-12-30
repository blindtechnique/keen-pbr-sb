#pragma once

#include <nlohmann/json.hpp>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace keen_pbr3::nft_delta {

// Only the anonymous counter values vary without changing a rule's meaning.
// Compare the whole remaining rule (including placement of the counter).
inline bool same_rule(nlohmann::json observed, const nlohmann::json& expected) {
    observed.erase("handle");
    for (auto& statement : observed.at("expr")) {
        const auto counter = statement.find("counter");
        if (counter == statement.end() || !counter->is_object()) continue;
        if (counter->size() == 2 && counter->contains("packets") &&
            counter->contains("bytes") && counter->at("packets").is_number_unsigned() &&
            counter->at("bytes").is_number_unsigned()) *counter = nullptr;
    }
    return observed == expected;
}

// Restrict the optimization to an existing base chain of exactly the same
// shape. Equal positions survive with their counters; replacements retain
// their position in the SAME transaction as changes to other chains. No
// cached handles or second write after failure. The original complete plan
// remains untouched until every position has been accounted for.
inline bool reduce_chain(const nlohmann::json& snapshot, nlohmann::json& batch,
                         const nlohmann::json& definition) {
    using Json = nlohmann::json;
    if (!snapshot.is_array()) return false;
    const auto& id = definition.at("name");
    bool found = false;
    std::set<std::uint64_t> handles;
    std::vector<const Json*> rules;
    for (const auto& item : snapshot) {
        if (item.contains("chain")) {
            auto chain = item.at("chain");
            if (!chain.contains("name") || chain.at("name") != id) continue;
            chain.erase("handle");
            if (found || chain != definition) return false;
            found = true;
        } else if (item.contains("rule")) {
            const auto& rule = item.at("rule");
            if (!rule.contains("chain")) return false;
            if (rule.at("chain") != id) continue;
            if (!rule.contains("family") || rule.at("family") != definition.at("family") ||
                !rule.contains("table") || rule.at("table") != definition.at("table") ||
                !rule.contains("expr") || !rule.at("expr").is_array() ||
                !rule.contains("handle") || !rule.at("handle").is_number_unsigned()) return false;
            const auto handle = rule.at("handle").get<std::uint64_t>();
            if (!handle || !handles.insert(handle).second) return false;
            rules.push_back(&rule);
        }
    }
    if (!found || rules.empty()) return false;
    std::size_t next = 0, same = 0;
    bool added = false, removed = false;
    // 0 = pass through; positive = replace; negative = omit.
    std::vector<std::int64_t> action(batch.size());
    for (std::size_t i = 0; i < batch.size(); ++i) {
        const auto& cmd = batch[i];
        if (!cmd.contains("add") && !cmd.contains("delete")) continue;
        const bool add = cmd.contains("add");
        const auto& arg = cmd.at(add ? "add" : "delete");
        if (arg.contains("chain") && arg.at("chain").at("name") == id) {
            if (add) {
                if (added || arg.at("chain") != definition) return false;
                added = true;
            } else {
                if (removed) return false;
                removed = true;
            }
            action[i] = -1;
        } else if (arg.contains("rule") && arg.at("rule").at("chain") == id) {
            if (!add || next == rules.size()) return false;
            const auto& old = *rules[next++];
            if (same_rule(old, arg.at("rule"))) {
                ++same;
                action[i] = -1;
            } else {
                action[i] = static_cast<std::int64_t>(next);
            }
        }
    }
    if (!added || !removed || next != rules.size() || !same) return false;
    auto reduced = Json::array();
    for (std::size_t i = 0; i < batch.size(); ++i) {
        if (action[i] == 0) reduced.push_back(std::move(batch[i]));
        if (action[i] > 0) {
            auto& target = batch[i]["add"]["rule"];
            target["handle"] = rules[static_cast<std::size_t>(action[i] - 1)]->at("handle");
            reduced.push_back({{"replace", {{"rule", std::move(target)}}}});
        }
    }
    batch.swap(reduced);
    return true;
}

} // namespace keen_pbr3::nft_delta
