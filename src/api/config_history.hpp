#pragma once

#include <array>
#include <ctime>
#include <map>
#include <mutex>
#include <string>
#include <nlohmann/json.hpp>

namespace keen_pbr3 {

// No config snapshots, user-defined keys or values in the ring.
class ConfigHistory {
public:
    struct Delta {
        unsigned added{}, removed{}, modified{};
        bool any() const { return added || removed || modified; }
    };
    using Details = std::array<Delta, 7>;

private:
    struct Entry {
        std::time_t at;
        unsigned sections;
        Details details;
    };
    static constexpr std::array<const char*, 7> names{
        "route", "dns", "lists", "daemon", "outbounds", "transports", "other"};
    std::array<Entry, 32> entries_{};
    std::size_t next_{0};
    mutable std::mutex mutex_;

    static unsigned section(const std::string& key) {
        for (std::size_t i = 0; i < names.size(); ++i)
            if (key == names[i]) return 1u << i;
        return other;
    }

    // Compare by stable identity, never retain a name, token or setting.
    // A pure reorder still appears as a changed section (rule order matters).
    static Delta compare_items(const nlohmann::json& old, const nlohmann::json& now,
                               const char* field) {
        using Index = std::map<std::string, const nlohmann::json*>;
        const auto index = [&](const nlohmann::json& items, Index& out) {
            if (items.is_null()) return true;
            if (field && items.is_array()) {
                for (const auto& item : items) {
                    if (!item.contains(field) || !item.at(field).is_string()) return false;
                    const auto& id = item.at(field).get_ref<const std::string&>();
                    if (id.empty() || !out.emplace(id, &item).second) return false;
                }
                return true;
            }
            if (field || !items.is_object()) return false;
            for (auto it = items.begin(); it != items.end(); ++it) out.emplace(it.key(), &*it);
            return true;
        };
        Index a, b;
        if (!index(old, a) || !index(now, b)) return {};
        Delta delta;
        for (const auto& [id, value] : a) {
            const auto found = b.find(id);
            if (found == b.end()) ++delta.removed;
            else if (*value != *found->second) ++delta.modified;
        }
        delta.added = static_cast<unsigned>(b.size() - (a.size() - delta.removed));
        return delta;
    }

public:
    static constexpr unsigned route = 1u;
    static constexpr unsigned transports = 1u << 5;
    static constexpr unsigned other = 1u << 6;

    // Avoid re-parsing large configs on memory-constrained devices. An unknown
    // change is preferable to delaying a save or leaking a user-defined name.
    static unsigned changes(const std::string& before, const std::string& after,
                            Details* details = nullptr) noexcept {
        if (details) *details = {};
        if (before == after) return 0;
        if (before.size() > 131072 || after.size() > 131072) return other;
        try {
            const auto old = nlohmann::json::parse(before);
            const auto now = nlohmann::json::parse(after);
            if (!old.is_object() || !now.is_object()) return other;
            unsigned result = 0;
            for (auto it = old.begin(); it != old.end(); ++it) {
                const auto current = now.find(it.key());
                if (current == now.end() || *current != *it) result |= section(it.key());
            }
            for (auto it = now.begin(); it != now.end(); ++it)
                if (!old.contains(it.key())) result |= section(it.key());
            if (details && result) {
                const nlohmann::json empty;
                const auto items = [&](const auto& doc, std::size_t i) -> const nlohmann::json& {
                    if (!doc.contains(names[i])) return empty;
                    const auto& section = doc.at(names[i]);
                    if (i != 0) return section;
                    return section.contains("rules") ? section.at("rules") : empty;
                };
                Details counts{};
                for (auto i : {0u, 2u, 4u}) {
                    if (result & (1u << i))
                        counts[i] = compare_items(items(old, i), items(now, i),
                                                  i == 0 ? "id" : i == 4 ? "tag" : nullptr);
                }
                *details = counts;
            }
            return result;
        } catch (...) {
            return other;
        }
    }

    void record(unsigned sections) noexcept { record(sections, Details{}); }
    void record(unsigned sections, const Details& details) noexcept {
        if (!sections) return;
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            entries_[next_] = {std::time(nullptr), sections, details};
            next_ = (next_ + 1) % entries_.size();
        } catch (...) {
            // Diagnostics must never turn a completed transaction into a failure.
        }
    }

    bool restore(const nlohmann::json& rows) {
        if (!rows.is_array() || rows.size() > entries_.size()) return false;
        std::array<Entry, 32> copy{};
        std::size_t next = 0;
        for (auto it = rows.rbegin(); it != rows.rend(); ++it) {
            const auto& keys = it->at("sections");
            if (!keys.is_array() || keys.empty() || keys.size() > names.size() ||
                !it->at("at").is_number_integer()) return false;
            auto& e = copy[next++];
            e.at = it->at("at").get<std::time_t>();
            if (e.at <= 0) return false;
            for (const auto& key : keys) {
                const auto name = key.get<std::string>();
                const auto bit = section(name);
                if (bit == other && name != "other") return false;
                e.sections |= bit;
            }
            if (it->contains("details")) {
                const auto& details = it->at("details");
                if (!details.is_array() || details.size() > names.size()) return false;
                for (const auto& item : details) {
                    const auto name = item.at("section").get<std::string>();
                    const auto bit = section(name);
                    if (!(bit & e.sections) || !(bit & (route | 4u | 16u))) return false;
                    const auto count = [&](const char* key) {
                        const auto& n = item.at(key);
                        if (!n.is_number_integer() || n < 0 || n > 131072)
                            throw std::invalid_argument("invalid history count");
                        return n.get<unsigned>();
                    };
                    auto& delta = e.details[bit == route ? 0 : bit == 4u ? 2 : 4];
                    if (delta.any()) return false;
                    delta = {count("added"), count("removed"), count("modified")};
                }
            }
        }
        std::lock_guard lock(mutex_);
        entries_ = copy;
        next_ = next % entries_.size();
        return true;
    }

    nlohmann::json snapshot() const {
        std::array<Entry, 32> copy;
        std::size_t next;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            copy = entries_;
            next = next_;
        }
        auto result = nlohmann::json::array();
        for (std::size_t i = 1; i <= copy.size(); ++i) {
            const auto& entry = copy[(next + copy.size() - i) % copy.size()];
            if (!entry.sections) break;
            auto keys = nlohmann::json::array();
            for (std::size_t j = 0; j < names.size(); ++j)
                if (entry.sections & (1u << j)) keys.push_back(names[j]);
            result.push_back({{"at", entry.at}, {"sections", keys}});
            for (std::size_t j = 0; j < names.size(); ++j) {
                const auto& delta = entry.details[j];
                if (delta.any() && (entry.sections & (1u << j)))
                    result.back()["details"].push_back({{"section", names[j]},
                        {"added", delta.added}, {"removed", delta.removed}, {"modified", delta.modified}});
            }
        }
        return result;
    }
};

} // namespace keen_pbr3
