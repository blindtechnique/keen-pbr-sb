#pragma once

#include "generated/api_types.hpp"
#include "../connections/conntrack_event_monitor.hpp"
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <ctime>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <tuple>

namespace keen_pbr3 {

// One router-local calendar day. Keep the last reading per flow in RAM
// or physical classifier, never a sum of absolute snapshots. Missing readings
// are not zeros and the first sample after a gap is a baseline.
class TrafficDay {
    struct Counts {
        std::uint64_t first{}, second{};
        void add(Counts value, bool& partial) {
            constexpr auto max = std::numeric_limits<std::uint64_t>::max();
            if (value.first > max - first || value.second > max - second) {
                partial = true;
                return;
            }
            first += value.first;
            second += value.second;
        }
        Counts delta(Counts old, bool& partial) const {
            if (first < old.first || second < old.second) {
                partial = true; // counter reset or reused tuple
                return *this;
            }
            return {first - old.first, second - old.second};
        }
    };
    struct Bucket { std::string label; Counts counts; };
    using Totals = std::map<std::string, Bucket>;
    using Readings = std::map<std::string, Counts>;
    struct State {
        std::string date;
        std::int64_t since{}, updated{}, rules_at{};
        bool partial{}, rules_partial{}, complete_flows{};
        Readings flows, classifiers;
        Totals devices, lists, rules;
    } state_;
    std::mutex mutex_;

    static std::string local_date(std::time_t now) {
        std::tm local{};
        char day[12]{};
        if (!::localtime_r(&now, &local) || !std::strftime(day, sizeof(day), "%Y-%m-%d", &local))
            return {};
        return day;
    }
    void rotate(std::int64_t now) {
        const auto day = local_date(now);
        if (state_.date != day) {
            state_ = {};
            state_.date = day;
            state_.since = now;
        }
    }
    static void credit(Totals& totals, const std::string& id, const std::string& label,
                       Counts amount, bool& partial) {
        if (totals.size() >= 512 && !totals.count(id)) {
            partial = true;
            return;
        }
        auto& row = totals[id];
        row.label = label;
        row.counts.add(amount, partial);
    }
    static bool number(const std::string& input, std::uint64_t& value) {
        const auto end = input.data() + input.size();
        const auto r = std::from_chars(input.data(), end, value);
        return r.ec == std::errc{} && r.ptr == end;
    }
    static std::string list_of(const api::RuleCounterEntry& rule,
                               const api::RoutingTestFirewallCounterElement& row) {
        const auto& set = row.set_name;
        if (!rule.list_names || set.size() < 7 ||
            set.compare(0, 5, row.family == api::Family::IPV4 ? "kpbr4" : "kpbr6"))
            return {};
        std::size_t pos = 5;
        if (set[pos] == 's' || set[pos] == 'S' || set[pos] == 'd') ++pos;
        if (set[pos] != '_') return {};
        const auto name = set.substr(pos + 1);
        const auto& names = *rule.list_names;
        return std::find(names.begin(), names.end(), name) != names.end() ? name : "";
    }

public:
    // Stable rule IDs are needed across renames. Never persist tuples, remote
    // endpoints, classifier keys, raw counter baselines or polling timestamps.
    nlohmann::json checkpoint(std::int64_t now) {
        const auto pack = [](const Totals& totals) {
            auto out = nlohmann::json::array();
            for (const auto& [id, row] : totals)
                out.push_back(nlohmann::json::array({id, row.label, row.counts.first, row.counts.second}));
            return out;
        };
        std::lock_guard lock(mutex_);
        rotate(now);
        return {{"date", state_.date}, {"since", state_.since},
                {"devices", pack(state_.devices)}, {"rules", pack(state_.rules)},
                {"lists", pack(state_.lists)}};
    }

    bool restore(const nlohmann::json& data, std::int64_t now) {
        State saved{};
        saved.date = local_date(now);
        if (saved.date.empty() || data.at("date") != saved.date ||
            !data.at("since").is_number_integer()) return false;
        saved.since = data.at("since").get<std::int64_t>();
        if (saved.since > now || local_date(saved.since) != saved.date) return false;
        const auto unpack = [](const nlohmann::json& rows, Totals& totals) {
            if (!rows.is_array() || rows.size() > 512) return false;
            for (const auto& row : rows) {
                if (!row.is_array() || row.size() != 4 ||
                    !row[2].is_number_unsigned() || !row[3].is_number_unsigned()) return false;
                auto id = row[0].get<std::string>();
                auto label = row[1].get<std::string>();
                if (id.empty() || id.size() > 1024 || label.size() > 1024 ||
                    !totals.emplace(id, Bucket{label, {row[2].get<std::uint64_t>(),
                                                     row[3].get<std::uint64_t>()}}).second) return false;
            }
            return true;
        };
        if (!unpack(data.at("devices"), saved.devices) || !unpack(data.at("rules"), saved.rules) ||
            !unpack(data.at("lists"), saved.lists)) return false;
        saved.partial = saved.rules_partial = true;
        std::lock_guard lock(mutex_);
        state_ = std::move(saved);
        return true;
    }

    template<class History>
    void observe_devices(std::int64_t now, const History& rows, bool available, bool truncated,
                         const FlowInterval& interval = {}) {
        std::lock_guard lock(mutex_);
        rotate(now);
        auto& s = state_;
        if (s.updated >= now) return;
        if (!available) {
            s.partial = true;
            s.complete_flows = false;
            s.flows.clear();
            return;
        }
        if (truncated || interval.partial || (s.updated && now - s.updated > 35)) s.partial = true;
        Readings next;
        bool complete = !truncated;
        for (const auto& [key, row] : rows) {
            if (!row.observed_in_snapshot || row.source.empty()) continue;
            if (!row.bytes.measured) {
                complete = false;
                s.partial = true;
                continue;
            }
            const Counts current{row.bytes.sent, row.bytes.received};
            const auto prior = s.flows.find(key);
            if (prior != s.flows.end() || s.complete_flows) {
                const auto amount = prior == s.flows.end() ? current : current.delta(prior->second, s.partial);
                credit(s.devices, row.source, row.source, amount, s.partial);
            }
            next.emplace(key, current);
        }
        // Events are detached before reading procfs. A close racing an earlier
        // snapshot cannot add a lifetime total without a witnessed start.
        if (s.updated && !truncated) {
            for (const auto& [key, end] : interval.closed) {
                if (next.count(key)) { s.partial = true; continue; }
                const auto old = s.flows.find(key);
                Counts amount{end.sent, end.received};
                if (old != s.flows.end()) {
                    if (end.sent < old->second.first || end.received < old->second.second) {
                        s.partial = true;
                        continue;
                    }
                    amount = amount.delta(old->second, s.partial);
                } else if (!s.complete_flows || !interval.started.count(key)) {
                    s.partial = true;
                    continue;
                }
                credit(s.devices, end.source, end.source, amount, s.partial);
            }
        }
        s.complete_flows = complete;
        s.flows.swap(next);
        s.updated = now;
    }

    void observe_rules(std::int64_t now, const api::RuleCountersResponse& shot,
                       const std::vector<std::string>& ids) {
        std::lock_guard lock(mutex_);
        rotate(now);
        auto& s = state_;
        if (s.rules_at >= now) return;
        if (shot.truncated || (s.rules_at && now - s.rules_at > 130)) s.rules_partial = true;
        using Status = api::RoutingTestFirewallCountersStatus;
        using Row = api::RoutingTestFirewallCounterElement;
        using Physical = std::tuple<api::Family, std::string, std::string, std::int64_t>;
        const auto key = [](const Row& row) -> Physical {
            return {row.family, row.table, row.chain, row.position};
        };
        std::map<Physical, unsigned> frequency;
        for (const auto& rule : shot.rules)
            for (const auto* side : {&rule.ipv4, &rule.ipv6})
                for (const auto& row : side->rules) ++frequency[key(row)];
        Readings next;
        for (const auto& rule : shot.rules) {
            if (!rule.enabled) continue;
            const auto idx = static_cast<std::size_t>(rule.rule_index);
            const auto label = "#" + std::to_string(idx + 1) + " " +
                (rule.name.empty() ? rule.outbound_name : rule.name);
            const auto id = idx < ids.size() && !ids[idx].empty() ? ids[idx] : label;
            for (const auto* side : {&rule.ipv4, &rule.ipv6}) {
                if (side->status == Status::NOT_APPLICABLE) continue;
                if (side->status != Status::OBSERVED || side->truncated) {
                    s.rules_partial = true;
                    continue;
                }
                for (const auto& row : side->rules) {
                    Counts current;
                    if (frequency.at(key(row)) != 1 || !number(row.bytes, current.first) ||
                        !number(row.packets, current.second)) {
                        s.rules_partial = true;
                        continue;
                    }
                    const auto identity = nlohmann::json::array({
                        id, static_cast<int>(row.family), row.table, row.chain, row.position,
                        row.set_name, static_cast<int>(row.action), rule.outbound
                    }).dump();
                    const auto previous = s.classifiers.find(identity);
                    next.emplace(identity, current);
                    if (previous == s.classifiers.end()) {
                        if (s.rules_at) s.rules_partial = true;
                        continue;
                    }
                    const auto amount = current.delta(previous->second, s.rules_partial);
                    credit(s.rules, id, label, amount, s.rules_partial);
                    const auto list = list_of(rule, row);
                    if (!list.empty()) credit(s.lists, list, list, amount, s.rules_partial);
                    else if (rule.list_names && !rule.list_names->empty()) s.rules_partial = true;
                }
            }
        }
        s.classifiers.swap(next);
        s.rules_at = now;
    }

    nlohmann::json read(std::int64_t now) {
        const auto output = [](const Totals& totals, bool device = false) {
            auto result = nlohmann::json::array();
            for (const auto& [id, row] : totals) {
                result.push_back({{device ? "source" : "name", row.label},
                    {device ? "tx_bytes" : "bytes", std::to_string(row.counts.first)},
                    {device ? "rx_bytes" : "packets", std::to_string(row.counts.second)}});
            }
            return result;
        };
        std::lock_guard lock(mutex_);
        rotate(now);
        const auto& s = state_;
        return {{"date", s.date}, {"since", s.since}, {"updated", s.updated},
                {"rules_at", s.rules_at}, {"partial", s.partial || now - s.updated > 35},
                {"rules_partial", s.rules_partial || now - s.rules_at > 130},
                {"devices", output(s.devices, true)}, {"lists", output(s.lists)},
                {"rules", output(s.rules)}};
    }
};
} // namespace keen_pbr3
