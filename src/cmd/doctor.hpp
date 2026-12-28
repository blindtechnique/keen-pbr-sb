#pragma once

#include <nlohmann/json.hpp>
#include <initializer_list>
#include <string>

namespace keen_pbr3::doctor {

// Construct a new document rather than redacting the status tree: it contains
// the active config, paths, interface names and free-form backend errors.
struct Report {
    nlohmann::json data;
    int exit_code;
};

inline const char* known(const nlohmann::json& value,
                         std::initializer_list<const char*> names) {
    for (const auto* name : names)
        if (value == name) return name;
    return "unknown";
}

inline Report unavailable(const char* version) {
    return {{{"schema", 1}, {"version", version}, {"diagnosis", "unavailable"},
             {"next", "Check service status and local access to the control socket."}}, 2};
}

inline Report summarize(const nlohmann::json& response, const char* version) {
    try {
        if (response.at("ok") != true) return unavailable(version);
        const auto& result = response.at("result");
        const auto& health = result.at("routing_health");
        const auto& fw = health.at("firewall");
        const auto state = known(result.at("runtime_state"),
            {"running", "starting", "applying", "stopped", "shutting_down", "broken"});
        const auto backend = known(health.at("firewall_backend"), {"iptables", "nftables"});
        const auto overall = known(health.at("overall"), {"ok", "degraded", "error"});
        const bool active = result.at("routing_runtime_active").get<bool>();
        const bool chain = fw.at("chain_present").get<bool>();
        const bool hook = fw.at("prerouting_hook_present").get<bool>();
        nlohmann::json out{{"schema", 1}, {"version", version}, {"runtime", state},
            {"active", active}, {"backend", backend}, {"overall", overall},
            {"chain", chain}, {"prerouting", hook}};
        const std::string runtime(state);
        if (runtime == "unknown" || out["backend"] == "unknown" ||
            out["overall"] == "unknown") return unavailable(version);
        bool failed = !chain || !hook || out["overall"] != "ok";
        for (const char* key : {"firewall_rules", "route_tables", "policy_rules"}) {
            const auto& checks = health.at(key);
            if (!checks.is_array()) return unavailable(version);
            std::size_t missing = 0, mismatch = 0;
            for (const auto& check : checks) {
                const auto& status = check.at("status");
                if (status == "missing") ++missing;
                else if (status == "mismatch") ++mismatch;
                else if (status != "ok") return unavailable(version);
            }
            out[key] = {{"total", checks.size()}, {"missing", missing}, {"mismatch", mismatch}};
            if (missing || mismatch) failed = true;
        }
        if (health.contains("ttl_bypass_state"))
            out["ttl"] = known(health.at("ttl_bypass_state"),
                {"chain_absent", "unknown", "unsupported", "active", "conflict", "missing", "disabled"});
        const bool waiting = runtime == "starting" || runtime == "applying";
        const bool incomplete = waiting || out["overall"] == "error";
        if (!active || runtime != "running" || out.value("ttl", "") == "conflict" ||
            out.value("ttl", "") == "missing") failed = true;
        out["diagnosis"] = incomplete ? "incomplete" : failed ? "attention" : "ok";
        if (waiting) out["next"] = "Retry after the current operation finishes.";
        else if (incomplete) out["next"] = "Routing checks did not complete. Retry the report.";
        else if (!active || runtime != "running") out["next"] = "Check the service in the panel.";
        else if (!chain || !hook) out["next"] = "Check the firewall chain and PREROUTING hook.";
        else if (failed) out["next"] = "Review routing diagnostics locally in the panel.";
        return {std::move(out), incomplete ? 2 : failed ? 1 : 0};
    } catch (const nlohmann::json::exception&) {
        return unavailable(version);
    }
}

} // namespace keen_pbr3::doctor
