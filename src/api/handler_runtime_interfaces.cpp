#ifdef WITH_API

#include "handler_runtime_interfaces.hpp"

#include "wan_ipv6_check.hpp"
#include <mutex>

namespace keen_pbr3 {

void register_runtime_interfaces_handler(ApiServer& server, ApiContext& ctx) {
    server.post("/api/runtime/interfaces/ipv6-check", [&ctx](const std::string& body) -> std::string {
        const auto input = nlohmann::json::parse(body, nullptr, false);
        if (!input.is_object() || input.size() != (input.contains("extended") ? 2u : 1u) ||
            (input.contains("extended") && !input.at("extended").is_boolean()) ||
            !input.contains("interface_name") ||
            !input.at("interface_name").is_string()) throw ApiError("Expected one interface", 400);
        const auto device = input.at("interface_name").get<std::string>();
        if (!wan_ipv6::valid_interface(device)) throw ApiError("Invalid interface", 400);
        if (!ctx.get_runtime_interfaces_fn) throw ApiError("No interface inventory", 503);
        using namespace std::chrono;
        static std::mutex guard;
        static steady_clock::time_point next;
        std::unique_lock lock(guard, std::try_to_lock);
        if (!lock.owns_lock() || steady_clock::now() < next)
            throw ApiError("IPv6 check already in progress", 429);
        const auto inventory = ctx.get_runtime_interfaces();
        for (const auto& nic : inventory.interfaces) {
            if (nic.name != device) continue;
            const auto state = nic.oper_state.value_or("");
            if (nic.status != api::RuntimeInterfaceInventoryStatusEnum::UP ||
                !nic.admin_up.value_or(true) || !nic.carrier.value_or(true) ||
                state == "down" || state == "lowerlayerdown" || state == "notpresent" ||
                state == "dormant" || !nic.ipv6_addresses ||
                !std::any_of(nic.ipv6_addresses->begin(), nic.ipv6_addresses->end(),
                             wan_ipv6::eligible_address))
                throw ApiError("Interface is down or has no global IPv6 address", 409);
            next = steady_clock::now() + seconds(3);
            if (input.value("extended", false)) {
                return wan_ipv6::extended(device, *default_http_transport(),
                                          http3_diagnostic_supported()).dump();
            }
            return wan_ipv6::check(device, wan_ipv6::tcp443).dump();
        }
        throw ApiError("Unknown interface", 400);
    });

    server.get("/api/runtime/interfaces", [&ctx]() -> std::string {
        return nlohmann::json(ctx.get_runtime_interfaces()).dump();
    });
}

} // namespace keen_pbr3

#endif // WITH_API
