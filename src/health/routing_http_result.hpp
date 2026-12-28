#pragma once
#include "routing_http_probe.hpp"
#include "../api/generated/api_types.hpp"

namespace keen_pbr3 {

inline api::RoutingTestHttpProbe to_api_http_probe(const RoutingHttpProbe& observation) {
    api::RoutingTestHttpProbe result;
    result.ip = observation.ip;
    result.url = observation.url;
    result.interface = observation.interface;
    result.attempted_at = observation.attempted_at;
    if (observation.timeout_ms > 0) result.timeout_ms = observation.timeout_ms;
    result.method = api::Method::HEAD;
    result.scope = api::RoutingTestHttpProbeScope::ROUTER;
    switch (observation.status) {
        case RoutingHttpProbeStatus::Answered: result.status = api::RoutingTestHttpProbeStatus::ANSWERED; break;
        case RoutingHttpProbeStatus::Failed: result.status = api::RoutingTestHttpProbeStatus::FAILED; break;
        case RoutingHttpProbeStatus::NotApplicable: result.status = api::RoutingTestHttpProbeStatus::NOT_APPLICABLE; break;
        case RoutingHttpProbeStatus::Unavailable: result.status = api::RoutingTestHttpProbeStatus::UNAVAILABLE; break;
    }
    switch (observation.reason) {
        case RoutingHttpProbeReason::HttpResponse: result.reason = api::RoutingTestHttpProbeReason::HTTP_RESPONSE; break;
        case RoutingHttpProbeReason::ContextRequired: result.reason = api::RoutingTestHttpProbeReason::CONTEXT_REQUIRED; break;
        case RoutingHttpProbeReason::NoRoute: result.reason = api::RoutingTestHttpProbeReason::NO_ROUTE; break;
        case RoutingHttpProbeReason::DestinationChanged: result.reason = api::RoutingTestHttpProbeReason::DESTINATION_CHANGED; break;
        case RoutingHttpProbeReason::BlockedRoute: result.reason = api::RoutingTestHttpProbeReason::BLOCKED_ROUTE; break;
        case RoutingHttpProbeReason::BindingFailed: result.reason = api::RoutingTestHttpProbeReason::BINDING_FAILED; break;
        case RoutingHttpProbeReason::TlsError: result.reason = api::RoutingTestHttpProbeReason::TLS_ERROR; break;
        case RoutingHttpProbeReason::Timeout: result.reason = api::RoutingTestHttpProbeReason::TIMEOUT; break;
        case RoutingHttpProbeReason::ConnectionFailed: result.reason = api::RoutingTestHttpProbeReason::CONNECTION_FAILED; break;
        case RoutingHttpProbeReason::UnsupportedTarget: result.reason = api::RoutingTestHttpProbeReason::UNSUPPORTED_TARGET; break;
        case RoutingHttpProbeReason::TransportError: result.reason = api::RoutingTestHttpProbeReason::TRANSPORT_ERROR; break;
        case RoutingHttpProbeReason::BudgetExhausted: result.reason = api::RoutingTestHttpProbeReason::BUDGET_EXHAUSTED; break;
        case RoutingHttpProbeReason::ResponseLimit: result.reason = api::RoutingTestHttpProbeReason::RESPONSE_LIMIT; break;
    }
    if (observation.fwmark) result.fwmark = static_cast<int64_t>(*observation.fwmark);
    if (observation.table) result.table = static_cast<int64_t>(*observation.table);
    if (observation.http_status) result.http_status = static_cast<int64_t>(*observation.http_status);
    result.elapsed_ms = observation.elapsed_ms;
    result.connect_ms = observation.connect_ms;
    result.tls_ms = observation.tls_ms;
    result.connected_ip = observation.connected_ip;
    return result;
}

} // namespace keen_pbr3
