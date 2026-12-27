import type {
  RoutingTestEntry,
  RoutingTestResponse,
} from "@/api/generated/model"
import {
  getConnectionEvidence,
  sameRoutingEvidenceAddress,
} from "./routing-evidence-model"

// Older backends may ignore the additive source_ip field. Never display
// their all-client response as the result for a specific device.
export function matchesRoutingSource(
  requested: string,
  reply: RoutingTestResponse
) {
  const ip = requested.trim()
  return ip
    ? !!reply.source_ip && sameRoutingEvidenceAddress(ip, reply.source_ip)
    : !reply.source_ip
}

export function routingJourney(
  diagnostics: RoutingTestResponse,
  entry: RoutingTestEntry
) {
  const hasIp =
    !diagnostics.is_domain ||
    diagnostics.resolved_ips.some((ip) =>
      sameRoutingEvidenceAddress(ip, entry.ip)
    )
  const candidates = diagnostics.rule_diagnostics
    .flatMap(({ rule_index, rule, ip_rows }) => {
      if (rule.enabled === false || !hasIp) return []
      const row = ip_rows.find((item) =>
        sameRoutingEvidenceAddress(item.ip, entry.ip)
      )
      if (!row || row.evaluation === "not_matched") return []
      return [
        {
          index: rule_index,
          tag: rule.outbound,
          conditional: row.evaluation === "insufficient_context",
        },
      ]
    })
    .sort((a, b) => a.index - b.index)
  const expected = entry.expected_rule_index
  const actual = entry.actual_rule_index
  const known =
    hasIp &&
    entry.evaluation !== "insufficient_context" &&
    entry.expected_outbound !== "(unknown)" &&
    entry.actual_outbound !== "(unknown)"
  const agreement = !known
    ? "unknown"
    : !entry.ok
      ? "differentExit"
      : expected != null && actual != null && expected !== actual
        ? "differentRule"
        : "same"
  const matches = entry.list_matches?.length
    ? entry.list_matches
    : entry.list_match
      ? [entry.list_match]
      : []
  const probe = diagnostics.probe_list
    ? matches.find((item) => item.list === diagnostics.probe_list)
    : undefined
  const connections = hasIp ? getConnectionEvidence(diagnostics, entry) : []
  const ports = new Map<string, number>()
  for (const { connection } of connections) {
    const protocol = connection.protocol.toUpperCase()
    const port = connection.destination_port
    if ((protocol !== "TCP" && protocol !== "UDP") || !port) continue
    const key = protocol + "/" + port
    ports.set(key, (ports.get(key) ?? 0) + 1)
  }
  const matching = connections.filter(({ mark }) => mark === "matching").length
  const different = connections.filter(
    ({ mark }) => mark === "different"
  ).length
  return {
    family: !hasIp ? null : entry.ip.includes(":") ? "IPv6" : "IPv4",
    candidates: candidates.filter(({ index }) => index !== expected),
    matches,
    probe,
    agreement,
    observed:
      diagnostics.connections?.snapshot_available && hasIp
        ? {
            total: connections.length,
            transports: [...ports]
              .sort((a, b) => b[1] - a[1])
              .slice(0, 4)
              .map(([key, count]) => key + ": " + count),
            matching,
            different,
            partial: diagnostics.connections.truncated,
          }
        : null,
  }
}
