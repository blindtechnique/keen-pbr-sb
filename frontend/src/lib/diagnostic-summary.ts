export type JsonPrimitive = boolean | number | string | null

export type JsonValue =
  | JsonPrimitive
  | JsonValue[]
  | { [key: string]: JsonValue }

/** Export only explicitly supported facts. Even an object key, label, error or
 * seemingly benign detail string can contain a peer, subscription or token. */
function record(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

const rows = (value: unknown) => (Array.isArray(value) ? value : [])
const flag = (value: unknown) => (typeof value === "boolean" ? value : null)
const counter = (value: unknown) =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? value
    : null
const state = (value: unknown, options: readonly string[]) =>
  typeof value === "string" && options.includes(value) ? value : "unknown"
const health = ["healthy", "degraded", "unavailable", "unknown"] as const

function listEntries(value: unknown): string[] {
  return rows(value).filter(
    (entry): entry is string =>
      typeof entry === "string" &&
      entry.length <= 260 &&
      (/^[\p{L}\p{N}*_.-]+$/u.test(entry) ||
        /^[\da-f:.]+(?:\/\d{1,3})?$/i.test(entry))
  )
}

export function configSummary(value: unknown, includeListContents = false) {
  const data = record(value)
  const config = record(data.config ?? data)
  const lists = Object.values(record(config.lists))
  return {
    schema_version: counter(config.schema_version),
    list_count: lists.length,
    outbound_count: rows(config.outbounds).length,
    rule_count: rows(record(config.route).rules).length,
    ...(includeListContents
      ? {
          lists: lists.map((list) => ({
            domains: listEntries(record(list).domains),
            ip_cidrs: listEntries(record(list).ip_cidrs),
          })),
        }
      : {}),
  }
}

export function serviceSummary(value: unknown) {
  const item = record(value)
  return {
    version:
      typeof item.version === "string" &&
      /^v?\d+\.\d+\.\d+(?:-\d{14})?$/.test(item.version)
        ? item.version
        : null,
    status: state(item.status, ["running", "stopped"]),
    runtime_state: state(item.runtime_state, [
      "running",
      "starting",
      "applying",
      "broken",
      "restart_required",
      "stopped",
      "shutting_down",
    ]),
    resolver_live_status: state(item.resolver_live_status, health),
    config_is_draft: flag(item.config_is_draft),
  }
}

export function routingSummary(value: unknown) {
  const item = record(value)
  const firewall = record(item.firewall)
  return {
    overall: state(item.overall, ["ok", "degraded", "error"]),
    firewall_backend: state(item.firewall_backend, ["iptables", "nftables"]),
    ttl_bypass_state: state(item.ttl_bypass_state, [
      "chain_absent",
      "unsupported",
      "active",
      "conflict",
      "missing",
      "disabled",
    ]),
    chain_present: flag(firewall.chain_present),
    prerouting_hook_present: flag(firewall.prerouting_hook_present),
    firewall_rules: rows(item.firewall_rules).length,
    route_tables: rows(item.route_tables).length,
    policy_rules: rows(item.policy_rules).length,
  }
}

export function outboundSummary(value: unknown) {
  const counts = { healthy: 0, degraded: 0, unavailable: 0, unknown: 0 }
  for (const item of rows(record(value).outbounds)) {
    const status = record(item).status
    if (
      status === "healthy" ||
      status === "degraded" ||
      status === "unavailable"
    )
      counts[status]++
    else counts.unknown++
  }
  return counts
}

export function extraSummary(
  name: "router" | "runtime_interfaces" | "tasks" | "transports" | "logs",
  value: unknown
): JsonValue {
  const item = record(value)
  switch (name) {
    case "router":
      return {
        available: flag(item.available),
        arch: state(item.arch, [
          "arm64",
          "aarch64",
          "mips",
          "mipsel",
          "mipsle",
          "arm",
        ]),
      }
    case "logs":
      return { exists: flag(item.exists), size_bytes: counter(item.size_bytes) }
    case "runtime_interfaces":
      return { count: rows(item.interfaces ?? value).length }
    case "tasks":
      return {
        tracked: counter(item.tracked),
        tasks: rows(item.tasks).map((task) => ({
          last_duration_ms: counter(record(task).last_duration_ms),
          last_outcome: state(record(task).last_outcome, [
            "success",
            "noop",
            "failure",
            "skipped",
            "abandoned",
          ]),
        })),
      }
    case "transports":
      return { count: rows(value).length }
  }
}

export function overviewSummary(
  config: unknown,
  service: unknown,
  routing: unknown,
  outbounds: unknown,
  dns: unknown,
  includeListContents: boolean
) {
  return {
    format_version: 2,
    privacy: {
      list_contents_redacted: !includeListContents,
      contains_log_lines: false,
    },
    config: configSummary(config, includeListContents),
    service_health: serviceSummary(service),
    routing_health: routingSummary(routing),
    outbounds_status: outboundSummary(outbounds),
    dnscheck_status: {
      status: state(dns, [
        "idle",
        "checking",
        "success",
        "browser-fail",
        "sse-fail",
        "pc-success",
      ]),
    },
  }
}
