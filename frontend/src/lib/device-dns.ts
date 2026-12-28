import type { DnsServer } from "@/api/generated/model/dnsServer"
import type { ClientDnsEnforcementDeviceServersItem } from "@/api/generated/model/clientDnsEnforcementDeviceServersItem"

export type DnsAssignment = ClientDnsEnforcementDeviceServersItem

export function clientIps(value: string | null) {
  return value === null ? undefined : value.split(/[\s,]+/).filter(Boolean)
}

// The daemon validates again before saving and at firewall construction.
export function deviceServerIp(server: DnsServer) {
  if (
    (server.type && server.type !== "static") ||
    server.detour ||
    !server.address
  )
    return null
  const address = server.address
  const ipv4 = /^(\d{1,3}(?:\.\d{1,3}){3})(?::53)?$/.exec(address)
  if (ipv4) {
    const [a, b, c] = ipv4[1].split(".").map(Number)
    if (
      ipv4[1]
        .split(".")
        .some((part) => String(Number(part)) !== part || Number(part) > 255) ||
      !a ||
      a === 127 ||
      a === 10 ||
      a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113)
    )
      return null
    return ipv4[1]
  }
  const literal = /^\[([a-f0-9:]+)\](?::53)?$/i.exec(address)?.[1] ?? address
  if (!/^[23][a-f0-9]{3}:[a-f0-9:]+$/i.test(literal)) return null
  try {
    const ip = new URL("http://[" + literal + "]/").hostname.slice(1, -1)
    return /^(?:2001:db8:|3fff:[0-9a-f]{0,3}:)/.test(ip) ? null : ip
  } catch {
    return null
  }
}

// Never put the DoH path or query string (possibly a token) in option labels.
export function deviceDnsOptions(servers: DnsServer[]) {
  return servers.flatMap((server) => {
    const name = server.display_name || server.tag
    if (server.type === "doh") {
      if (!server.address?.startsWith("https://")) return []
      return [{ value: server.tag, label: name + " · DoH", ip: "" }]
    }
    const ip = deviceServerIp(server)
    return ip ? [{ value: server.tag, label: name + " · " + ip, ip }] : []
  })
}

export function keptAssignments(
  value: string | null,
  assignments: DnsAssignment[]
) {
  const selected = new Set(clientIps(value))
  const kept = assignments.filter((a) => selected.has(a.client))
  return kept.length ? kept : undefined
}

export function assignDeviceDns(
  assignments: DnsAssignment[],
  client: string,
  server: string
) {
  const next = assignments.filter((a) => a.client !== client)
  return server ? [...next, { client, server }] : next
}
