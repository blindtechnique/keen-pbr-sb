import type { RuntimeInterfaceInventoryEntry } from "@/api/generated/model"

export function wanNames(value: string) {
  return [...new Set(value.split(/[\s,]+/).filter(Boolean))]
}

function ipv6Scope(cidr: string) {
  const match = /^([a-f0-9:]+)(?:\/(\d{1,3}))?$/i.exec(cidr)
  if (!match || Number(match[2]) > 128) return "other"
  try {
    const normalized = new URL("http://[" + match[1] + "]/").hostname
    if (/^\[fe[89ab][0-9a-f]:/i.test(normalized)) return "link"
    if (/^\[f[cd][0-9a-f]{2}:/i.test(normalized)) return "local"
    if (
      /^\[[23][a-f0-9]{3}:/i.test(normalized) &&
      !/^\[(?:2001:db8:|3fff:[0-9a-f]{1,3}:)/i.test(normalized)
    )
      return "global"
  } catch {
    // Invalid literals cannot confirm global addressing.
  }
  return "other"
}

export function ipv6Scopes(nic: RuntimeInterfaceInventoryEntry) {
  const scopes = { global: 0, local: 0, link: 0, other: 0 }
  for (const address of nic.ipv6_addresses ?? []) scopes[ipv6Scope(address)]++
  return scopes
}

export function wanIpv6(
  name: string,
  entries: RuntimeInterfaceInventoryEntry[]
) {
  const nic = entries.find((item) => item.name === name)
  if (!nic) return "missing"
  if (
    nic.status === "down" ||
    nic.admin_up === false ||
    nic.carrier === false ||
    ["down", "lowerlayerdown", "notpresent", "dormant"].includes(
      nic.oper_state?.toLowerCase() ?? ""
    )
  )
    return "down"
  return ipv6Scopes(nic).global > 0 ? "global" : "none"
}
