import type { RuntimeInterfaceInventoryEntry } from "@/api/generated/model"

export function wanNames(value: string) {
  return [...new Set(value.split(/[\s,]+/).filter(Boolean))]
}

function globalUnicast(cidr: string) {
  const match = /^([23][a-f0-9]{3}:[a-f0-9:]+)(?:\/(\d{1,3}))?$/i.exec(cidr)
  if (!match || Number(match[2]) > 128) return false
  try {
    // Parse an IPv6 literal locally; reject malformed and documentation ranges.
    const normalized = new URL("http://[" + match[1] + "]/").hostname
    return !/^\[(?:2001:db8:|3fff:0?[0-9a-f]{0,3}:)/i.test(normalized)
  } catch {
    return false
  }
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
  return nic.ipv6_addresses?.some(globalUnicast) ? "global" : "none"
}
