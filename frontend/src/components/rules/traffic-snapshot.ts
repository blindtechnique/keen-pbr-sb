import type { GetTrafficToday200 } from "@/api/generated/model/getTrafficToday200"
import type { GetDeviceTraffic200 } from "@/api/generated/model/getDeviceTraffic200"
import type { RuleCountersResponse } from "@/api/generated/model/ruleCountersResponse"

const uint64 = (value: unknown) =>
  typeof value === "string" &&
  /^(0|[1-9][0-9]{0,19})$/.test(value) &&
  BigInt(value) <= BigInt("18446744073709551615")

export function daySnapshot(day: GetTrafficToday200) {
  const count = (v: unknown) => Number.isSafeInteger(v) && Number(v) >= 0
  if (
    !day ||
    !/^\d{4}-\d{2}-\d{2}$/.test(day.date) ||
    !count(day.since) ||
    !day.since ||
    !count(day.updated) ||
    !count(day.rules_at) ||
    typeof day.partial !== "boolean" ||
    typeof day.rules_partial !== "boolean" ||
    ![day.devices, day.rules, day.lists].every(
      (rows) => Array.isArray(rows) && rows.length <= 512
    ) ||
    !day.devices.every(
      (row) =>
        row &&
        typeof row.source === "string" &&
        uint64(row.rx_bytes) &&
        uint64(row.tx_bytes)
    ) ||
    ![...day.rules, ...day.lists].every(
      (row) =>
        row &&
        typeof row.name === "string" &&
        uint64(row.bytes) &&
        uint64(row.packets)
    )
  )
    return null
  const compare = (a: bigint, b: bigint) => (a === b ? 0 : a > b ? -1 : 1)
  const sort = (rows: GetTrafficToday200["rules"]) =>
    [...rows].sort((a, b) => compare(BigInt(a.bytes), BigInt(b.bytes)))
  return {
    ...day,
    devices: [...day.devices].sort((a, b) =>
      compare(
        BigInt(a.rx_bytes) + BigInt(a.tx_bytes),
        BigInt(b.rx_bytes) + BigInt(b.tx_bytes)
      )
    ),
    rules: sort(day.rules),
    lists: sort(day.lists),
  }
}

export function deviceSnapshot(data: GetDeviceTraffic200) {
  if (
    !data ||
    !Number.isSafeInteger(data.snapshot_at) ||
    data.snapshot_at <= 0 ||
    typeof data.truncated !== "boolean" ||
    !Array.isArray(data.sources) ||
    data.sources.length > 1500
  )
    return null
  const seen = new Set<string>()
  for (const row of data.sources) {
    if (
      !row ||
      typeof row.source !== "string" ||
      !row.source ||
      seen.has(row.source) ||
      !Number.isSafeInteger(row.flows) ||
      !Number.isSafeInteger(row.counted) ||
      row.flows < 1 ||
      row.counted < 0 ||
      row.counted > row.flows ||
      (row.counted > 0
        ? !uint64(row.rx_bytes) || !uint64(row.tx_bytes)
        : row.rx_bytes != null || row.tx_bytes != null)
    )
      return null
    seen.add(row.source)
  }
  const bytes = (row: GetDeviceTraffic200["sources"][number]) =>
    row.counted ? BigInt(row.rx_bytes!) + BigInt(row.tx_bytes!) : BigInt(-1)
  return {
    ...data,
    sources: [...data.sources].sort((a, b) => {
      const x = bytes(a),
        y = bytes(b)
      return x === y ? a.source.localeCompare(b.source) : x > y ? -1 : 1
    }),
  }
}

export type Bucket = {
  name: string
  packets: bigint
  bytes: bigint
  partial: boolean
  measured: boolean
}

// Only exact, attributed physical matches. These sums count classifier hits,
// never a bidirectional usage estimate or a share of the whole rule per list.
export function trafficBuckets(
  snapshot: RuleCountersResponse,
  group: "list" | "rule"
) {
  const sums = new Map<string, Bucket>()
  const seen = new Set<string>()
  const duplicates = new Set<string>()
  const key = (
    c: RuleCountersResponse["rules"][number]["ipv4"]["rules"][number]
  ) => JSON.stringify([c.family, c.table, c.chain, c.position])
  for (const rule of snapshot.rules)
    for (const side of [rule.ipv4, rule.ipv6])
      for (const counter of side.rules) {
        const id = key(counter)
        if (seen.has(id)) duplicates.add(id)
        seen.add(id)
      }
  for (const rule of snapshot.rules) {
    if (!rule.enabled) continue
    // Index this rule's lists once. The same list can be used by other
    // rules; only credit the counter to its own matched set.
    const ruleName = `#${rule.rule_index + 1} ${rule.name || rule.outbound_name}`
    const names = new Set(
      group === "rule" ? [ruleName] : (rule.list_names ?? [])
    )
    if (!names.size) continue
    for (const name of names) {
      if (!sums.has(name))
        sums.set(name, {
          name,
          bytes: BigInt(0),
          packets: BigInt(0),
          partial: snapshot.truncated,
          measured: false,
        })
    }
    let partial = false
    for (const side of [rule.ipv4, rule.ipv6]) {
      if (side.status === "not_applicable") continue
      if (side.status !== "observed" || side.truncated) {
        partial = true
        continue
      }
      for (const counter of side.rules) {
        if (duplicates.has(key(counter))) {
          partial = true
          continue
        }
        let name = ruleName
        if (group === "list") {
          const match = /^kpbr([46])[sSd]?_(.+)$/.exec(counter.set_name)
          if (
            !match ||
            match[1] !== (counter.family === "ipv4" ? "4" : "6") ||
            !names.has(match[2])
          ) {
            partial = true
            continue
          }
          name = match[2]
        }
        const sum = sums.get(name)!
        sum.bytes += BigInt(counter.bytes)
        sum.packets += BigInt(counter.packets)
        sum.measured = true
      }
    }
    if (partial) for (const name of names) sums.get(name)!.partial = true
  }
  return [...sums.values()].sort((a, b) =>
    a.bytes === b.bytes
      ? a.name.localeCompare(b.name)
      : a.bytes > b.bytes
        ? -1
        : 1
  )
}
