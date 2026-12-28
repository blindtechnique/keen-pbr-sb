export type VideoFlow = {
  id: number
  client: string
  server: string
  protocol: "tcp" | "udp"
  pool: string
  variant: number
  hostname: string
  started: number
  seen: number
  sample: number
  base: number
  bytes: number
  packets: number
  retries: number
  first32: number
  reason: string
}

export type VideoGroup = {
  key: string
  last: VideoFlow
  flows: VideoFlow[]
  failures: number
  growth: number
  otherGrew: boolean
  otherFailed: boolean
  parallel?: VideoFlow
  later?: VideoFlow
}

export function videoIssue(reason: string) {
  return ["no_rx", "small_replies", "stalled", "tls_timeout"].includes(reason)
}

// One row per client / exact server / transport, never per subnet or DNS suffix.
// Snapshots replace each other. Counting polls instead of socket IDs would turn
// one slow request into multiple independent failures.
export function videoGroups(
  observations: VideoFlow[],
  client: string
): VideoGroup[] {
  const groups = new Map<string, VideoGroup>()
  const ids = new Set<number>()
  for (const flow of observations) {
    if (client && flow.client !== client) continue
    if (ids.has(flow.id)) continue
    ids.add(flow.id)
    const key = [flow.client, flow.server, flow.protocol].join(" ")
    const group = groups.get(key) ?? {
      key,
      last: flow,
      flows: [] as VideoFlow[],
      failures: 0,
      growth: 0,
      otherGrew: false,
      otherFailed: false,
    }
    group.flows.push(flow)
    if (videoIssue(flow.reason)) group.failures++
    if (flow.reason === "growth") group.growth++
    groups.set(key, group)
  }
  for (const group of groups.values()) {
    group.flows.sort((a, b) => b.started - a.started || b.id - a.id)
    group.last = group.flows[0]
    const { client, server, protocol } = group.last
    const other = protocol === "tcp" ? "udp" : "tcp"
    const alternate = groups.get([client, server, other].join(" "))
    group.otherGrew = !!alternate?.growth
    group.otherFailed = !!alternate?.failures
    // Temporal context only. A parallel request, prefetch or another video
    // on this device is not proof of a retry or of playback starting.
    const failure = group.flows.find((flow) => videoIssue(flow.reason))
    if (failure) {
      const transfers = observations
        .filter((flow) => flow.client === client && flow.reason === "growth")
        .sort((a, b) => a.started - b.started || a.id - b.id)
      // Overlapping start windows, not a claim that the same video was retried.
      group.parallel = transfers.find(
        (flow) =>
          flow.protocol === protocol &&
          flow.server !== server &&
          flow.started < failure.seen &&
          flow.seen > failure.started
      )
      group.later = transfers.find(
        (flow) =>
          flow.started > failure.seen && flow.started <= failure.seen + 90
      )
    }
  }
  return [...groups.values()].sort(
    (a, b) =>
      Number(b.failures > 0) - Number(a.failures > 0) ||
      b.failures - a.failures ||
      b.last.started - a.last.started ||
      b.last.id - a.last.id
  )
}
