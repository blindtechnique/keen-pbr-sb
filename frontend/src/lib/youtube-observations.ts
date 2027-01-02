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
  resumes?: number
  resume_ms?: number
  resume_stalls?: number
  fill128_ms?: number
  fill256_ms?: number
  fill512_ms?: number
  slow_fills?: number
  paced_runs?: number
  reason: string
}

export type VideoGroup = {
  key: string
  last: VideoFlow
  flows: VideoFlow[]
  failure?: VideoFlow
  failures: number
  growth: number
  otherGrew: boolean
  otherFailed: boolean
  parallel?: VideoFlow
  later?: VideoFlow
}

export function videoIssue(reason: string) {
  return [
    "no_rx",
    "small_replies",
    "slow_start",
    "late_growth",
    "retry_series",
    "stalled",
    "tls_timeout",
  ].includes(reason)
}

// These are upper bounds for the same sampled burst, not player timings.
export function videoFillTimes(flow: VideoFlow) {
  if (!flow.fill128_ms || flow.fill128_ms < 0) return
  return [flow.fill128_ms, flow.fill256_ms, flow.fill512_ms]
    .map((ms) => (ms != null && ms > 0 ? "≤" + ms.toLocaleString() : "—"))
    .join(" / ")
}

function cleanTransfer(flow: VideoFlow) {
  return flow.reason === "growth" && !flow.resume_stalls && !flow.slow_fills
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
  const transfers: VideoFlow[] = []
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
    if (videoIssue(flow.reason) || flow.resume_stalls) group.failures++
    // A large chunk is useful traffic, not proof another request recovered.
    else if (flow.reason === "growth" || flow.reason === "buffered") group.growth++
    if (cleanTransfer(flow)) transfers.push(flow)
    groups.set(key, group)
  }
  transfers.sort((a, b) => a.started - b.started || a.id - b.id)
  for (const group of groups.values()) {
    group.flows.sort((a, b) => b.started - a.started || b.id - a.id)
    group.last = group.flows[0]
    const { client, server, protocol } = group.last
    const other = protocol === "tcp" ? "udp" : "tcp"
    const alternate = groups.get([client, server, other].join(" "))
    // Overlapping sockets can finish in a different order than they start.
    for (const flow of group.flows) {
      if (
        (videoIssue(flow.reason) || flow.resume_stalls) &&
        (!group.failure || flow.seen > group.failure.seen)
      )
        group.failure = flow
    }
    // Temporal context only. A parallel request, prefetch or another video
    // on this device is not proof of a retry or of playback starting.
    const failure = group.failure
    if (failure) {
      const until = failure.seen + 90
      const nearby = alternate?.flows.filter(
        (flow) => flow.seen >= failure.started && flow.started <= until
      )
      group.otherGrew = !!nearby?.some(cleanTransfer)
      group.otherFailed = !!nearby?.some((flow) => videoIssue(flow.reason) || flow.resume_stalls)
      // Overlapping start windows, not a claim that the same video was retried.
      group.parallel = transfers.find(
        (flow) =>
          flow.client === client &&
          flow.protocol === protocol &&
          flow.server !== server &&
          flow.started < failure.seen &&
          flow.seen > failure.started
      )
      group.later = transfers.find(
        (flow) =>
          flow.client === client &&
          flow.started > failure.seen &&
          flow.started <= until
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
