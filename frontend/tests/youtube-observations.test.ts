import { expect, test } from "bun:test"
import { videoGroups, type VideoFlow } from "../src/lib/youtube-observations"

const attempt = (id: number, patch: Partial<VideoFlow> = {}): VideoFlow => ({
  id,
  client: "192.168.1.44",
  server: "198.51.100.48",
  protocol: "udp",
  pool: "yt_quic",
  hostname: "r1.googlevideo.com",
  variant: 1,
  started: 100,
  seen: 105,
  sample: 105,
  base: 79249,
  bytes: 80514,
  packets: 0,
  retries: 0,
  first32: -1,
  reason: "stalled",
  ...patch,
})
test("a fast TLS retry alone is not evidence that a video server failed", () => {
  const [group] = videoGroups(
    [attempt(1, { protocol: "tcp", pool: "gv_tcp", reason: "tls_retry" })],
    ""
  )
  expect(group.last.reason).toBe("tls_retry")
  expect(group.failures).toBe(0)
  expect(group.failure).toBeUndefined()
})

test("slow starts are filterable without counting an ordinary burst as recovery", () => {
  const [group] = videoGroups([attempt(1, { reason: "slow_start" })], "")
  expect(group.failures).toBe(1)
  expect(group.failure?.reason).toBe("slow_start")
  expect(group.growth).toBe(0)
})

test("one device, address and transport per group; polls do not multiply sockets", () => {
  const flows = [
    attempt(1),
    attempt(1),
    attempt(2, { server: "198.51.100.13", reason: "growth" }),
    attempt(3, { client: "192.168.1.152", protocol: "tcp", reason: "growth" }),
    attempt(4, { reason: "small_replies", variant: 2 }),
  ]
  const groups = videoGroups(flows, "")
  expect(groups).toHaveLength(3)
  expect(groups[0]).toMatchObject({ failures: 2, growth: 0, otherGrew: false })
  expect(groups[0].later).toBeUndefined()
  expect(groups[0].parallel?.server).toBe("198.51.100.13")
  expect(groups[0].otherFailed).toBe(false)
  expect(groups[0].flows.map((f) => f.id)).toEqual([4, 1])
  expect(videoGroups(flows, "192.168.1.152")[0].failures).toBe(0)
})

test("parallel evidence requires same client, transport and overlapping time", () => {
  const rows = [
    attempt(1),
    attempt(2, { protocol: "tcp", reason: "tls_timeout" }),
    attempt(3, {
      server: "198.51.100.13",
      client: "192.168.1.152",
      reason: "growth",
    }),
    attempt(4, {
      server: "198.51.100.13",
      started: 75,
      seen: 99,
      reason: "growth",
    }),
  ]
  const groups = videoGroups(rows, "192.168.1.44")
  expect(groups[0].otherFailed).toBe(true)
  expect(groups[0].parallel).toBeUndefined()
  expect(groups[1].parallel).toBeUndefined()
})
test("only subsequent confirmed transfers by the same client within 90s are context", () => {
  const next = attempt(2, { started: 109, reason: "growth", protocol: "tcp" })
  const rows = [
    attempt(1),
    attempt(3, { reason: "growth", started: 104 }),
    next,
  ]
  expect(videoGroups(rows, "")[0]).toMatchObject({
    growth: 1,
    failures: 1,
    otherGrew: true,
    later: next,
  })
  expect(
    videoGroups([attempt(1), { ...next, started: 196 }], "")[0].later
  ).toBeUndefined()
  expect(
    videoGroups([attempt(1), { ...next, client: "192.168.1.152" }], "")[0].later
  ).toBeUndefined()
})
test("missing and provisional telemetry are never failures; IPv6 clients are isolated", () => {
  const rows = [
    "waiting",
    "unknown",
    "sampling",
    "trickle",
    "no_rx",
    "tls_timeout",
  ].map((reason, i) =>
    attempt(i + 1, {
      client: i < 4 ? "fd00::44" : "fd00::152",
      server: "2001:db8::1",
      reason,
    })
  )
  const groups = videoGroups(rows, "")
  expect(groups.map((g) => g.failures)).toEqual([2, 0])
  expect(groups[1].growth).toBe(0)
  expect(videoGroups(rows, "fd00::1")).toHaveLength(0)
})

test("parallel requests use the last observed failure, not the last socket opened", () => {
  const long = attempt(1, { started: 100, seen: 121 })
  const shorter = attempt(2, { started: 105, seen: 110 })
  const group = videoGroups(
    [
      long,
      shorter,
      attempt(3, { started: 111, seen: 115, reason: "growth" }),
      attempt(4, { started: 122, seen: 125, reason: "growth" }),
    ],
    ""
  )[0]
  expect(group.failure).toBe(long)
  expect(group.later?.id).toBe(4)
})

test("older or unrelated transfers do not explain this device's video start", () => {
  const flows = [
    attempt(1),
    attempt(2, { protocol: "tcp", reason: "growth", started: 8, seen: 22 }),
    attempt(3, {
      protocol: "tcp",
      reason: "tls_timeout",
      started: 196,
      seen: 201,
    }),
    attempt(4, { client: "192.168.1.152", protocol: "tcp", reason: "growth" }),
  ]
  const group = videoGroups(flows, "").find((g) => g.last.id === 1)
  expect(group?.otherGrew).toBe(false)
  expect(group?.otherFailed).toBe(false)
  expect(group?.later).toBeUndefined()
})
