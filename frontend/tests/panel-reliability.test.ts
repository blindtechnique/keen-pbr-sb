import { expect, test } from "bun:test"
import { overviewSummary } from "../src/lib/diagnostic-summary"
import { collectLogDiagnostics } from "../src/components/settings/log-diagnostics-tools-model"
import {
  remoteAccessState,
  type RemoteAccess,
} from "../src/components/settings/remote-access-state"

const access: RemoteAccess = {
  enabled: true,
  listen: "0.0.0.0:12121",
  port: 12121,
  internal_port: 12121,
  login_required: true,
  auth_provider: "local",
  listen_reachable: true,
  runtime: { state: "applied", desired_generation: 4, applied_generation: 4 },
}

test("wildcard, loading, missing or old snapshots never prove a WAN rule", () => {
  expect(remoteAccessState()).toMatchObject({
    blocked: true,
    applied: false,
    loginDisabled: false,
  })
  expect(remoteAccessState(access, true)).toMatchObject({
    unavailable: true,
    applied: false,
  })
  expect(remoteAccessState({ ...access, runtime: undefined }).applied).toBe(
    false
  )
  expect(
    remoteAccessState({
      ...access,
      runtime: { ...access.runtime, desired_generation: 5 },
    }).unconfirmed
  ).toBe(true)
  const off = { ...access, enabled: false }
  expect(remoteAccessState(off)).toMatchObject({
    applied: false,
    unexpectedRule: true,
    unconfirmed: false,
  })
  for (const change of [
    { desired_generation: 5 },
    { maintenance: true },
    { incident_active: true },
  ]) {
    expect(
      remoteAccessState({ ...off, runtime: { ...off.runtime, ...change } })
    ).toMatchObject({ unexpectedRule: false, unconfirmed: true })
  }
  expect(remoteAccessState(off, true).unexpectedRule).toBe(false)
  expect(remoteAccessState(access)).toMatchObject({
    applied: true,
    unconfirmed: false,
  })
})

test("login off, unknown auth and loopback are distinct", () => {
  expect(
    remoteAccessState({
      ...access,
      login_required: false,
      auth_provider: "unavailable",
    })
  ).toMatchObject({ blocked: true, loginDisabled: false, unavailable: true })
  expect(
    remoteAccessState({ ...access, login_required: false }).loginDisabled
  ).toBe(true)
  expect(
    remoteAccessState({ ...access, listen_reachable: false }).blocked
  ).toBe(true)
  expect(
    remoteAccessState({ ...access, auth_provider: "keenetic" }).blocked
  ).toBe(true)
})

test("both reports drop names, logs, addresses, subscription links and arbitrary errors", async () => {
  const raw = {
    version: "3.5.0-20261219142554",
    runtime_state: "running",
    lists: {
      "private-list": {
        domains: ["private.test", "https://sensitive.example/key"],
        ip_cidrs: ["192.168.1.1/32"],
        url: "https://sensitive.example/sub",
      },
    },
    outbounds: [
      { status: "healthy", tag: "private-tunnel", detail: "sensitive detail" },
    ],
    lines: ["private.test"],
    status: "sensitive",
    tasks: [{ label: "sensitive" }],
    device: "00:11:22:33:44:55",
    endpoint: "2001:db8::1",
    future: { token: "sensitive" },
  }
  for (const opt of [false, true]) {
    const overview = overviewSummary(raw, raw, raw, raw, "sensitive", opt)
    const bundle = await collectLogDiagnostics({
      includeListContents: opt,
      fetcher: async (url) =>
        String(url).endsWith("transports")
          ? Response.json(
              { error: "sensitive error", details: raw },
              { status: 503 }
            )
          : Response.json(raw),
    })
    for (const report of [overview, bundle]) {
      const json = JSON.stringify(report)
      expect(json.includes("private.test")).toBe(opt)
      expect(json.includes("192.168.1.1/32")).toBe(opt)
      expect(json).not.toMatch(
        /sensitive|private-tunnel|private-list|00:11:22|2001:db8/
      )
      expect(json).toContain("3.5.0-20261219142554")
      expect(json).toContain("running")
    }
    expect(overview.outbounds_status.healthy).toBe(1)
    expect(raw.lines).toEqual(["private.test"])
  }
})
