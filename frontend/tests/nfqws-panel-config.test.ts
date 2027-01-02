import { expect, test } from "bun:test"
import type { ConfigObject } from "../src/api/generated/model/configObject"
import { draftOf, updateNfqwsPanelConfig } from "../src/lib/nfqws-panel-config"

const config: ConfigObject = {
  schema_version: 2,
  daemon: { ttl_bypass_enabled: true },
  tunnel_probe: {
    enabled: true,
    list: "manual",
    outbound: "vpn",
    require_registry_confirmation: false,
  },
}

test("QUIC priority is opt-in and independent from TTL, probes and routes", () => {
  const saved = { ...config, daemon: { ipv6_enabled: true } }
  const draft = draftOf(saved)
  expect(draft.quicVideoPriority).toBe(false)
  const enabled = updateNfqwsPanelConfig(saved, { ...draft, quicVideoPriority: true }, "ttl")
  expect(enabled).toEqual({ ...saved, daemon: { ipv6_enabled: true, quic_video_priority: true } })
  expect(updateNfqwsPanelConfig(enabled, draft, "probe").daemon).toBe(enabled.daemon)
  expect(updateNfqwsPanelConfig(enabled, draft, "ttl").daemon?.quic_video_priority).toBe(false)
})

test("IP observation changes only IP flags, even for an incomplete domain rule", () => {
  const draft = draftOf(config)
  expect(draft.ipEnabled).toBe(false)
  expect(draft.observeOnly).toBe(false)
  const next = updateNfqwsPanelConfig(
    config,
    { ...draft, ipEnabled: true, observeOnly: true },
    "probe"
  )
  expect(next).toEqual({
    ...config,
    tunnel_probe: {
      ...config.tunnel_probe,
      ip_enabled: true,
      ip_observe_only: true,
    },
  })
  expect(next.route).toBeUndefined()
  expect(next.lists).toBeUndefined()
})
test("registry is the default; opting out does not touch the applied group or IP policy", () => {
  const saved = {
    ...config,
    tunnel_probe: {
      ...config.tunnel_probe,
      require_registry_confirmation: undefined,
      ip_enabled: true,
      ip_observe_only: true,
    },
    route: {
      rules: [{ id: "probe", list: ["manual"], outbound: "awg_bound" }],
    },
  }
  const draft = draftOf(saved)
  expect(draft.requireRegistryConfirmation).toBe(true)
  const next = updateNfqwsPanelConfig(
    saved,
    { ...draft, requireRegistryConfirmation: false },
    "probe"
  )
  expect(next).toEqual({
    ...saved,
    tunnel_probe: {
      ...saved.tunnel_probe,
      require_registry_confirmation: false,
    },
  })
  expect(draftOf(next).requireRegistryConfirmation).toBe(false)
  const restored = updateNfqwsPanelConfig(next, draft, "probe")
  expect(restored.tunnel_probe?.require_registry_confirmation).toBe(true)
  expect(restored.route).toBe(saved.route)
})

test("TTL and probe drafts never submit each other or reset a group route", () => {
  const saved = {
    ...config,
    route: {
      rules: [{ id: "original", list: ["manual"], outbound: "awg_bound" }],
    },
  }
  const both = { ...draftOf(saved), ttlBypassEnabled: false, ipEnabled: true }
  expect(updateNfqwsPanelConfig(saved, both, "ttl")).toEqual({
    ...saved,
    daemon: { ttl_bypass_enabled: false },
  })
  const probe = updateNfqwsPanelConfig(saved, both, "probe")
  expect(probe.daemon).toBe(saved.daemon)
  expect(probe.route).toBe(saved.route)
  expect(probe.tunnel_probe?.ip_observe_only).toBe(false)
})
