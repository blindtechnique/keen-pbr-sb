import { expect, test } from "bun:test"
import {
  validRouteWindow,
  utcOffset,
  routeWindowParts,
} from "@/lib/route-window"
import {
  normalizeRouteRuleDraft,
  toRouteRuleDraft,
  areRouteRulesSemanticallyEqual,
} from "@/pages/routing-rules-utils"
import { deviceRuleAddress } from "@/lib/device-vpn"

test("route schedule survives edits but is not a permanent VPN assignment", () => {
  const base = { src_addr: "192.0.2.1/32", outbound: "vpn" }
  expect(deviceRuleAddress(base)).toBe("192.0.2.1")
  expect(
    normalizeRouteRuleDraft(toRouteRuleDraft(base)).active_window
  ).toBeUndefined()
  const rule = { ...base, active_window: "57@23:30-01:30-02:00" }
  expect(validRouteWindow(rule.active_window)).toBe(true)
  expect(deviceRuleAddress(rule)).toBeUndefined()
  expect(areRouteRulesSemanticallyEqual([base], [rule])).toBe(false)
  const draft = toRouteRuleDraft(rule)
  expect(
    normalizeRouteRuleDraft({ ...draft, displayName: "TV" }).active_window
  ).toEqual(rule.active_window)
  expect(routeWindowParts(draft.activeWindow)?.days).toBe("57")
  expect(utcOffset(345)).toBe("+05:45")
  expect(utcOffset(-210)).toBe("-03:30")
  for (const bad of [
    "@11:00-20:00+01:00",
    "11@11:00-20:00+03:00",
    "1@24:00-10:00+00:00",
    "2@10:00-10:00+00:00",
    "2@10:00-11:00-12:30",
  ])
    expect(validRouteWindow(bad)).toBe(false)
})
