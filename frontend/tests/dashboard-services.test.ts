import { afterEach, expect, test } from "bun:test"

import {
  dashboardServiceIntervals,
  saveLightweightDashboard,
  readLightweightDashboard,
  fetchDashboardNfqws,
  nfqwsServiceKey,
} from "../src/api/dashboard-services"
import { routerMetricsQueryOptions } from "../src/components/overview/router-info-model"
import { startPanelTiming } from "../src/lib/config-apply-timing"

const originalFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = originalFetch
})

function serviceReplies(status = 200) {
  const calls: string[] = []
  globalThis.fetch = (async (input, init) => {
    calls.push(String(input))
    expect(init?.method).toBe("GET")
    expect(init?.cache).toBe("no-store")
    const code = calls.length === 1 ? status : 200
    return Response.json(
      code === 200
        ? {
            installed: true,
            process_running: true,
            queue_active: false,
            running: false,
            strategies: [{ content: "editor state" }],
          }
        : { error: "offline fixture" },
      { status: code }
    )
  }) as typeof fetch
  return calls
}

test("dashboard uses the short read and cannot replace the editor cache", async () => {
  const calls = serviceReplies()
  expect(nfqwsServiceKey).toEqual(["nfqws", "service"])
  expect(await fetchDashboardNfqws()).toEqual({
    installed: true,
    running: false,
  })
  expect(calls).toEqual(["/api/nfqws/service"])
})

test("legacy daemon fallback on 404 retains no editor data", async () => {
  const calls = serviceReplies(404)
  expect(await fetchDashboardNfqws()).toEqual({
    installed: true,
    running: false,
  })
  expect(calls).toEqual(["/api/nfqws/service", "/api/nfqws"])
})

for (const status of [401, 403, 429, 503]) {
  test(`no heavy fallback on ${status}`, async () => {
    const calls = serviceReplies(status)
    await expect(fetchDashboardNfqws()).rejects.toMatchObject({ status })
    expect(calls).toEqual(["/api/nfqws/service"])
  })
}

test("lightweight mode cuts three steady dashboard polls from 22/min to 7/min", () => {
  function pollsPerMinute(lightweight: boolean) {
    const { transports, nfqws } = dashboardServiceIntervals(lightweight)
    const metrics = Number(
      routerMetricsQueryOptions(lightweight).refetchInterval
    )
    return 60_000 / transports + 60_000 / nfqws + 60_000 / metrics
  }
  expect(pollsPerMinute(false)).toBe(22)
  expect(pollsPerMinute(true)).toBe(7)
})

test("explicit browser choice persists; blocked storage is harmless", () => {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "localStorage")
  const data = new Map<string, string>()
  try {
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      value: {
        getItem: (key: string) => data.get(key),
        setItem: (key: string, value: string) => data.set(key, value),
      },
    })
    expect(readLightweightDashboard(128)).toBe(true)
    expect(readLightweightDashboard(256)).toBe(readLightweightDashboard())
    expect(readLightweightDashboard(0)).toBe(readLightweightDashboard())
    for (const enabled of [true, false]) {
      saveLightweightDashboard(enabled)
      expect(readLightweightDashboard()).toBe(enabled)
      expect(readLightweightDashboard(64)).toBe(enabled)
    }
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      get() {
        throw new Error("disabled")
      },
    })
    saveLightweightDashboard(true)
    expect(typeof readLightweightDashboard()).toBe("boolean")
  } finally {
    if (descriptor)
      Object.defineProperty(globalThis, "localStorage", descriptor)
    else Reflect.deleteProperty(globalThis, "localStorage")
  }
})

test("normal and lightweight service intervals", () => {
  expect(dashboardServiceIntervals(false)).toEqual({
    transports: 5000,
    nfqws: 10000,
  })
  expect(dashboardServiceIntervals(true)).toEqual({
    transports: 15000,
    nfqws: 30000,
  })
})

test("timing stores only the latest local duration and never breaks a login", () => {
  for (const op of ["login", "auth-status"] as const) {
    const name = "keen-pbr:" + op
    startPanelTiming(op)()
    startPanelTiming(op)()
    const entries = performance.getEntriesByName(name)
    expect(entries).toHaveLength(1)
    expect(entries[0].duration).toBeGreaterThanOrEqual(0)
    performance.clearMeasures(name)
    const broken = {
      now() {
        throw new Error("disabled")
      },
    } as unknown as Performance
    expect(() => startPanelTiming(op, broken)()).not.toThrow()
  }
})
