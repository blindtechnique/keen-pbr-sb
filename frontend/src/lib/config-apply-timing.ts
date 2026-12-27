// One browser-local duration per operation. Never include a URL, identity,
// request contents or response data; instrumentation must not block a login.
export function startApplyTiming(clock = globalThis.performance) {
  return startPanelTiming("apply", clock)
}

export function startPanelTiming(
  operation: "apply" | "auth-status" | "login",
  clock = globalThis.performance
) {
  const name = `keen-pbr:${operation}`
  let start: number | undefined
  try {
    start = clock?.now?.()
  } catch {
    // User Timing can be unavailable in a restricted webview.
  }
  return () => {
    if (start === undefined) return
    try {
      clock.clearMeasures(name)
      clock.measure(name, { start })
    } catch {
      // Older browsers may not implement User Timing Level 3.
    }
  }
}
