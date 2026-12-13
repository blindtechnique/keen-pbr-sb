// A single local User Timing entry, with no draft, URL or response data.
const name = "keen-pbr:apply"

export function startApplyTiming(clock = globalThis.performance) {
  const start = clock?.now?.()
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
