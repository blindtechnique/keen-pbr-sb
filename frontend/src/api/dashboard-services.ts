import { getNfqws, getNfqwsService } from "@/api/generated/keen-api"
import i18n from "@/i18n"

const preferenceKey = "keen-pbr:lightweight-dashboard"

// This preference only affects this browser. Never infer capacity from the CPU.
export function readLightweightDashboard(routerMemoryMb?: number) {
  try {
    const saved = globalThis.localStorage?.getItem(preferenceKey)
    if (saved === "1" || saved === "0") return saved === "1"
  } catch {
    // A private window may deny storage access.
  }
  if (routerMemoryMb && routerMemoryMb > 0 && routerMemoryMb <= 128) return true
  return (
    (
      globalThis.navigator as
        | (Navigator & { connection?: { saveData?: boolean } })
        | undefined
    )?.connection?.saveData === true
  )
}

export function saveLightweightDashboard(enabled: boolean) {
  try {
    globalThis.localStorage?.setItem(preferenceKey, enabled ? "1" : "0")
  } catch {
    // The React state still works until the user leaves this page.
  }
}

export function dashboardServiceIntervals(
  saveData = readLightweightDashboard()
) {
  return saveData
    ? { transports: 15_000, nfqws: 30_000 }
    : { transports: 5_000, nfqws: 10_000 }
}

export const nfqwsServiceKey = ["nfqws", "service"] as const

export async function fetchDashboardNfqws(signal?: AbortSignal) {
  const request = { signal, cache: "no-store" as const }
  // An old daemon may be serving a tab that survived a package rollback.
  // Never retry authentication errors, timeouts, or 5xx via the heavy path.
  const response = await getNfqwsService(request).catch((error: unknown) => {
    if (
      typeof error !== "object" ||
      !error ||
      !("status" in error) ||
      error.status !== 404
    )
      throw error
    return getNfqws(request)
  })
  const { installed, running } = response.data
  if (typeof installed !== "boolean" || typeof running !== "boolean") {
    throw new Error(i18n.t("observer.invalidNfqws"))
  }
  return { installed, running }
}
