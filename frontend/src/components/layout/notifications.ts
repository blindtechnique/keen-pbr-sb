import type {
  ConfigStateResponseListRefreshState,
  HealthResponse,
  SubscriptionNotice,
  ProbeNotice,
} from "@/api/generated/model"
import type { NfqwsUpdateStatus } from "@/api/nfqws"
import { presentNotificationMessage } from "@/components/layout/notification-message"
import { presentSubscriptionNotice } from "@/components/layout/subscription-notices"
import { isRuntimeTransitionProgress } from "@/components/layout/runtime-transition-message"

export type SoftwareUpdateResponse = {
  available?: boolean
  latest?: string
}

export type Notice = {
  id: string
  level: "error" | "warning" | "info"
  text: string
  title?: string
  details?: string
  href?: string
  actionLabel?: string
  timestamp?: string
  readOnOpen?: boolean
}

type Translate = (key: string, options?: Record<string, unknown>) => string

export type NotificationCurrentState = {
  probeNotices?: readonly ProbeNotice[]
  service?: Pick<HealthResponse, "build" | "commit" | "runtime_state">
}

type RuntimeIncidentFamily = "meta-udp443" | "ppe-deoffload"

const MAX_NOTICES = 20

const LEGACY_INTERNAL_RECOVERY_PREFIXES = [
  "safe_exec_pipe_input cmd=",
  "safe_exec_pipe_failed cmd=",
  "Best-effort conntrack cleanup failed",
  "iptables dispatcher chains are missing; recreating the firewall scaffold",
  "Restoring vanished managed route",
] as const

const LEGACY_TRANSIENT_FIREWALL_MARKERS = [
  "(rule: COMMIT)",
  "xtables lock",
  "temporarily unavailable",
  "Device or resource busy",
  "failed to inspect live iptables dispatcher",
  "live iptables generation changed while preparing apply",
  "failed to synchronize live iptables",
] as const

const LEGACY_KEENETIC_REMOTE_ACCESS_INCOMPATIBILITY =
  "Cannot reconcile remote-access firewall state: remote access is unavailable with the Keenetic authentication provider because router credentials would traverse plaintext WAN HTTP"

const SAFE_SRS_CONVERSION =
  /^List '[^'\r\n]+': SRS import is lossy: (?:mapped [1-9]\d* exact domain\(s\) to keen-pbr root-and-subdomain semantics|skipped [1-9]\d* unsupported condition\(s\))(?:; (?:mapped [1-9]\d* exact domain\(s\) to keen-pbr root-and-subdomain semantics|skipped [1-9]\d* unsupported condition\(s\)))*$/

const SERVICE_START =
  /^(\S+ \S+)\s+keen-pbr\s+\S+\s+\(build\s+([^,)]+)(?:,\s+commit\s+([^)]+))?\)\s+starting(?:,|$)/

function runtimeIncidentFamily(text: string): RuntimeIncidentFamily | null {
  if (
    text.startsWith("Meta/WhatsApp UDP/443 policy state is degraded:") ||
    text.startsWith("Meta/WhatsApp messages-first recovery remains degraded:")
  ) {
    return "meta-udp443"
  }
  if (text.startsWith("PPE de-offload reconciliation degraded:")) {
    return "ppe-deoffload"
  }
  return null
}

// A restart creates a new incident-latch generation. Match the start marker to
// the machine-readable build/commit currently served over SSE before treating
// an older Meta/PPE line as history; a marker from some previous binary is not
// recovery evidence. Current-process incidents remain visible.
function currentProcessStartIndex(
  lines: readonly string[],
  state: NotificationCurrentState | undefined
): number | undefined {
  const service = state?.service
  if (!service || service.runtime_state !== "running") return undefined

  for (let index = lines.length - 1; index >= 0; index -= 1) {
    const match = lines[index]?.match(SERVICE_START)
    if (!match) continue
    const [, , build, commit] = match
    if (build.trim() !== service.build.trim()) continue

    const currentCommit = service.commit?.trim()
    if (
      currentCommit &&
      currentCommit !== "unknown" &&
      commit?.trim() !== currentCommit
    ) {
      continue
    }
    return index
  }
  return undefined
}

function runtimeIncidentIsResolved(
  lineIndex: number,
  currentProcessStart: number | undefined
): boolean {
  // Both positions belong to the same ordered tail returned by the router.
  // Comparing indices remains correct across browser/router time zones and
  // across a router clock correction between the incident and restart.
  return currentProcessStart !== undefined && lineIndex < currentProcessStart
}

function isDiagnosticOnlyMessage(text: string): boolean {
  // IPv4-only is a supported mode, including when Keenetic's IPv6 component
  // is disabled. Older releases incorrectly logged these exact fallbacks as
  // errors. Keep their journal entries, not false alarms in the bell.
  if (
    text === "IPv6 disabled in the configuration; running IPv4-only" ||
    text ===
      "IPv6 is not supported by this system; continuing in IPv4-only mode" ||
    text ===
      "IPv6 iptables backend is unavailable; skipping IPv6 firewall state and continuing IPv4-only"
  ) {
    return true
  }

  // Current builds normalize this old incompatible desired state to durable
  // `enabled: false` and then verify that both owned WAN chains are absent.
  // Keep the historical line in the downloadable log, but do not keep showing
  // a resolved compatibility condition in the bell. A real cleanup failure
  // has different text and remains actionable below.
  if (text === LEGACY_KEENETIC_REMOTE_ACCESS_INCOMPATIBILITY) {
    return true
  }

  // Exact-domain widening and unsupported destination alternatives are
  // successful, bounded SRS conversions. New builds log them at info level;
  // filter historical warning lines as well. Complete skipped rules and
  // invalid domain values remain visible as actionable incidents.
  if (SAFE_SRS_CONVERSION.test(text)) {
    return true
  }

  if (
    LEGACY_INTERNAL_RECOVERY_PREFIXES.some((prefix) => text.startsWith(prefix))
  ) {
    return true
  }

  // A rules-only firewall refresh declining and streaming the lists instead
  // is the designed fallback, and the very apply that logged the line
  // performed the repair. Current builds log the routine causes (an NDMS
  // netfilter rebuild) at info level and use different wording
  // ("unexpected refusal") for causes that deserve the bell; these two
  // prefixes are what older builds wrote at warn for both, so they are
  // history, not a claim about the present.
  if (
    text.startsWith("Set-reusing firewall refresh is not possible") ||
    text.startsWith("Set-reusing firewall refresh was refused by the backend")
  ) {
    return true
  }

  if (
    text.startsWith("Runtime iproute and firewall refresh failed:") ||
    text.startsWith("Error rebuilding routing/firewall after urltest change:")
  ) {
    return LEGACY_TRANSIENT_FIREWALL_MARKERS.some((marker) =>
      text.includes(marker)
    )
  }

  return (
    (text.startsWith("Firewall retry ") && text.includes(" failed:")) ||
    (text.startsWith("Urltest '") && text.includes(" was rolled back;"))
  )
}

// Which lists a refresh-outcome warning is about, or null when the line is not
// a refresh outcome at all.
//
// Deliberately narrow. "List 'x': could not persist refresh failure status"
// also names a list, but its truth is not what last_error records - that
// warning fires precisely when the daemon could not write last_error, so
// clearing it against an empty state would hide the one failure that erased
// its own evidence.
export function listsInRefreshOutcome(text: string): string[] | null {
  const single = text.match(/^List '([^']+)': failed to refresh /)
  if (single) {
    return [single[1]]
  }
  if (!text.startsWith("Lists refresh")) {
    return null
  }
  const summary = text.match(/list\(s\): (.+)$/)
  if (!summary) {
    return null
  }
  const names = summary[1]
    .split(",")
    .map((name) => name.trim())
    .filter(Boolean)
  return names.length > 0 ? names : null
}

// A logged warning records a moment; a notification claims something is wrong
// at this one. For list refresh the daemon publishes the current answer per
// list, and the schema is explicit that last_error is "omitted after a
// successful attempt" - so a warning about a list the daemon now reports as
// healthy is history. This is the same source the Lists page already trusts,
// which is why that page stayed silent while the bell kept accusing.
export function refreshOutcomeIsResolved(
  names: readonly string[],
  state: ConfigStateResponseListRefreshState | undefined
): boolean {
  if (!state) {
    return false
  }
  // A name the daemon no longer reports is not evidence of recovery: the map
  // carries only URL-backed lists still present in the returned config.
  return names.every((name) => {
    const entry = state[name]
    return entry !== undefined && !entry.last_error?.trim()
  })
}

export function collectNotices(
  lines: string[],
  softwareUpdate: SoftwareUpdateResponse | undefined,
  nfqwsUpdate: NfqwsUpdateStatus | undefined,
  listRefreshState: ConfigStateResponseListRefreshState | undefined,
  lineIds: readonly string[],
  dismissedIds: ReadonlySet<string>,
  t: Translate,
  currentState?: NotificationCurrentState,
  subscriptionNotices: readonly SubscriptionNotice[] = []
): Notice[] {
  const notices: Notice[] = []
  const seenRuntimeIncidents = new Set<RuntimeIncidentFamily>()
  const currentProcessStart = currentProcessStartIndex(lines, currentState)

  addSyntheticNotice(
    notices,
    softwareUpdate?.available && softwareUpdate.latest
      ? {
          id: `system-update-${softwareUpdate.latest}`,
          level: "info",
          text: t("notifications.updateAvailable", {
            version: softwareUpdate.latest,
          }),
        }
      : undefined,
    dismissedIds
  )

  const nfqwsInstalled =
    nfqwsUpdate?.installed ??
    Boolean(nfqwsUpdate?.current && nfqwsUpdate.current.trim())
  addSyntheticNotice(
    notices,
    nfqwsInstalled && nfqwsUpdate?.available && nfqwsUpdate.latest
      ? {
          id: `nfqws-update-${nfqwsUpdate.latest}`,
          level: "info",
          text: t("notifications.nfqwsUpdateAvailable", {
            version: nfqwsUpdate.latest,
          }),
        }
      : undefined,
    dismissedIds
  )

  for (const { id, outbound, domains, ips } of currentState?.probeNotices ??
    []) {
    if (!domains && !ips) continue
    const domainCount = t("notifications.probeDomains", { count: domains })
    const ipCount = t("notifications.probeIps", { count: ips })
    const items =
      domains && ips
        ? t("notifications.probeBoth", { domains: domainCount, ips: ipCount })
        : domains
          ? domainCount
          : ipCount
    addSyntheticNotice(
      notices,
      {
        id,
        level: "info",
        title: t("notifications.probeTitle"),
        text: outbound
          ? t("notifications.probeRouted", { outbound, items })
          : t("notifications.probeOther", { items }),
        actionLabel: t("notifications.probeOpen"),
        href: "/nfqws?tab=probe",
        readOnOpen: true,
      },
      dismissedIds
    )
  }

  for (const subscription of subscriptionNotices) {
    addSyntheticNotice(
      notices,
      presentSubscriptionNotice(subscription, t),
      dismissedIds
    )
  }

  // Newest first: the tail of the file is the most recent.
  for (let index = lines.length - 1; index >= 0; index -= 1) {
    if (notices.length >= MAX_NOTICES) {
      break
    }
    const line = lines[index]
    const match = line.match(/^(\S+ \S+)\s+\[([EW])\]\s+(.*)$/)
    if (!match) {
      continue
    }
    const [, timestamp, marker, text] = match
    // The durable unread batch supersedes this warning. Do not resurrect
    // a read batch from yesterday's log or count the same write twice.
    if (/^Tunnel probe routed \d+ host\(s\) through '/.test(text)) continue
    // Old releases logged leaving broken as WARN. A requested restart is
    // progress, not proof of a fresh failure or of completed recovery. Leave
    // routine progress in the journal without producing a new bell notice.
    if (isRuntimeTransitionProgress(text)) continue
    // Older builds recorded automatic recovery as warnings/errors. Keep those
    // historical details in the downloadable journal without showing them as
    // current, actionable notifications after an upgrade.
    if (isDiagnosticOnlyMessage(text)) {
      continue
    }
    // Meta/PPE reconcilers already latch one operational incident, but a log
    // tail spans restarts and therefore may contain many copies. Keep only the
    // newest current copy per subsystem. Neither current API state is strong
    // enough to clear a same-process line: Meta has no public owned-graph
    // health, while PPE timestamps cannot be safely correlated with local log
    // text across router/browser time zones. A matching later daemon start is
    // the only current-process boundary proven by the same journal clock.
    const incidentFamily = runtimeIncidentFamily(text)
    if (incidentFamily) {
      if (seenRuntimeIncidents.has(incidentFamily)) continue
      seenRuntimeIncidents.add(incidentFamily)
      if (runtimeIncidentIsResolved(index, currentProcessStart)) {
        continue
      }
    }
    // Already fixed: the daemon's current per-list state outranks what the log
    // remembers about a night when it was broken.
    const refreshedLists = listsInRefreshOutcome(text)
    if (
      refreshedLists &&
      refreshOutcomeIsResolved(refreshedLists, listRefreshState)
    ) {
      continue
    }
    // The log keeps its history; dismissing only hides what was already read.
    const id = lineIds[index] ?? `${timestamp}-${index}`
    if (dismissedIds.has(id)) {
      continue
    }
    const level = marker === "E" ? "error" : "warning"
    notices.push({
      id,
      level,
      ...presentNotificationMessage(text, level, t),
      timestamp,
    })
  }

  return notices
}

function addSyntheticNotice(
  notices: Notice[],
  notice: Notice | undefined,
  dismissedIds: ReadonlySet<string>
) {
  if (notice && notices.length < MAX_NOTICES && !dismissedIds.has(notice.id)) {
    notices.push(notice)
  }
}
