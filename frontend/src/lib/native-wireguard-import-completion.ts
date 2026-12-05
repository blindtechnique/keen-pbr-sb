import type {
  getConfigResponse,
  getNdmsInterfaceInventoryResponse,
  getTransportConfigResponse,
} from "@/api/generated/keen-api"
import {
  TransportSpecType,
  type NdmsTunnelInterface,
  type Outbound,
  type TransportSpec,
} from "@/api/generated/model"
import { kernelInterfaceKind } from "@/lib/kernel-interface-kind"

export type NativeWireGuardImportedIdentity = Readonly<{
  firmwareInterface: string
  kernelInterface: string
  kind: "wireguard" | "amnezia_wireguard"
}>

export type NativeWireGuardImportCompletionPlan = Readonly<{
  tag: string
  displayName: string
  createOutbound: boolean
  strictEnforcement?: boolean
  autoStart: boolean
  geoMode?: TransportSpec["geo_mode"]
  countryCode?: string
  country?: string
  endpointHost?: string
  identity?: NativeWireGuardImportedIdentity
}>

type ActiveImportCompletionHandler = (
  identity: NativeWireGuardImportedIdentity | null
) => boolean

let activeHandler:
  | Readonly<{
      token: symbol
      handle: ActiveImportCompletionHandler
    }>
  | undefined

let stagedPlan: NativeWireGuardImportCompletionPlan | undefined
// One timer per submission, even when that submission gains an identity.
let backgroundAttempt:
  | Pick<NativeWireGuardImportCompletionPlan, "tag" | "displayName">
  | undefined
const COMPLETION_PLAN_KEY = "keen-pbr.native-wireguard-import-completion.v1"
const completionListeners = new Set<() => void>()
const notifyCompletion = () => completionListeners.forEach((notify) => notify())

const parseIdentity = (
  value: unknown
): NativeWireGuardImportedIdentity | undefined => {
  if (!value || typeof value !== "object") return undefined
  const identity = value as Record<string, unknown>
  if (
    typeof identity.firmwareInterface !== "string" ||
    !/^Wireguard(?:[0-9]|[1-9][0-9]|1[01][0-9]|12[0-6])$/.test(
      identity.firmwareInterface
    ) ||
    typeof identity.kernelInterface !== "string" ||
    !identity.kernelInterface.trim() ||
    (identity.kind !== "wireguard" && identity.kind !== "amnezia_wireguard")
  )
    return undefined
  return {
    firmwareInterface: identity.firmwareInterface,
    kernelInterface: identity.kernelInterface.trim(),
    kind: identity.kind,
  }
}

/**
 * One Sonner entry follows the import across the modal, page recovery and the
 * atomic tracker + route apply. The successful apply replaces this loading
 * toast only after transport-manager has restarted and acknowledged the new
 * revision.
 */
export const NATIVE_WIREGUARD_IMPORT_PROGRESS_TOAST_ID =
  "native-wireguard-import-progress"

const completionStorage = (): Storage | undefined => {
  try {
    return typeof window === "undefined" ? undefined : window.sessionStorage
  } catch {
    return undefined
  }
}

const parseStoredPlan = (
  raw: string | null
): NativeWireGuardImportCompletionPlan | undefined => {
  if (!raw) return undefined
  try {
    const value = JSON.parse(raw) as Record<string, unknown>
    if (
      value.version !== 1 ||
      typeof value.tag !== "string" ||
      typeof value.displayName !== "string" ||
      typeof value.createOutbound !== "boolean" ||
      typeof value.autoStart !== "boolean"
    ) {
      return undefined
    }
    return {
      tag: value.tag,
      displayName: value.displayName,
      createOutbound: value.createOutbound,
      strictEnforcement:
        typeof value.strictEnforcement === "boolean"
          ? value.strictEnforcement
          : undefined,
      autoStart: value.autoStart,
      geoMode:
        value.geoMode === "auto" ||
        value.geoMode === "manual" ||
        value.geoMode === "disabled"
          ? value.geoMode
          : undefined,
      countryCode:
        typeof value.countryCode === "string" ? value.countryCode : undefined,
      country: typeof value.country === "string" ? value.country : undefined,
      endpointHost:
        typeof value.endpointHost === "string" ? value.endpointHost : undefined,
      identity: parseIdentity(value.identity),
    }
  } catch {
    return undefined
  }
}

/**
 * The import dialog and the page-level bodyless recovery worker live in
 * separate React branches. Keep a same-document hand-off so a recovery that
 * finishes while the dialog is still open can use the alias/country already
 * entered there. The non-secret completion plan is retained in this document
 * even if the modal closes, so the page-level recovery worker does not replace
 * the user's alias/route/country choices with a technical WireguardN fallback.
 */
export function registerActiveNativeWireGuardImportCompletion(
  handle: ActiveImportCompletionHandler
): () => void {
  const token = Symbol("native-wireguard-import-completion")
  activeHandler = { token, handle }
  notifyCompletion()
  return () => {
    if (activeHandler?.token === token) {
      activeHandler = undefined
      notifyCompletion()
    }
  }
}

export function offerNativeWireGuardImportCompletion(
  identity: NativeWireGuardImportedIdentity
): boolean {
  return activeHandler?.handle(identity) === true
}

export function cancelActiveNativeWireGuardImportCompletion(): void {
  activeHandler?.handle(null)
}

export function stageNativeWireGuardImportCompletion(
  plan: NativeWireGuardImportCompletionPlan
): void {
  backgroundAttempt = undefined
  storePlan({
    ...plan,
    displayName: plan.displayName.trim(),
    endpointHost: plan.endpointHost?.trim() || undefined,
  })
}

function storePlan(plan: NativeWireGuardImportCompletionPlan) {
  stagedPlan = plan
  try {
    completionStorage()?.setItem(
      COMPLETION_PLAN_KEY,
      JSON.stringify({ version: 1, ...stagedPlan })
    )
  } catch {
    // Same-document completion remains available when storage is disabled.
  }
  notifyCompletion()
}

export function rememberNativeWireGuardImportedIdentity(
  identity: NativeWireGuardImportedIdentity
): void {
  const plan = readStagedNativeWireGuardImportCompletion()
  if (
    !plan ||
    (plan.identity?.firmwareInterface === identity.firmwareInterface &&
      plan.identity.kernelInterface === identity.kernelInterface &&
      plan.identity.kind === identity.kind)
  )
    return
  storePlan({ ...plan, identity })
}

/** Resume the non-secret panel step even after the native WAL has retired. */
export function readBackgroundNativeWireGuardImportCompletion() {
  if (activeHandler) return undefined
  const plan = readStagedNativeWireGuardImportCompletion()
  if (!plan) return undefined
  return (backgroundAttempt ??= {
    tag: plan.tag,
    displayName: plan.displayName,
  })
}

export function subscribeNativeWireGuardImportCompletion(
  listener: () => void
): () => void {
  completionListeners.add(listener)
  return () => {
    completionListeners.delete(listener)
  }
}

export function readStagedNativeWireGuardImportCompletion():
  | NativeWireGuardImportCompletionPlan
  | undefined {
  if (!stagedPlan) {
    try {
      stagedPlan = parseStoredPlan(
        completionStorage()?.getItem(COMPLETION_PLAN_KEY) ?? null
      )
    } catch {
      stagedPlan = undefined
    }
  }
  // Immutable snapshot: an async recovery must not consume a replacement
  // import, even if the user reused the same technical tag.
  return stagedPlan
}

export function clearStagedNativeWireGuardImportCompletion(
  expectedTag?: string
): void {
  const current = readStagedNativeWireGuardImportCompletion()
  if (expectedTag && current?.tag !== expectedTag) return
  backgroundAttempt = undefined
  stagedPlan = undefined
  try {
    completionStorage()?.removeItem(COMPLETION_PLAN_KEY)
  } catch {
    // The in-memory plan is already cleared.
  }
  notifyCompletion()
}

export function buildStagedNativeWireGuardTransport(
  plan: NativeWireGuardImportCompletionPlan,
  identity: NativeWireGuardImportedIdentity
): TransportSpec {
  return {
    tag: plan.tag,
    display_name: plan.displayName,
    type: TransportSpecType.native,
    interface: identity.kernelInterface,
    auto_start: plan.autoStart,
    geo_mode: plan.geoMode ?? "disabled",
    country_code: plan.countryCode,
    country: plan.country,
  }
}

/**
 * A completed import can outlive its HTTP response: the durable recovery route
 * then truthfully answers `no_work` because its WAL has already been retired.
 * Reconnect the still-staged, non-secret UI plan only to one exact newly
 * panel-owned inventory row with the alias Keenetic accepted. Existing tracked
 * interfaces and ambiguous duplicate labels are deliberately excluded.
 */
export function findStagedNativeWireGuardImportIdentity(
  plan: NativeWireGuardImportCompletionPlan,
  interfaces: readonly NdmsTunnelInterface[],
  trackedKernelInterfaces: readonly string[]
): NativeWireGuardImportedIdentity | undefined {
  const tracked = new Set(
    trackedKernelInterfaces.map((value) => value.trim()).filter(Boolean)
  )
  const matches = interfaces.filter((item) => {
    const kernelInterface = item.kernel_name?.trim()
    return (
      (plan.identity
        ? item.firmware_interface_name === plan.identity.firmwareInterface &&
          kernelInterface === plan.identity.kernelInterface &&
          item.kind === plan.identity.kind
        : item.label.trim() === plan.displayName) &&
      /^Wireguard(?:[0-9]|[1-9][0-9]|1[01][0-9]|12[0-6])$/.test(
        item.firmware_interface_name
      ) &&
      Boolean(kernelInterface) &&
      !tracked.has(kernelInterface ?? "") &&
      item.native_mutation.ownership_state === "panel_owned_active" &&
      (item.kind === "wireguard" || item.kind === "amnezia_wireguard")
    )
  })
  if (matches.length !== 1) return undefined
  const match = matches[0]!
  return {
    firmwareInterface: match.firmware_interface_name,
    kernelInterface: match.kernel_name!.trim(),
    kind: match.kind === "wireguard" ? "wireguard" : "amnezia_wireguard",
  }
}

/** A lost apply response must not cause a second create or a false failure. */
export function stagedNativeWireGuardLinkState(
  plan: NativeWireGuardImportCompletionPlan,
  identity: Pick<NativeWireGuardImportedIdentity, "kernelInterface">,
  transports: readonly TransportSpec[],
  outbounds: readonly Outbound[]
): "create" | "complete" | "conflict" {
  const transport = transports.find((item) => item.tag === plan.tag)
  const outbound = outbounds.find((item) => item.tag === plan.tag)
  const trackerMatches =
    transport?.type === TransportSpecType.native &&
    transport.interface === identity.kernelInterface
  const routeMatches =
    outbound?.type === "interface" &&
    outbound.interface === identity.kernelInterface
  if (trackerMatches && (!plan.createOutbound || routeMatches))
    return "complete"
  if (
    transport ||
    (plan.createOutbound && outbound) ||
    transports.some((item) => item.interface === identity.kernelInterface) ||
    (plan.createOutbound &&
      outbounds.some(
        (item) =>
          item.type === "interface" &&
          item.interface === identity.kernelInterface
      ))
  )
    return "conflict"
  return "create"
}

type Refetch<T> = () => Promise<{ isError: boolean; data?: T }>

/** After a lost reply the panel may already have BOTH sides of the link.
 * Acknowledge that read-only result before consulting the slower NDMS cache.
 * Only inventory evidence can authorize resuming an unfinished import.
 */
export async function reconnectStagedNativeWireGuardImport(
  read: {
    transports: Refetch<getTransportConfigResponse>
    config: Refetch<getConfigResponse>
    inventory: Refetch<getNdmsInterfaceInventoryResponse>
  },
  onSaved: (transport: TransportSpec) => void,
  onIdentity: (
    identity: NativeWireGuardImportedIdentity
  ) => Promise<boolean | undefined>
): Promise<boolean | undefined> {
  const plan = readStagedNativeWireGuardImportCompletion()
  if (!plan) return false
  const [configured, config] = await Promise.all([
    read.transports(),
    read.config(),
  ])
  if (
    readStagedNativeWireGuardImportCompletion() !== plan ||
    configured.isError ||
    configured.data?.status !== 200
  )
    return undefined

  const transports = configured.data.data
  const savedConfig =
    !config.isError &&
    config.data?.status === 200 &&
    config.data.data.is_draft === false
      ? config.data.data.config
      : undefined
  // An open dialog still owns its hand-off. Background work must wait for
  // an authoritative configuration, not act on a draft or stale query data.
  if (!activeHandler && !savedConfig) return undefined
  const tracker = transports.find((item) => item.tag === plan.tag)
  // Older plans may lack a confirmed identity. In that case require the
  // exact alias as well as the tag and a firmware WireGuard interface.
  if (
    !activeHandler &&
    savedConfig &&
    tracker?.type === TransportSpecType.native &&
    (plan.identity
      ? tracker.interface === plan.identity.kernelInterface
      : tracker.display_name?.trim() === plan.displayName &&
        kernelInterfaceKind(tracker.interface) === "firmwareWg") &&
    stagedNativeWireGuardLinkState(
      plan,
      { kernelInterface: tracker.interface },
      transports,
      savedConfig.outbounds ?? []
    ) === "complete"
  ) {
    clearStagedNativeWireGuardImportCompletion(plan.tag)
    onSaved(tracker)
    return true
  }

  const inventory = await read.inventory()
  if (
    readStagedNativeWireGuardImportCompletion() !== plan ||
    inventory.isError ||
    inventory.data?.status !== 200 ||
    !inventory.data.data.available
  )
    return undefined
  const identity = findStagedNativeWireGuardImportIdentity(
    plan,
    inventory.data.data.interfaces,
    transports
      .filter(
        (item) =>
          item.type === TransportSpecType.native && item.tag !== plan.tag
      )
      .map((item) => item.interface)
  )
  return identity ? onIdentity(identity) : undefined
}
