import type { CatalogPreset, CatalogSelectionMode } from "@/pages/catalog-model"
import type {
  CatalogSetupIntent,
  CatalogSetupMode,
} from "@/api/generated/model"

export type {
  CatalogSetupDnsMode,
  CatalogSetupIntent,
  CatalogSetupMode,
} from "@/api/generated/model"

export function resolveCatalogDestination(
  selectedDestination: string,
  outboundTags: readonly string[],
  directDestination: string
): string {
  if (selectedDestination === directDestination) return directDestination
  if (selectedDestination) {
    return outboundTags.includes(selectedDestination) ? selectedDestination : ""
  }
  return ""
}

interface CreateCatalogSetupIntentOptions {
  readonly presets: readonly CatalogPreset[]
  readonly selectedIds: ReadonlySet<string>
  readonly selectionMode: CatalogSelectionMode
  readonly destination: string
  readonly directDestination: string
  readonly sourceDetour: string
  readonly combinedDisplayName: string
  readonly dnsChoice?: string
}

/**
 * Build the user's typed intent only. Catalogue payloads, technical IDs,
 * placement and config mutation remain server-owned so a stale browser cannot
 * overwrite a newer config or smuggle arbitrary URLs into quick setup.
 */
export function createCatalogSetupIntent({
  presets,
  selectedIds,
  selectionMode,
  destination,
  directDestination,
  sourceDetour,
  combinedDisplayName,
  dnsChoice = "",
}: CreateCatalogSetupIntentOptions): CatalogSetupIntent | null {
  if (
    selectedIds.size === 0 ||
    (selectionMode === "route" && !destination) ||
    selectionMode === "empty" ||
    selectionMode === "mixed"
  ) {
    return null
  }

  const selections = presets.flatMap((preset) =>
    selectedIds.has(preset.id)
      ? [
          {
            preset_id: preset.id,
            display_name: trimToUndefined(preset.name),
          },
        ]
      : []
  )
  if (selections.length !== selectedIds.size) {
    return null
  }

  const suggestedRuleName =
    selections.length === 1
      ? selections[0]?.display_name
      : trimToUndefined(combinedDisplayName)
  // A reject or direct preset names its own destination, so the picker's value
  // is not consulted for either: choosing an outbound for a list that is meant
  // to stay off every tunnel would be a contradiction the server refuses.
  const mode: CatalogSetupMode =
    selectionMode === "reject"
      ? "block"
      : selectionMode === "direct"
        ? "direct"
        : destination === directDestination
          ? "none"
          : "outbound"

  const intent: CatalogSetupIntent = {
    selections,
    mode,
    dns_mode: "none",
    ...(sourceDetour.trim() ? { source_detour_tag: sourceDetour.trim() } : {}),
    ...(mode !== "none" && suggestedRuleName
      ? { route_display_name: suggestedRuleName }
      : {}),
  }
  return setCatalogRoute(
    intent,
    mode === "outbound" ? destination : "",
    dnsChoice,
    suggestedRuleName ?? ""
  )
}

// Clear fields that no longer belong to the selection. Only automatic DNS
// needs a route; an explicit resolver may also be used on its own.
export function setCatalogRoute(
  intent: CatalogSetupIntent,
  outbound: string,
  dns: string,
  suggestedName: string
): CatalogSetupIntent {
  if (intent.mode === "direct" || intent.mode === "block") return intent
  const next = { ...intent }
  delete next.outbound_tag
  delete next.dns_server_tag
  delete next.route_display_name
  delete next.dns_display_name
  next.mode = outbound ? "outbound" : "none"
  next.dns_mode = "none"
  if (outbound) {
    next.outbound_tag = outbound
    next.route_display_name =
      intent.mode === "outbound" ? intent.route_display_name : suggestedName
  }
  if (dns && (outbound || dns !== "__automatic__")) {
    next.dns_mode = dns === "__automatic__" ? "automatic" : "explicit_server"
    if (dns !== "__automatic__") next.dns_server_tag = dns
    next.dns_display_name =
      intent.dns_mode === "none" ? suggestedName : intent.dns_display_name
  }
  return next
}

export function updateCatalogSetupSelectionName(
  intent: CatalogSetupIntent,
  presetId: string,
  displayName: string
): CatalogSetupIntent {
  return {
    ...intent,
    selections: intent.selections.map((selection) =>
      selection.preset_id === presetId
        ? {
            ...selection,
            display_name: trimToUndefined(displayName),
          }
        : selection
    ),
  }
}

export function updateCatalogSetupRuleName(
  intent: CatalogSetupIntent,
  field: "route_display_name" | "dns_display_name",
  displayName: string
): CatalogSetupIntent {
  const normalized = trimToUndefined(displayName)
  const next = { ...intent }
  if (normalized) {
    next[field] = normalized
  } else {
    delete next[field]
  }
  return next
}

function trimToUndefined(value: string): string | undefined {
  return value.trim() || undefined
}
