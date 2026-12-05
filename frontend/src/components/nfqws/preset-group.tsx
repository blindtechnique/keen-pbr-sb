import { ChevronRightIcon } from "lucide-react"
import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import { DataTable } from "@/components/shared/data-table"

/** Keep the active preset visible even when its group is collapsed. */
export function NfqwsPresetGroup({
  kind,
  names,
  activeName,
  headers,
  columnClassNames,
  renderRow,
}: {
  kind: "modern" | "legacy"
  names: readonly string[]
  activeName: string
  headers: string[]
  columnClassNames: Array<string | undefined>
  renderRow: (name: string) => ReactNode[]
}) {
  const { t } = useTranslation()
  const active = names.includes(activeName) ? activeName : undefined
  const inactive = names.filter((name) => name !== active)
  if (!names.length) return null

  return (
    <div className="space-y-2">
      {active ? (
        <DataTable
          columnClassNames={columnClassNames}
          headers={headers}
          narrowColumns={[1, 2]}
          rows={[renderRow(active)]}
        />
      ) : null}
      {inactive.length ? (
        <details className="group/presets space-y-2">
          <summary className="inline-flex cursor-pointer list-none items-center gap-1.5 rounded-[4px] px-3 py-1.5 text-sm hover:bg-accent focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
            <ChevronRightIcon
              aria-hidden="true"
              className="size-3.5 shrink-0 group-open/presets:rotate-90"
            />
            <span className="group-open/presets:hidden">
              {kind === "modern"
                ? t("nfqws.modernShow", { count: inactive.length })
                : t("nfqws.legacyShow", { count: inactive.length })}
            </span>
            <span className="hidden group-open/presets:inline">
              {kind === "modern"
                ? t("nfqws.modernHide")
                : t("nfqws.legacyHide")}
            </span>
          </summary>
          <p className="text-xs text-muted-foreground">
            {kind === "modern"
              ? t("nfqws.rollbackStrategies")
              : t("nfqws.legacyDescription")}
          </p>
          <DataTable
            columnClassNames={columnClassNames}
            headers={headers}
            narrowColumns={[1, 2]}
            rows={inactive.map(renderRow)}
          />
        </details>
      ) : null}
    </div>
  )
}
