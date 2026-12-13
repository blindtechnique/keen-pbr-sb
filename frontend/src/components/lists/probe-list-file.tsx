import { useTranslation } from "react-i18next"

import type { TunnelProbeConfig } from "@/api/generated/model/tunnelProbeConfig"
import { useProbeListFile } from "@/hooks/use-probe-list-file"

export function ProbeListFilePreview({
  probe,
  id,
  file,
}: {
  probe: TunnelProbeConfig | undefined
  id: string
  file: string
}) {
  const { t } = useTranslation()
  const domains = useProbeListFile(probe, id, file)
  if (!domains) return null

  return (
    <details className="text-sm">
      <summary className="cursor-pointer text-primary">
        {t("pages.lists.statsFileDomains", { count: domains.length })}
      </summary>
      <p className="mt-2 text-muted-foreground">
        {t("pages.lists.probeFileHint")}
      </p>
      {domains.length > 0 ? (
        <div className="mt-2 max-h-48 overflow-auto font-mono text-xs break-all whitespace-pre-wrap">
          {domains.join("\n")}
        </div>
      ) : null}
    </details>
  )
}
