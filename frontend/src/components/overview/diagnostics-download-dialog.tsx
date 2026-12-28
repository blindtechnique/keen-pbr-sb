import { useState } from "react"
import { useTranslation } from "react-i18next"

import type {
  ConfigObject,
  HealthResponse,
  RoutingHealthResponse,
  RuntimeOutboundsResponse,
} from "@/api/generated/model"
import type { DnsCheckStatus } from "@/hooks/use-dns-check"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { downloadJson, formatDownloadTimestamp } from "@/lib/download"

import { overviewSummary } from "@/lib/diagnostic-summary"

export function DiagnosticsDownloadDialog({
  open,
  onOpenChange,
  config,
  serviceHealth,
  routingHealth,
  runtimeOutbounds,
  dnsCheckStatus,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  config: ConfigObject
  serviceHealth: HealthResponse
  routingHealth: RoutingHealthResponse
  runtimeOutbounds: RuntimeOutboundsResponse
  dnsCheckStatus: DnsCheckStatus
}) {
  const { t } = useTranslation()
  const [includeLists, setIncludeLists] = useState(false)
  const close = (next: boolean) => {
    setIncludeLists(false)
    onOpenChange(next)
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {t("overview.diagnosticsDownload.modal.title")}
          </DialogTitle>
          <DialogDescription>
            {t("overview.diagnosticsDownload.modal.description")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3 text-sm">
          <ol className="list-decimal space-y-1 pl-5 text-muted-foreground">
            <li>{t("overview.diagnosticsDownload.modal.items.config")}</li>
            <li>
              {t("overview.diagnosticsDownload.modal.items.serviceHealth")}
            </li>
            <li>
              {t("overview.diagnosticsDownload.modal.items.routingHealth")}
            </li>
            <li>{t("overview.diagnosticsDownload.modal.items.outbounds")}</li>
            <li>{t("overview.diagnosticsDownload.modal.items.dns")}</li>
          </ol>

          <p className="text-sm text-muted-foreground">
            {t("overview.diagnosticsDownload.modal.trustWarning")}
          </p>

          <Label className="flex cursor-pointer items-start gap-2 text-sm">
            <Checkbox
              checked={includeLists}
              onCheckedChange={(checked) => setIncludeLists(checked === true)}
            />
            <span>
              {t("overview.diagnosticsDownload.modal.includeListsOption")}
            </span>
          </Label>

          <Button
            className="w-full"
            onClick={() => {
              downloadDiagnosticsFile({
                generated_at: new Date().toISOString(),
                ...overviewSummary(
                  config,
                  serviceHealth,
                  routingHealth,
                  runtimeOutbounds,
                  dnsCheckStatus,
                  includeLists
                ),
              })
              close(false)
            }}
          >
            {t("overview.diagnosticsDownload.modal.downloadAction")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

function downloadDiagnosticsFile(payload: Record<string, unknown>) {
  downloadJson(
    `keen-pbr-diagnostics-${formatDownloadTimestamp()}.json`,
    payload
  )
}
