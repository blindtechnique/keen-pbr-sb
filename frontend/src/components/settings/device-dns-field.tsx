import { useTranslation } from "react-i18next"
import type { DnsServer } from "@/api/generated/model/dnsServer"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  assignDeviceDns,
  clientIps,
  deviceDnsOptions,
  type DnsAssignment,
} from "@/lib/device-dns"

const ROUTER = "@router"

export function DeviceDnsField({
  clients,
  servers,
  assignments,
  onChange,
  error,
}: {
  clients: string
  servers: DnsServer[]
  assignments: DnsAssignment[]
  onChange: (next: DnsAssignment[]) => void
  error: boolean
}) {
  const { t } = useTranslation()
  const ips = [...new Set(clientIps(clients))].slice(0, 32)
  if (!ips.length) return null
  const options = deviceDnsOptions(servers)
  const assigned = options.filter((option) =>
    assignments.some(
      (row) => ips.includes(row.client) && row.server === option.value
    )
  )
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <p className="text-sm text-muted-foreground">{t("deviceDns.hint")}</p>
      {ips.map((client) => {
        const selected =
          assignments.find((item) => item.client === client)?.server ?? ROUTER
        const items = [
          { value: ROUTER, label: t("deviceDns.router") },
          ...options.filter(
            (o) =>
              !o.ip ||
              (o.ip.includes(":") === client.includes(":") && o.ip !== client)
          ),
        ]
        const unavailable = !items.some((o) => o.value === selected)
        if (unavailable)
          items.push({
            value: selected,
            label: t("deviceDns.missing", { server: selected }),
          })
        return (
          <div key={client} className="grid min-w-0 gap-1">
            <span className="text-sm break-all">{client}</span>
            <Select
              items={items}
              value={selected}
              onValueChange={(value) => {
                if (value !== null)
                  onChange(
                    assignDeviceDns(
                      assignments,
                      client,
                      value === ROUTER ? "" : value
                    )
                  )
              }}
            >
              <SelectTrigger
                aria-label={"DNS · " + client}
                aria-invalid={error || unavailable}
                className="w-full min-w-0"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {items.map((item) => (
                    <SelectItem
                      key={item.value}
                      value={item.value}
                      disabled={unavailable && item.value === selected}
                    >
                      {item.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
        )
      })}
      {assigned.some((o) => !o.ip) && (
        <p className="text-sm text-muted-foreground">{t("deviceDns.doh")}</p>
      )}
      {assigned.some((o) => o.ip) && (
        <p className="text-sm text-warning">{t("deviceDns.direct")}</p>
      )}
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {t("deviceDns.invalid")}
        </p>
      )}
    </div>
  )
}
