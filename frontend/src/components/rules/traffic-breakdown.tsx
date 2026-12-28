import { useState } from "react"
import { useTranslation } from "react-i18next"
import type { GetTrafficToday200 } from "@/api/generated/model/getTrafficToday200"
import type { GetDeviceTraffic200 } from "@/api/generated/model/getDeviceTraffic200"
import type { RuleCountersResponse } from "@/api/generated/model/ruleCountersResponse"
import { SectionTabs } from "@/components/shared/section-tabs"
import { Button } from "@/components/ui/button"
import { trafficBuckets } from "./traffic-snapshot"

type Group = "device" | "list" | "rule"

export function TrafficBreakdown({
  devices,
  rules,
  day,
}: {
  day?: GetTrafficToday200
  devices: GetDeviceTraffic200 | null
  rules?: RuleCountersResponse
}) {
  const { t, i18n } = useTranslation()
  const [group, setGroup] = useState<Group>(devices || day ? "device" : "list")
  const [limit, setLimit] = useState(12)
  const tabs = [
    { value: "device" as const, label: t("trafficSnapshot.devices") },
    { value: "list" as const, label: t("trafficSnapshot.lists") },
    { value: "rule" as const, label: t("trafficSnapshot.rules") },
  ]
  const number = (v: string | bigint) => BigInt(v).toLocaleString(i18n.language)
  const measured = day && (group === "device" ? day.updated : day.rules_at)
  const time = (v: number) =>
    new Date(v * 1000).toLocaleTimeString(i18n.language)
  const rows = day
    ? group === "device"
      ? day.devices.map((row) => ({
          label: row.source,
          values: t("trafficSnapshot.rxTx", {
            rx: number(row.rx_bytes),
            tx: number(row.tx_bytes),
          }),
          hint: "",
        }))
      : (group === "list" ? day.lists : day.rules).map((row) => ({
          label: row.name,
          values: t("trafficSnapshot.matches", {
            bytes: number(row.bytes),
            packets: number(row.packets),
          }),
          hint: "",
        }))
    : group === "device"
      ? devices?.sources.map((row) => ({
          label: row.source,
          values: row.counted
            ? t("trafficSnapshot.rxTx", {
                rx: number(row.rx_bytes!),
                tx: number(row.tx_bytes!),
              })
            : t("trafficSnapshot.noBytes"),
          hint: t("trafficSnapshot.flows", {
            known: row.counted,
            total: row.flows,
          }),
        }))
      : rules &&
        trafficBuckets(rules, group).map((row) => ({
          label: row.name,
          values: row.measured
            ? t("trafficSnapshot.matches", {
                bytes: number(row.bytes),
                packets: number(row.packets),
              })
            : t("trafficSnapshot.noBytes"),
          hint: row.partial && row.measured ? t("trafficSnapshot.partial") : "",
        }))
  return (
    <section className="min-w-0 space-y-3">
      <SectionTabs
        ariaLabel={t("trafficSnapshot.title")}
        tabs={tabs}
        value={group}
        onValueChange={(v: Group) => {
          setLimit(12)
          setGroup(v)
        }}
      />
      <div role="tabpanel" className="space-y-2">
        {day ? (
          <div className="space-y-1 text-xs text-muted-foreground">
            <p>
              {t("trafficDay.since", {
                date: day.date,
                start: time(day.since),
              })}
              {measured
                ? " · " + t("trafficDay.updated", { time: time(measured) })
                : ""}
            </p>
            <p>
              {group === "device"
                ? t("trafficDay.devices")
                : t("trafficDay.rules")}
            </p>
            {measured &&
            (group === "device" ? day.partial : day.rules_partial) ? (
              <p>{t("trafficDay.partial")}</p>
            ) : null}
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">
            {group === "device"
              ? t("trafficSnapshot.deviceHint")
              : t("trafficSnapshot.ruleHint")}
          </p>
        )}
        {group === "device" && devices?.truncated && (
          <p>{t("trafficSnapshot.truncated")}</p>
        )}
        {!rows ? (
          <p>{t("trafficSnapshot.unavailable")}</p>
        ) : !rows.length ? (
          <p>{day ? t("trafficDay.empty") : t("trafficSnapshot.empty")}</p>
        ) : (
          <ol className="divide-y">
            {rows.slice(0, limit).map((row, index) => (
              <li
                key={index + ":" + row.label}
                className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-2"
              >
                <span className="min-w-0 font-medium break-all">
                  {row.label}
                </span>
                <span className="tabular-nums">{row.values}</span>
                {row.hint && (
                  <span className="w-full text-xs text-muted-foreground">
                    {row.hint}
                  </span>
                )}
              </li>
            ))}
          </ol>
        )}
        {rows && rows.length > limit && (
          <Button
            variant="link"
            size="sm"
            type="button"
            onClick={() => setLimit((n) => n + 20)}
          >
            {t("trafficSnapshot.more")}
          </Button>
        )}
      </div>
    </section>
  )
}
