import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"
import { getDeviceTraffic, getTrafficToday } from "@/api/generated/keen-api"
import { daySnapshot, deviceSnapshot } from "./traffic-snapshot"
import { TrafficBreakdown } from "./traffic-breakdown"
import { getRoutingCounters } from "@/api/generated/keen-api"
import type { RuleCountersResponse } from "@/api/generated/model/ruleCountersResponse"
import type { RuleCounterEntry } from "@/api/generated/model/ruleCounterEntry"
import type { RoutingTestFirewallCounters } from "@/api/generated/model/routingTestFirewallCounters"
import { Button } from "@/components/ui/button"
import { FirewallCounterEvidence } from "@/components/overview/routing-evidence-details"
import { formatEvidenceTime } from "@/components/overview/routing-evidence-model"
import {
  counterDevice,
  counterMatches,
  runRuleCounters,
  type RuleCountersState,
} from "./rule-counters-model"

export function RuleCountersSession({
  localChanges,
}: {
  localChanges: boolean
}) {
  const { t } = useTranslation()
  const [state, setState] = useState<RuleCountersState>({ status: "idle" })
  const [today, setToday] = useState<
    ReturnType<typeof daySnapshot> | "pending" | "failed"
  >(null)
  const [devices, setDevices] =
    useState<ReturnType<typeof deviceSnapshot>>(null)
  const active = useRef<AbortController | null>(null)
  async function readDay() {
    if (active.current) return
    const controller = new AbortController()
    active.current = controller
    setToday("pending")
    const timer = setTimeout(() => controller.abort(), 10000)
    try {
      const response = await getTrafficToday({
        signal: controller.signal,
        cache: "no-store",
      })
      if (active.current === controller) {
        const sample =
          response.status === 200 && !controller.signal.aborted
            ? daySnapshot(response.data)
            : null
        setToday(sample ?? "failed")
      }
    } catch {
      if (active.current === controller) setToday("failed")
    } finally {
      clearTimeout(timer)
      if (active.current === controller) active.current = null
    }
  }
  useEffect(
    () => () => {
      const controller = active.current
      active.current = null
      controller?.abort()
    },
    []
  )
  return (
    <div className="mt-3 space-y-3 text-sm">
      <p className="text-muted-foreground">{t("ruleCounters.description")}</p>
      <details className="min-w-0 space-y-2">
        <summary className="cursor-pointer">
          {t("ruleCounters.limitsTitle")}
        </summary>
        <div className="mt-2 space-y-2 text-muted-foreground">
          <p>{t("ruleCounters.units")}</p>
          <p>{t("ruleCounters.fastPath")}</p>
          <p>{t("ruleCounters.overlap")}</p>
          <p>{t("ruleCounters.reset")}</p>
          <p>{t("ruleCounters.noTotals")}</p>
        </div>
      </details>
      {localChanges ? <p>{t("ruleCounters.localChanges")}</p> : null}
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          disabled={today === "pending"}
          size="sm"
          variant="outline"
          aria-disabled={state.status === "pending"}
          aria-busy={state.status === "pending"}
          onClick={() =>
            void runRuleCounters(
              active,
              async (signal) => {
                setToday(null)
                setDevices(null)
                const [firewall, traffic] = await Promise.allSettled([
                  getRoutingCounters({ signal, cache: "no-store" }),
                  getDeviceTraffic({ signal, cache: "no-store" }),
                ])
                if (
                  !signal.aborted &&
                  traffic.status === "fulfilled" &&
                  traffic.value.status === 200
                )
                  setDevices(deviceSnapshot(traffic.value.data))
                return firewall.status === "fulfilled" &&
                  firewall.value.status === 200
                  ? firewall.value.data
                  : undefined
              },
              setState
            )
          }
        >
          {t("ruleCounters.read")}
        </Button>
        <Button
          type="button"
          size="sm"
          variant={today ? "default" : "outline"}
          onClick={() => void readDay()}
          disabled={state.status === "pending" || today === "pending"}
          aria-busy={today === "pending"}
        >
          {t("trafficDay.today")}
        </Button>
      </div>
      {today ? (
        typeof today === "string" ? (
          <p role="status">
            {today === "pending"
              ? t("trafficDay.loading")
              : t("trafficSnapshot.unavailable")}
          </p>
        ) : (
          <TrafficBreakdown devices={null} day={today} />
        )
      ) : (
        <>
          <div role="status" aria-live="polite" aria-atomic="true">
            {state.status === "pending" ? t("ruleCounters.pending") : null}
            {state.status === "failed" ? t("ruleCounters.failed") : null}
            {state.status === "ready"
              ? t("ruleCounters.done", { count: state.result.rules.length })
              : null}
          </div>
          {state.status === "ready" ||
          (state.status === "failed" && devices) ? (
            <TrafficBreakdown
              devices={devices}
              rules={state.status === "ready" ? state.result : undefined}
            />
          ) : null}
          {state.status === "ready" ? (
            <details>
              <summary>{t("trafficSnapshot.details")}</summary>
              <RuleCountersResult result={state.result} />
            </details>
          ) : null}
        </>
      )}
    </div>
  )
}

function CounterSummary({
  counters,
}: {
  counters: RoutingTestFirewallCounters
}) {
  const { t } = useTranslation()
  if (counters.status === "observed") {
    const single =
      counters.total === 1 && counters.rules.length === 1 && !counters.truncated
    return (
      <>
        {single
          ? t("overview.routingDiagnostics.evidence.counterTotals", {
              packets: counters.rules[0].packets,
              bytes: counters.rules[0].bytes,
            })
          : t("ruleCounters.physicalRows", {
              count: counters.rules.length,
              total: counters.total,
            })}
      </>
    )
  }
  return (
    <>
      {counters.status === "ambiguous"
        ? t("ruleCounters.ambiguous")
        : counters.status === "not_applicable"
          ? t("ruleCounters.notApplicable")
          : t("ruleCounters.unavailable")}
    </>
  )
}

export function RuleCounterDetails({ rule }: { rule: RuleCounterEntry }) {
  const { t } = useTranslation()
  return (
    <div className="mt-3 grid gap-3 lg:grid-cols-2">
      <section className="min-w-0">
        <h4 className="font-medium">{t("ruleCounters.ipv4")}</h4>
        <FirewallCounterEvidence counters={rule.ipv4} />
      </section>
      <section className="min-w-0">
        <h4 className="font-medium">{t("ruleCounters.ipv6")}</h4>
        <FirewallCounterEvidence counters={rule.ipv6} />
      </section>
    </div>
  )
}

function RuleCounterRow({ rule }: { rule: RuleCounterEntry }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <details
      className="min-w-0 space-y-2"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary className="cursor-pointer space-y-1 break-words">
        <span className="font-medium">
          #{rule.rule_index + 1} {rule.name || t("ruleCounters.unnamed")}
        </span>
        {" · "}
        {t("ruleCounters.outbound", { name: rule.outbound_name })}
        {!rule.enabled ? <> · {t("ruleCounters.disabled")}</> : null}
        {rule.source_match || rule.list_names?.length ? (
          <span className="block text-xs text-muted-foreground">
            {[rule.source_match, rule.list_names?.join(", ")]
              .filter(Boolean)
              .join(" · ")}
            {(rule.list_names?.length ?? 0) > 1
              ? " · " + t("ruleCounters.shared")
              : null}
          </span>
        ) : null}
        <span className="block text-xs text-muted-foreground">
          {t("ruleCounters.ipv4")} · <CounterSummary counters={rule.ipv4} />
        </span>
        <span className="block text-xs text-muted-foreground">
          {t("ruleCounters.ipv6")} · <CounterSummary counters={rule.ipv6} />
        </span>
      </summary>
      {open ? <RuleCounterDetails rule={rule} /> : null}
    </details>
  )
}

export function RuleCountersResult({
  result,
}: {
  result: RuleCountersResponse
}) {
  const { t } = useTranslation()
  const [device, setDevice] = useState("")
  const [list, setList] = useState("")
  const devices = [
    ...new Set(
      result.rules.flatMap((r) => counterDevice(r.source_match) ?? [])
    ),
  ].sort()
  const lists = [
    ...new Set(result.rules.flatMap((r) => r.list_names ?? [])),
  ].sort()
  const visible = result.rules.filter((r) => counterMatches(r, device, list))
  return (
    <div className="space-y-3">
      <p className="text-muted-foreground">
        {t("ruleCounters.snapshot", {
          time:
            formatEvidenceTime(result.captured_at) ??
            t("overview.routingDiagnostics.statusUnknown"),
          count: result.rules.length,
          total: result.total,
        })}
      </p>
      {result.unapplied_draft ? <p>{t("ruleCounters.draft")}</p> : null}
      {result.truncated ? <p>{t("ruleCounters.truncated")}</p> : null}
      {result.rules.length === 0 ? <p>{t("ruleCounters.empty")}</p> : null}
      {devices.length + lists.length > 0 ? (
        <>
          <div className="flex flex-wrap gap-3">
            {(
              [
                [t("ruleCounters.device"), devices, device, setDevice],
                [t("ruleCounters.list"), lists, list, setList],
              ] as const
            ).map(([label, choices, value, set]) =>
              choices.length ? (
                <label
                  className="min-w-0 flex-1 basis-44 space-y-1"
                  key={label}
                >
                  <span>{label}</span>
                  <select
                    className="block h-9 w-full rounded-sm border border-input bg-background px-2"
                    value={value}
                    onChange={(event) => set(event.target.value)}
                  >
                    <option value="">{t("ruleCounters.all")}</option>
                    {choices.map((option) => (
                      <option key={option} value={option}>
                        {option}
                      </option>
                    ))}
                  </select>
                </label>
              ) : null
            )}
          </div>
          <p className="text-xs text-muted-foreground">
            {t("ruleCounters.appliedOnly")}
          </p>
          {!visible.length ? <p>{t("ruleCounters.none")}</p> : null}
        </>
      ) : null}
      {visible.map((rule) => (
        <RuleCounterRow key={rule.rule_index} rule={rule} />
      ))}
    </div>
  )
}
