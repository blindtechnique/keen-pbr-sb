import { useState } from "react"
import { useTranslation } from "react-i18next"
import { CircleAlertIcon, CircleCheckBigIcon, ClockIcon } from "lucide-react"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { videoFillTimes, videoGroups, type VideoFlow } from "@/lib/youtube-observations"
import { cn } from "@/lib/utils"
import type { CdnReport } from "./cdn-lab"

const transport = (f: VideoFlow) => (f.protocol === "tcp" ? "TCP" : "QUIC")
const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString()

const statuses = {
  issue: { Icon: CircleAlertIcon, color: "text-warning-foreground" },
  growth: { Icon: CircleCheckBigIcon, color: "text-success" },
  pending: { Icon: ClockIcon, color: "text-(--status-neutral-foreground)" },
}

function Metric({
  label,
  count,
  color,
}: {
  label: string
  count: number
  color?: string
}) {
  return (
    <div className="flex min-w-0 items-baseline gap-1.5">
      <dt className="text-(--status-neutral-foreground)">{label}:</dt>
      <dd
        className={cn("text-xl font-medium tabular-nums", count > 0 && color)}
      >
        {count}
      </dd>
    </div>
  )
}

export function VideoDiagnostics({
  report,
  failed,
}: {
  report: CdnReport | null | undefined
  failed: boolean
}) {
  const { t } = useTranslation()
  const [selection, setClient] = useState("")
  const [issuesOnly, setIssuesOnly] = useState(false)
  if (failed) return <p role="alert">{t("nfqws.studio.video.error")}</p>
  if (report === undefined) return <p>{t("nfqws.studio.video.loading")}</p>
  if (!report?.observations) return <p>{t("nfqws.studio.video.unavailable")}</p>

  const flows = report.observations
  const devices = [...new Set(flows.map((f) => f.client))].sort()
  // The rolling window can lose a client while the panel stays open.
  const client = devices.includes(selection) ? selection : ""
  if (selection !== client) setClient("")
  const groups = videoGroups(flows, client)
  const shown = groups.filter((g) => !issuesOnly || g.failures)
  const total = groups.reduce((n, g) => n + g.flows.length, 0)
  const bad = groups.reduce((n, g) => n + g.failures, 0)
  const good = groups.reduce((n, g) => n + g.growth, 0)
  const tcp = report.tcp_context
  const pending = [
    ...new Set(
      tcp?.pending
        .filter((p) => !client || client === p.client)
        .map((p) => p.client + " → " + p.server)
    ),
  ]
  const reasons: Record<string, string> = {
    sampling: t("nfqws.studio.cdnSampling"),
    waiting: t("nfqws.studio.cdnWaiting"),
    growth: t("nfqws.studio.video.growing"),
    late_growth: t("nfqws.studio.video.lateGrowth"),
    retry_series: t("nfqws.studio.retrySeries"),
    buffered: t("nfqws.studio.video.buffered"),
    tls_timeout: t("nfqws.studio.cdnTls"),
    tls_retry: t("nfqws.studio.cdnTlsRetry"),
    small_replies: t("nfqws.studio.video.little"),
    slow_start: t("nfqws.studio.video.slowStart"),
    no_rx: t("nfqws.studio.video.zero"),
    stalled: t("nfqws.studio.video.stall"),
    trickle: t("nfqws.studio.video.trickle"),
  }
  const describe = (f: VideoFlow) =>
    f.resume_stalls
      ? t("nfqws.studio.video.resumeStalls", { stalls: f.resume_stalls })
      : f.slow_fills
        ? t("nfqws.studio.video.slowFills", { slow: f.slow_fills })
        : reasons[f.reason] ?? t("nfqws.studio.unknown")

  return (
    <div className="min-w-0 space-y-3 [overflow-wrap:anywhere]">
      <p>{t("nfqws.studio.video.hint")}</p>
      {!!report.trial?.remaining && <p>{t("nfqws.studio.video.trial")}</p>}
      {!!total && (
        <dl className="grid grid-cols-2 gap-x-3 gap-y-1 py-1 sm:flex sm:flex-wrap sm:gap-x-8">
          <Metric label={t("nfqws.studio.video.total")} count={total} />
          <Metric
            label={t("nfqws.studio.video.failures")}
            count={bad}
            color={statuses.issue.color}
          />
          <Metric
            label={t("nfqws.studio.video.growth")}
            count={good}
            color={statuses.growth.color}
          />
          <Metric
            label={t("nfqws.studio.video.uncertain")}
            count={total - bad - good}
          />
        </dl>
      )}
      <div className="flex flex-wrap items-center gap-3">
        {devices.length > 1 ? (
          <Select
            value={client || "all"}
            onValueChange={(v) => setClient(!v || v === "all" ? "" : v)}
          >
            <SelectTrigger
              aria-label={t("nfqws.studio.video.device")}
              className="min-h-11 w-full min-w-0 sm:min-h-10 sm:w-auto"
            >
              <SelectValue className="truncate">
                {client || t("nfqws.studio.video.all")}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("nfqws.studio.video.all")}</SelectItem>
              {devices.map((c) => (
                <SelectItem key={c} value={c}>
                  {c}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : devices.length === 1 ? (
          <span>
            {t("nfqws.studio.video.device")}: {devices[0]}
          </span>
        ) : null}
        {!!devices.length && (
          <label className="flex min-h-11 cursor-pointer items-center gap-2 sm:min-h-10">
            <Checkbox
              checked={issuesOnly}
              onCheckedChange={(v) => setIssuesOnly(!!v)}
            />
            {t("nfqws.studio.video.only")}
          </label>
        )}
        <span className="text-(--status-neutral-foreground) tabular-nums sm:ml-auto">
          {t("nfqws.studio.video.when")}: {clock(report.time)}
        </span>
      </div>
      {!shown.length && (
        <p className="text-(--status-neutral-foreground)">
          {!total
            ? client
              ? t("nfqws.studio.video.none")
              : t("nfqws.studio.video.empty")
            : t("nfqws.studio.video.nothing")}
        </p>
      )}
      <div className="divide-y">
        {shown.map(
          ({
            key,
            last,
            failure,
            flows: rows,
            failures,
            growth,
            otherGrew,
            otherFailed,
            parallel,
            later,
          }) => {
            const verdict =
              failures === 1 && failure?.reason === "slow_start" && !growth
                ? describe(failure)
                : failures
                  ? growth
                    ? t("nfqws.studio.video.mixed")
                    : failures >= 2
                      ? t("nfqws.studio.video.repeat")
                      : t("nfqws.studio.video.single")
                  : describe(last)
            const { Icon, color } = failures
              ? statuses.issue
              : !last.slow_fills && (last.reason === "growth" || last.reason === "buffered")
                ? statuses.growth
                : statuses.pending
            return (
              <details key={key} className="min-w-0 space-y-2 py-1">
                <summary>
                  <span className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1">
                    <span className="min-w-0">
                      {last.server} · {transport(last)}
                      <span className="block font-normal text-(--status-neutral-foreground)">
                        {t("nfqws.studio.video.device")}: {last.client}
                        {!failures && rows.length > 1 && (
                          <>
                            {" "}
                            · {t("nfqws.studio.video.total")}: {rows.length}
                          </>
                        )}
                      </span>
                    </span>
                    <span className={cn("flex items-start gap-1.5", color)}>
                      <Icon
                        aria-hidden="true"
                        className="mt-0.5 size-4 shrink-0"
                      />
                      {verdict}
                    </span>
                  </span>
                  {failure && (
                    <span className="mt-1 block font-normal text-foreground">
                      {t("nfqws.studio.video.failed", {
                        bad: failures,
                        total: rows.length,
                      })}
                      {" · "}
                      {describe(failure)}
                      {otherFailed && (
                        <span className="block">
                          {t("nfqws.studio.video.both")}
                        </span>
                      )}
                      {parallel && (
                        <span className="block text-(--status-neutral-foreground)">
                          {t("nfqws.studio.video.parallel", {
                            server: parallel.server,
                          })}
                        </span>
                      )}
                    </span>
                  )}
                </summary>
                {failure && otherGrew && (
                  <p>
                    {t("nfqws.studio.video.other", {
                      protocol: last.protocol === "tcp" ? "QUIC" : "TCP",
                    })}
                  </p>
                )}
                {failure && later && (
                  <p>
                    {t("nfqws.studio.video.later", {
                      seconds: later.started - failure.seen,
                      server: later.server,
                      protocol: transport(later),
                    })}
                  </p>
                )}
                <ol className="divide-y">
                  {rows.map((f) => (
                    <li key={f.id} className="py-2">
                      <p>
                        {clock(f.started)} · {describe(f)}
                      </p>
                      <div className="text-(--status-neutral-foreground)">
                        <p>
                          {f.hostname} · {f.pool} #{f.variant}
                        </p>
                        <p>
                          {t("nfqws.studio.video.duration", {
                            seconds: f.seen - f.started,
                          })}
                          {f.base >= 32768
                            ? " · " + t("nfqws.studio.video.earlyData")
                            : f.first32 >= 0 &&
                              " · " +
                              t("nfqws.studio.video.first", {
                                seconds: f.first32,
                              })}
                        </p>
                        <p>
                          {f.sample
                            ? t("nfqws.studio.video.rx", {
                                bytes: f.bytes.toLocaleString(),
                                gain: (f.bytes - f.base).toLocaleString(),
                                packets: f.packets,
                              })
                            : t("nfqws.studio.video.nocounter")}
                        </p>
                        {!!f.resumes && (
                          <p>
                            {t("nfqws.studio.video.resumes", { bursts: f.resumes })}
                            {f.resume_ms != null && f.resume_ms > 0 &&
                              " · " + t("nfqws.studio.video.resumeTime", {
                                ms: f.resume_ms.toLocaleString(),
                              })}
                          </p>
                        )}
                        {!!f.fill128_ms && (
                          <p>
                            {t("nfqws.studio.video.fillTime", { times: videoFillTimes(f) })}
                            {!!f.paced_runs &&
                              " · " + t("nfqws.studio.video.paced", { runs: f.paced_runs })}
                            {!!f.resume_stalls && !!f.slow_fills &&
                              " · " + t("nfqws.studio.video.slowFills", { slow: f.slow_fills })}
                          </p>
                        )}
                        {f.retries > 0 && (
                          <p>
                            {t("nfqws.studio.video.retry", {
                              retries: f.retries,
                            })}
                          </p>
                        )}
                      </div>
                    </li>
                  ))}
                </ol>
              </details>
            )
          }
        )}
      </div>
      {!!pending.length && tcp && (
        <div>
          <p>
            {t("nfqws.studio.video.tcp")} · {clock(tcp.time)}
          </p>
          <p className="text-(--status-neutral-foreground)">
            {t("nfqws.studio.video.syn")}{" "}
            {tcp.partial && t("nfqws.studio.video.partial")}
          </p>
          {pending.map((pair) => (
            <p key={pair}>{pair}</p>
          ))}
        </div>
      )}
      <p className="text-(--status-neutral-foreground)">
        {t("nfqws.studio.video.limit")}
      </p>
      <details>
        <summary>{t("nfqws.studio.video.info")}</summary>
        <p>{t("nfqws.studio.video.explain")}</p>
      </details>
    </div>
  )
}
