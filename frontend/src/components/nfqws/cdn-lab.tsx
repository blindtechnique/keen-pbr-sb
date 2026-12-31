import { type ReactNode, useEffect, useRef, useState } from "react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"
import { ChevronRightIcon } from "lucide-react"
import { nfqwsAction } from "@/api/nfqws"
import { Button } from "@/components/ui/button"
import type { VideoFlow } from "@/lib/youtube-observations"
import { VideoDiagnostics } from "./video-diagnostics"

type Target = {
  client: string
  server: string
  protocol: "tcp" | "udp"
  pool: string
}
type Endpoint = Target & {
  variant: number
  count: number
  bytes: number
  elapsed: number
  reason: string
  failures: number
  ttl: number
  seen: number
}
type Trial = Target & {
  session: number
  round: number
  mode: string
  variant: number
  stage: string
  remaining: number
  delay: number
  bytes: number
  growth: number
  winner: number
  proof: string
  ready: boolean
  scores: {
    variant: number
    good: number
    bad: number
    skipped: number
    delay: number
  }[]
}
export type CdnReport = {
  generation: string
  ack: number
  time: number
  endpoints: Endpoint[]
  trial: Trial | null
  observations?: VideoFlow[] | null
  tcp_context?: {
    time: number
    partial: boolean
    pending: { client: string; server: string; since: number }[]
  } | null
}

function orderedEndpoints(rows: Endpoint[]) {
  return [...rows].sort(
    (a, b) => Number(b.ttl > 0) - Number(a.ttl > 0) || b.seen - a.seen
  )
}
const keyOf = (e: Target) => [e.client, e.server, e.protocol, e.pool].join(" ")
const variant = (v: number) => (v === 0 ? "wssize + multidisorder" : "#" + v)
const target = (e: Target & { variant: number }) => (
  <span className="min-w-0 [overflow-wrap:anywhere]">
    {e.client} → {e.server}
    <span className="block text-sm">
      {e.protocol === "udp" ? "QUIC" : "TCP"} · {e.pool} ·{" "}
      <span className="inline-block">{variant(e.variant)}</span>
    </span>
  </span>
)
const canTestWindow = (e: Target) =>
  e.protocol === "tcp" && !e.server.includes(":")
const bytes = (n: number) => n.toLocaleString() + " B"

export function CdnLab({ children }: { children?: ReactNode }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [observing, setObserving] = useState(false)
  const [selected, select] = useState("")
  const trialPanel = useRef<HTMLDivElement>(null)
  const [submitted, submit] = useState<{
    seq: number
    at: number
    generation?: string
  } | null>(null)
  const status = useQuery({
    queryKey: ["nfqws", "cdn", observing],
    enabled: open || observing,
    queryFn: async () =>
      (
        await nfqwsAction<{ cdn: CdnReport | null }>({
          action: "cdn_status",
          passive: observing,
        })
      ).cdn,
    refetchInterval: (query) =>
      query.state.data?.trial?.remaining ||
      (submitted &&
        query.state.data?.generation === submitted.generation &&
        (query.state.data?.ack ?? 0) < submitted.seq)
        ? 1000
        : 4000,
    retry: false,
  })
  const report = status.data
  const trial = report?.trial
  const active = !!trial?.remaining
  const rows = orderedEndpoints(report?.endpoints ?? [])
  const waiting =
    !!submitted &&
    report != null &&
    report.generation === submitted.generation &&
    report.ack < submitted.seq
  const timedOut = waiting && status.dataUpdatedAt - submitted.at > 6000
  const mutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      nfqwsAction<{ sequence: number }>({
        action: "cdn_trial",
        generation: report?.generation,
        ack: report?.ack,
        session: trial?.session,
        round: trial?.round,
        ...payload,
      }),
    onSuccess: ({ sequence }) => {
      submit({ seq: sequence, at: Date.now(), generation: report?.generation })
      void status.refetch()
    },
    onError: () => {
      void status.refetch()
    },
  })
  const busy = mutation.isPending || (waiting && !timedOut) || status.isError
  const send = (op: string) => mutation.mutate({ op })
  useEffect(() => {
    if (active && mutation.variables?.op === "start")
      trialPanel.current?.scrollIntoView({ block: "nearest" })
  }, [active, mutation.variables])
  function start(chosen: Target, mode: string) {
    const { client, server, protocol, pool } = chosen
    mutation.mutate({ op: "start", mode, client, server, protocol, pool })
  }
  const reasons: Record<string, string> = {
    waiting: t("nfqws.studio.cdnWaiting"),
    sampling: t("nfqws.studio.cdnSampling"),
    growth: t("nfqws.studio.growth"),
    small_replies: t("nfqws.studio.small"),
    slow_start: t("nfqws.studio.video.slowStart"),
    stalled: t("nfqws.studio.cdnStalled"),
    unknown: t("nfqws.studio.unknown"),
    tls_timeout: t("nfqws.studio.cdnTls"),
    tls_retry: t("nfqws.studio.cdnTlsRetry"),
    no_syn: t("nfqws.studio.cdnNoSyn"),
    no_split: t("nfqws.studio.cdnNoSplit"),
  }
  const stages: Record<string, string> = {
    ready: t("nfqws.studio.cdnReady"),
    starting: t("nfqws.studio.cdnStarting"),
    frame: t("nfqws.studio.cdnFrameHint"),
    winner: t("nfqws.studio.cdnWinner"),
    expired: t("nfqws.studio.cdnExpired"),
    stopped: t("nfqws.studio.cdnStopped"),
  }
  return (
    <>
      <details
        className="min-w-0 space-y-3 text-sm"
        onToggle={(event) => setObserving(event.currentTarget.open)}
      >
        <summary>{t("nfqws.studio.video.title")}</summary>
        {observing && (
          <VideoDiagnostics report={report} failed={status.isError} />
        )}
      </details>
      {children}
      <details
        className="min-w-0 space-y-3 text-sm"
        onToggle={(event) => setOpen(event.currentTarget.open)}
      >
        <summary>{t("nfqws.studio.cdnTitle")}</summary>
        <p className="text-muted-foreground">{t("nfqws.studio.cdnHint")}</p>
        {(status.isError || mutation.isError || timedOut) && (
          <p role="alert">{t("nfqws.studio.cdnError")}</p>
        )}
        {waiting && !timedOut && (
          <p role="status">{t("nfqws.studio.cdnPending")}</p>
        )}
        {status.isSuccess && !rows.length && (
          <p>{t("nfqws.studio.cdnEmpty")}</p>
        )}
        {trial && (
          <div ref={trialPanel} className="min-w-0 space-y-2 break-words">
            <strong>{target(trial)}</strong>
            <p role="status">
              {stages[trial.stage]}{" "}
              {active &&
                t("nfqws.studio.cdnRemaining", { seconds: trial.remaining })}
            </p>
            {trial.winner >= 0 && (
              <p>
                {t("nfqws.studio.cdnBest")} {variant(trial.winner)}
              </p>
            )}
            {active && (
              <>
                {["starting", "frame", "winner"].includes(trial.stage) && (
                  <p>
                    {trial.proof === "observed"
                      ? t("nfqws.studio.cdnObserved")
                      : trial.proof === "no_syn" || trial.proof === "no_split"
                        ? reasons[trial.proof]
                        : t("nfqws.studio.cdnNotObserved")}
                  </p>
                )}
                <p>
                  {bytes(trial.bytes)} ·{" "}
                  {t("nfqws.studio.cdnGrowth", { count: trial.growth })}
                  {trial.delay >= 0 &&
                    " · " +
                      t("nfqws.studio.cdnDelay", {
                        seconds: (trial.delay / 1000).toFixed(1),
                      })}
                </p>
                <div className="flex flex-wrap gap-2 [&>button]:h-auto [&>button]:min-h-10 [&>button]:max-w-full [&>button]:whitespace-normal">
                  {trial.stage === "ready" && (
                    <Button disabled={busy} onClick={() => send("play")}>
                      {t("nfqws.studio.cdnPlay")}
                    </Button>
                  )}
                  {trial.stage === "starting" && (
                    <Button disabled={busy} onClick={() => send("frame")}>
                      {t("nfqws.studio.cdnFrame")}
                    </Button>
                  )}
                  {trial.stage === "frame" && (
                    <Button
                      disabled={busy || !trial.ready}
                      onClick={() => send("stable")}
                    >
                      {t("nfqws.studio.cdnStable")}
                    </Button>
                  )}
                  {["starting", "frame"].includes(trial.stage) && (
                    <Button
                      variant="outline"
                      disabled={busy}
                      onClick={() => send("stall")}
                    >
                      {t("nfqws.studio.cdnStall")}
                    </Button>
                  )}
                  <Button
                    variant="outline"
                    disabled={mutation.isPending}
                    onClick={() => send("stop")}
                  >
                    {t("nfqws.studio.cdnStop")}
                  </Button>
                </div>
              </>
            )}
            <ul>
              {trial.scores
                .filter((s) => s.good + s.bad + s.skipped > 0)
                .map((s) => (
                  <li key={s.variant}>
                    {variant(s.variant)} ·{" "}
                    {t("nfqws.studio.cdnScore", {
                      good: s.good,
                      bad: s.bad,
                      skipped: s.skipped,
                    })}
                    {s.good > 0 &&
                      " · " +
                        t("nfqws.studio.cdnDelay", {
                          seconds: (s.delay / s.good / 1000).toFixed(1),
                        })}
                  </li>
                ))}
            </ul>
          </div>
        )}
        <ol className="divide-y">
          {rows.map((e) => (
            <li key={keyOf(e)} className="min-w-0 space-y-1 py-2">
              {active ? (
                target(e)
              ) : (
                <button
                  type="button"
                  className="flex min-h-10 w-full cursor-pointer items-center gap-2 text-left font-medium text-primary hover:underline"
                  aria-expanded={selected === keyOf(e)}
                  onClick={() => select(selected === keyOf(e) ? "" : keyOf(e))}
                >
                  {target(e)}
                  <ChevronRightIcon
                    aria-hidden="true"
                    className={
                      "ml-auto size-4 shrink-0 " +
                      (selected === keyOf(e) ? "rotate-90" : "")
                    }
                  />
                </button>
              )}
              {e.ttl > 0 && (
                <strong>
                  {t("nfqws.studio.cdnProblem", {
                    minutes: Math.ceil(e.ttl / 60),
                  })}
                </strong>
              )}
              <div>
                {new Date(e.seen * 1000).toLocaleTimeString()} ·{" "}
                {reasons[e.reason] ?? reasons.unknown}
                {" · "}
                {bytes(e.bytes)} ·{" "}
                {t("nfqws.studio.cdnElapsed", { seconds: e.elapsed })}
                {e.failures > 0 &&
                  " · " + t("nfqws.studio.cdnFailures", { number: e.failures })}
              </div>
              {!active && selected === keyOf(e) && (
                <div className="space-y-2 pt-2">
                  <p>{t("nfqws.studio.cdnWarning")}</p>
                  {canTestWindow(e) && (
                    <p>{t("nfqws.studio.cdnWindowWarning")}</p>
                  )}
                  <div className="flex flex-wrap gap-2 [&>button]:h-auto [&>button]:min-h-10 [&>button]:max-w-full [&>button]:whitespace-normal">
                    <Button disabled={busy} onClick={() => start(e, "auto")}>
                      {t("nfqws.studio.cdnAuto")}
                    </Button>
                    {canTestWindow(e) && (
                      <Button
                        variant="outline"
                        disabled={busy}
                        onClick={() => start(e, "window")}
                      >
                        {t("nfqws.studio.cdnWindow")}
                      </Button>
                    )}
                  </div>
                </div>
              )}
            </li>
          ))}
        </ol>
      </details>
    </>
  )
}
