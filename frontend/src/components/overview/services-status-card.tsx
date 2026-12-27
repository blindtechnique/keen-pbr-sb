import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { RotateCw } from "lucide-react"
import { useState } from "react"
import { useTranslation } from "react-i18next"
import { toast } from "sonner"

import {
  dashboardServiceIntervals,
  fetchDashboardNfqws,
  nfqwsServiceKey,
} from "@/api/dashboard-services"
import type { TransportStatus } from "@/api/generated/model"
import {
  getHealthRouting,
  getHealthService,
  getTransports,
  postSingBoxServiceAction,
  postServiceRestartProcesses,
  useGetHealthService,
  useGetTransports,
} from "@/api/generated/keen-api"
import {
  usePostServiceActionMutation,
  useRoutingControlPendingState,
} from "@/api/mutations"
import { getDnsmasqBadgeState } from "@/components/overview/dnsmasq-status"
import { waitForServiceProcessRestart } from "@/components/overview/service-process-restart"
import { ServiceRestartError } from "@/components/overview/service-restart-error"
import { Switch } from "@/components/ui/switch"
import { Checkbox } from "@/components/ui/checkbox"
import { SectionCard } from "@/components/shared/section-card"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  parseServiceCommandResult,
  ServiceRestartFailure,
} from "@/lib/service-restart-result"
import { cn } from "@/lib/utils"

/** The dnsmasq status vocabulary is not the badge vocabulary. */
function badgeVariantForTone(
  tone: "healthy" | "warning" | "degraded"
): "success" | "warning" | "destructive" {
  if (tone === "healthy") return "success"
  if (tone === "warning") return "warning"
  return "destructive"
}

type ServiceRow = {
  key: string
  label: string
  // One line on what the service is for. The card has the room, and the
  // names alone mean nothing to someone who did not set this up.
  summary: string
  detail: string
  state: "up" | "down" | "pending" | "absent"
  onRestart?: () => void
  restarting?: boolean
  // Every service on the card can be switched from here.
  toggle?: {
    checked: boolean
    disabled: boolean
    label: string
    onChange: (checked: boolean) => void
  }
  badges?: { label: string; tone: "success" | "warning" | "destructive" }[]
}

/**
 * Compact health strip for the two companion services users care about at a
 * glance: the sing-box transports keen-pbr routes through and the optional
 * nfqws2 daemon that handles traffic staying on the direct route.
 */
/**
 * The terminal outcome of a restart, kept so it can be shown in full.
 *
 * Only services restarted through an init script have real command output. The
 * routing runtime is restarted in-process and has none, so it keeps its toast
 * rather than being given an empty panel that implies output was captured.
 */
type RestartOutcome = {
  readonly service: string
  readonly ok: boolean
  readonly exitCode: number | undefined
  readonly output: string
}

export function ServicesStatusCard({
  lightweight,
  onLightweightChange,
}: {
  lightweight?: boolean
  onLightweightChange?: (enabled: boolean) => void
}) {
  const { t } = useTranslation()
  const [restartOutcome, setRestartOutcome] = useState<RestartOutcome | null>(
    null
  )

  const intervals = dashboardServiceIntervals(lightweight)
  const transportsQuery = useGetTransports({
    query: { refetchInterval: intervals.transports },
  })
  const nfqwsQuery = useQuery({
    queryKey: nfqwsServiceKey,
    queryFn: ({ signal }) => fetchDashboardNfqws(signal),
    refetchInterval: intervals.nfqws,
  })

  const transports: TransportStatus[] =
    transportsQuery.data?.status === 200 ? transportsQuery.data.data : []
  const singboxTransports = transports.filter(
    (transport) => transport.type !== "native"
  )
  const runningSingbox = singboxTransports.filter(
    (transport) => transport.state === "up"
  ).length
  const singboxOn = singboxTransports.some(
    (transport) => transport.desired_up || (transport.pid ?? 0) > 0
  )
  const restartableSingboxTransports = singboxTransports.filter(
    (transport) => transport.desired_up || transport.state === "up"
  )

  const queryClient = useQueryClient()
  const serviceHealthQuery = useGetHealthService()
  const serviceStartMutation = usePostServiceActionMutation("start")
  const serviceStopMutation = usePostServiceActionMutation("stop")
  const { anyPending: routingActionPending } = useRoutingControlPendingState()
  const runtimeReadinessProbe = {
    health: async () => {
      const response = await getHealthService({ cache: "no-store" })
      return response.data
    },
    routing: async () => {
      const response = await getHealthRouting({ cache: "no-store" })
      if (response.status !== 200) {
        throw new Error("routing health endpoint returned an error")
      }
      return response.data
    },
    transports: async () => {
      const response = await getTransports({ cache: "no-store" })
      if (response.status !== 200) {
        throw new Error("transport manager is unavailable")
      }
      return response.data
    },
  }
  const processRestartMutation = useMutation({
    onMutate: () => {
      toast.loading(t("overview.services.processRestarting"), {
        id: "keen-pbr-process-restart",
        description: t("overview.services.processRestartingDetail"),
      })
    },
    mutationFn: async () => {
      const healthResponse = await getHealthService({ cache: "no-store" })
      const scheduled = await postServiceRestartProcesses()
      if (scheduled.status !== 200 || scheduled.data.status !== "ok") {
        throw new Error(t("overview.services.restartFailed"))
      }
      await waitForServiceProcessRestart(
        runtimeReadinessProbe,
        healthResponse.data.daemon_pid,
        {
          expectedTransportTags: restartableSingboxTransports.map(
            (transport) => transport.tag
          ),
        }
      )
    },
    onSuccess: async () => {
      await Promise.all([
        serviceHealthQuery.refetch(),
        transportsQuery.refetch(),
      ])
      toast.success(t("overview.services.restartComplete"), {
        id: "keen-pbr-process-restart",
      })
    },
    onError: (error) =>
      toast.error(<ServiceRestartError error={error} />, {
        id: "keen-pbr-process-restart",
      }),
  })
  const nfqwsRestartMutation = useMutation({
    mutationFn: async () => {
      const response = await fetch("/api/nfqws", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "service", command: "restart" }),
      })
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      // The endpoint answers 200 even when the init script failed, so the
      // body is the only report of what actually happened to the service.
      // Trusting the HTTP status alone made every failed restart look
      // successful.
      const result = parseServiceCommandResult(await response.json())
      if (!result.ok) {
        throw new ServiceRestartFailure(result)
      }
      return result
    },
    onSuccess: async (result) => {
      await queryClient.invalidateQueries({ queryKey: ["nfqws"] })
      // Not restartComplete: that string promises "routing and DNS are ready",
      // which this path never checks. Only the full keen-pbr process restart
      // waits for routing and DNS readiness.
      toast.success(
        t("overview.services.outcomeSucceeded", { service: "nfqws2" })
      )
      if (result.output.trim().length > 0) {
        setRestartOutcome({ service: "nfqws2", ...result })
      }
    },
    onError: async (error) => {
      // Refresh regardless: a failed restart still moved the service, and a
      // stale "running" badge next to a failure notice is its own lie.
      await queryClient.invalidateQueries({ queryKey: ["nfqws"] })
      toast.error(<ServiceRestartError error={error} />)
      // A failure is exactly when the full output matters, so open it rather
      // than leaving the user with a single truncated line.
      if (error instanceof ServiceRestartFailure) {
        setRestartOutcome({ service: "nfqws2", ...error.result })
      }
    },
  })

  const nfqwsServiceMutation = useMutation({
    mutationFn: async (command: "start" | "stop") => {
      const response = await fetch("/api/nfqws", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "service", command }),
      })
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return response.json()
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["nfqws"] })
    },
    onError: () => toast.error(t("overview.services.switchFailed")),
  })

  // Service power is separate from the individual tunnel and boot preferences.
  const setSingboxRunning = (running: boolean) => {
    singboxServiceMutation.mutate(running ? "up" : "down")
  }

  // The manager owns one process lifecycle. Background route reconciliation
  // follows the returned interfaces; do not restart keen-pbr or DNS here.
  const singboxServiceMutation = useMutation({
    mutationFn: async (action: "up" | "down" | "restart") => {
      const response = await postSingBoxServiceAction({ action })
      if (response.status !== 200)
        throw new Error(t("overview.services.restartFailed"))
    },
    onSettled: async () => {
      // A failed start can follow a successful stop. Always show actual state.
      await Promise.allSettled([
        serviceHealthQuery.refetch(),
        transportsQuery.refetch(),
      ])
    },
    onSuccess: (_result, action) => {
      if (action === "restart")
        toast.success(t("overview.services.singboxRestartComplete"))
    },
    onError: (error) => toast.error(<ServiceRestartError error={error} />),
  })

  const serviceHealth =
    serviceHealthQuery.data?.status === 200
      ? serviceHealthQuery.data.data
      : undefined
  const serviceRunning = serviceHealth?.status === "running"
  const serviceTransitioning =
    serviceHealth?.runtime_state === "starting" ||
    serviceHealth?.runtime_state === "applying" ||
    serviceHealth?.runtime_state === "shutting_down"

  const dnsmasqBadge = getDnsmasqBadgeState(
    serviceHealth?.resolver_live_status,
    serviceHealth?.resolver_config_sync_state
  )

  const nfqws = nfqwsQuery.data
  const rows: ServiceRow[] = [
    {
      key: "keen-pbr",
      label: "keen-pbr-sb",
      summary: t("overview.services.summary.keenPbr"),
      detail: serviceHealth
        ? t("overview.services.version", {
            version: serviceHealth.version,
            build: serviceHealth.build,
          })
        : t("overview.services.unknown"),
      state: !serviceHealth
        ? "absent"
        : serviceTransitioning
          ? "pending"
          : serviceRunning
            ? "up"
            : "down",
      onRestart: serviceHealth
        ? () => processRestartMutation.mutate()
        : undefined,
      restarting:
        processRestartMutation.isPending ||
        routingActionPending ||
        serviceTransitioning,
      toggle: {
        checked: serviceRunning,
        disabled:
          routingActionPending ||
          processRestartMutation.isPending ||
          serviceTransitioning ||
          !serviceHealth,
        label: serviceRunning
          ? t("overview.runtime.actions.stop")
          : t("overview.runtime.actions.start"),
        onChange: (checked: boolean) =>
          checked
            ? serviceStartMutation.mutate()
            : serviceStopMutation.mutate(),
      },
      badges: serviceHealth
        ? [
            {
              label: t(dnsmasqBadge.labelKey),
              tone: badgeVariantForTone(dnsmasqBadge.tone),
            },
          ]
        : undefined,
    },
    {
      key: "singbox",
      label: t("overview.services.singbox"),
      summary: t("overview.services.summary.singbox"),
      detail:
        singboxTransports.length === 0
          ? t("overview.services.noTransports")
          : t("overview.services.transportsRunning", {
              running: runningSingbox,
              total: singboxTransports.length,
            }),
      state:
        singboxTransports.length === 0 ? "absent" : singboxOn ? "up" : "down",
      onRestart:
        restartableSingboxTransports.length > 0
          ? () => singboxServiceMutation.mutate("restart")
          : undefined,
      restarting:
        singboxServiceMutation.isPending || processRestartMutation.isPending,
      toggle: {
        checked: singboxOn,
        disabled:
          singboxTransports.length === 0 ||
          singboxServiceMutation.isPending ||
          processRestartMutation.isPending,
        label: singboxOn
          ? t("overview.runtime.actions.stop")
          : t("overview.runtime.actions.start"),
        onChange: setSingboxRunning,
      },
    },
    {
      key: "nfqws",
      label: t("overview.services.nfqws"),
      summary: t("overview.services.summary.nfqws"),
      detail: !nfqws?.installed
        ? t("overview.services.notInstalled")
        : nfqws.running
          ? t("overview.services.running")
          : t("overview.services.stopped"),
      state: !nfqws?.installed ? "absent" : nfqws.running ? "up" : "down",
      onRestart: nfqws?.installed
        ? () => nfqwsRestartMutation.mutate()
        : undefined,
      restarting: nfqwsRestartMutation.isPending,
      toggle: {
        checked: Boolean(nfqws?.running),
        disabled: !nfqws?.installed || nfqwsServiceMutation.isPending,
        label: nfqws?.running
          ? t("overview.runtime.actions.stop")
          : t("overview.runtime.actions.start"),
        onChange: (checked: boolean) =>
          nfqwsServiceMutation.mutate(checked ? "start" : "stop"),
      },
    },
  ]

  return (
    <SectionCard className="h-full" title={t("overview.services.title")}>
      <div className="space-y-3">
        {rows.map((row) => (
          <div className="flex items-start justify-between gap-3" key={row.key}>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="truncate text-sm font-medium">
                  {row.label}
                </span>
                {row.badges?.map((badge) => (
                  <Badge key={badge.label} size="xs" variant={badge.tone}>
                    {badge.label}
                  </Badge>
                ))}
              </div>
              <div className="text-xs leading-snug text-muted-foreground">
                {row.summary}
              </div>
              <div className="truncate text-xs text-muted-foreground/80">
                {row.detail}
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              {row.toggle ? (
                <Switch
                  aria-label={row.toggle.label}
                  checked={row.toggle.checked}
                  disabled={row.toggle.disabled}
                  onCheckedChange={row.toggle.onChange}
                  title={row.toggle.label}
                />
              ) : null}
              {row.onRestart ? (
                <Button
                  aria-label={t("overview.services.restart")}
                  className="size-7"
                  disabled={row.restarting}
                  onClick={row.onRestart}
                  size="icon"
                  title={t("overview.services.restart")}
                  variant="ghost"
                >
                  <RotateCw
                    className={cn("size-3.5", row.restarting && "animate-spin")}
                  />
                </Button>
              ) : null}
              <Badge
                size="xs"
                variant={
                  row.state === "up"
                    ? "success"
                    : row.state === "pending"
                      ? "warning"
                      : row.state === "down"
                        ? "destructive"
                        : "secondary"
                }
              >
                {row.state === "up"
                  ? t("overview.services.badgeUp")
                  : row.state === "pending"
                    ? t("overview.services.badgeTransitioning")
                    : row.state === "down"
                      ? t("overview.services.badgeDown")
                      : t("overview.services.badgeAbsent")}
              </Badge>
            </div>
          </div>
        ))}
      </div>
      {onLightweightChange ? (
        <div className="mt-4 border-t pt-4">
          <label className="flex items-start gap-2 text-sm">
            <Checkbox
              aria-describedby="dashboard-lightweight-hint"
              checked={lightweight}
              onCheckedChange={(checked) =>
                onLightweightChange(checked === true)
              }
            />
            {t("overview.lightweight")}
          </label>
          <p
            className="mt-1 text-sm text-muted-foreground"
            id="dashboard-lightweight-hint"
          >
            {t("overview.lightweightHint")}
          </p>
        </div>
      ) : null}
      <ServiceRestartOutcomeDialog
        onClose={() => setRestartOutcome(null)}
        outcome={restartOutcome}
      />
    </SectionCard>
  )
}

/**
 * Shows what the init script actually printed.
 *
 * A toast can carry one line, which is enough to say a restart failed and not
 * nearly enough to say why. The output is the difference between "restart
 * failed" and "address already in use" - the second one a user can act on
 * without opening an SSH session.
 */
function ServiceRestartOutcomeDialog({
  onClose,
  outcome,
}: {
  readonly onClose: () => void
  readonly outcome: RestartOutcome | null
}) {
  const { t } = useTranslation()
  if (!outcome) {
    return null
  }

  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      open
    >
      <DialogContent className="overflow-hidden sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>
            {outcome.ok
              ? t("overview.services.outcomeSucceeded", {
                  service: outcome.service,
                })
              : t("overview.services.outcomeFailed", {
                  service: outcome.service,
                })}
          </DialogTitle>
          <DialogDescription>
            {outcome.exitCode === undefined
              ? t("overview.services.outcomeNoExitCode")
              : t("overview.services.outcomeExitCode", {
                  code: outcome.exitCode,
                })}
          </DialogDescription>
        </DialogHeader>
        {outcome.output.trim().length > 0 ? (
          <pre className="max-h-72 overflow-auto rounded-[4px] border bg-muted/40 p-3 text-xs whitespace-pre-wrap">
            {outcome.output}
          </pre>
        ) : (
          <p className="text-sm text-muted-foreground">
            {t("overview.services.outcomeNoOutput")}
          </p>
        )}
        <DialogFooter>
          <Button onClick={onClose} variant="outline">
            {t("common.chrome.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
