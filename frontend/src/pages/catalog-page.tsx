import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useMemo, useRef, useState } from "react"
import {
  AlertTriangleIcon,
  PlusIcon,
  RefreshCw,
  ShieldCheckIcon,
} from "lucide-react"
import { useTranslation } from "react-i18next"
import { toast } from "sonner"
import { useLocation } from "wouter"

import type { ApiError } from "@/api/client"
import type { ListRefreshState } from "@/api/generated/model/listRefreshState"
import { useConfigMutationPending } from "@/api/mutations"
import { queryKeys } from "@/api/query-keys"
import { useGetConfig } from "@/api/queries"
import {
  selectConfig,
  selectConfigRevision,
  selectListRefreshState,
} from "@/api/selectors"
import { BottomActionBar } from "@/components/shared/bottom-action-bar"
import { HelpHint } from "@/components/shared/help-hint"
import { CatalogSourcePreviews } from "@/components/lists/list-source-preview"
import { ListPlaceholder } from "@/components/shared/list-placeholder"
import { PageHeader } from "@/components/shared/page-header"
import { TableSkeleton } from "@/components/shared/table-skeleton"
import { SectionTabs, type SectionTab } from "@/components/shared/section-tabs"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { useSectionTab } from "@/hooks/use-section-tab"
import { useCatalogNavigation } from "@/hooks/use-catalog-navigation"
import { getRuleEditHref } from "@/lib/rule-route"
import { getDnsServerDisplayName } from "@/lib/dns-display"
import { catalogNavigationOptions } from "@/lib/catalog-navigation"
import { OperationErrorMessage } from "@/components/shared/operation-error-message"
import { formatCatalogRefreshTimestamp } from "@/lib/catalog-refresh-timestamp"
import { createOutboundDisplayNameMap } from "@/lib/outbound-display"
import { cn } from "@/lib/utils"
import {
  applyCatalogSelectionToggle,
  canSelectCatalogPreset,
  getCatalogPresetName,
  getCatalogPresetNotice,
  getCatalogPresetSourceSummary,
  getCatalogRoutingCompanionSourceSummaries,
  getCatalogSelectionMode,
  isCatalogRoutableOutboundType,
  matchesCatalogSearch,
  resolveCatalogAncestorMap,
  resolveCatalogInstallStates,
  resolveSelectedCatalogRoutingCompanions,
  type CatalogPreset,
  type CatalogWarning,
} from "@/pages/catalog-model"
import {
  applyCatalogSetup,
  getCatalogSetupInstallState,
  previewCatalogSetup,
  type CatalogSetupPreview,
} from "@/pages/catalog-setup-api"
import {
  getCatalogSetupRepairTarget,
  getCatalogSetupWarningMessage,
} from "@/pages/catalog-setup-warning"
import {
  createCatalogSetupIntent,
  resolveCatalogDestination,
  setCatalogRoute,
  updateCatalogSetupRuleName,
  updateCatalogSetupSelectionName,
  type CatalogSetupIntent,
} from "@/pages/catalog-setup-intent"

/**
 * Ready-made lists that ship inside the package.
 *
 * The catalogue is package data now: a release is how it changes, so nothing
 * is downloaded and no third party decides what this page offers. `url` is
 * empty in that case; it is filled only when an operator pointed the daemon
 * at a catalogue of their own by hand.
 */
type CatalogResponse = {
  source?: string
  updated_at?: number
  presets?: CatalogPreset[]
  url?: string
  detour?: string
  error?: string
}

const CATEGORY_ORDER = [
  "ai",
  "social",
  "media",
  "developer",
  "cloud",
  "cdn",
  "hosting",
  "gaming",
  "block",
]

const DIRECT = "__direct__"
const EMPTY_PRESETS: readonly CatalogPreset[] = []

function CatalogListRefreshSummary({
  detour,
  state,
}: {
  detour?: string
  state?: ListRefreshState
}) {
  const { t } = useTranslation()
  const successfulAt = formatRefreshTimestamp(
    state?.last_updated,
    t("pages.catalog.refreshState.neverSucceeded")
  )
  const attemptedAt = formatRefreshTimestamp(
    state?.last_attempt,
    t("pages.catalog.refreshState.neverAttempted")
  )

  // Когда последняя попытка и есть последнее успешное обновление, второй
  // строкой повторялась та же дата — на телефоне это две строки из четырёх,
  // не сообщающие ничего нового. Маршрут загрузки при этом нужен, поэтому он
  // переезжает в строку успеха.
  const attemptSaysSomethingNew =
    Boolean(state?.last_error) || state?.last_attempt !== state?.last_updated

  return (
    <span className="mt-1 block space-y-0.5 text-xs">
      <span className="block text-muted-foreground">
        {t(
          detour && !attemptSaysSomethingNew
            ? "pages.catalog.refreshState.successVia"
            : "pages.catalog.refreshState.success",
          { date: successfulAt, detour }
        )}
      </span>
      {attemptSaysSomethingNew ? (
        <span className="block text-muted-foreground">
          {t(
            detour
              ? "pages.catalog.refreshState.attemptVia"
              : "pages.catalog.refreshState.attempt",
            { date: attemptedAt, detour }
          )}
        </span>
      ) : null}
      {state?.last_error ? (
        <span className="flex items-center gap-1 text-destructive">
          {t("pages.catalog.refreshState.failed")}
          <HelpHint
            label={t("operationErrors.details")}
            text={
              <pre className="max-h-48 overflow-auto font-mono text-xs [overflow-wrap:anywhere] whitespace-pre-wrap">
                {state.last_error}
              </pre>
            }
          />
        </span>
      ) : null}
    </span>
  )
}

function formatRefreshTimestamp(value: string | undefined, fallback: string) {
  if (!value) {
    return fallback
  }

  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) {
    return value
  }

  return new Intl.DateTimeFormat(undefined, {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(parsed)
}

export function CatalogWarningText({ warning }: { warning: CatalogWarning }) {
  const { t } = useTranslation()
  if (warning.code === "broad_traffic_scope") {
    return <>{t("pages.catalog.risks.broadTrafficScope")}</>
  }
  return (
    <span>
      {t("pages.catalog.risks.unknownSummary")}
      <HelpHint
        label={t("operationErrors.details")}
        text={
          <pre className="max-h-48 overflow-auto font-mono text-xs [overflow-wrap:anywhere] whitespace-pre-wrap">
            {warning.code}
            {warning.message ? `\n${warning.message}` : ""}
          </pre>
        }
      />
    </span>
  )
}

export function CatalogPage() {
  const { i18n, t } = useTranslation()
  const language = i18n.resolvedLanguage ?? i18n.language
  const [, navigate] = useLocation()
  const queryClient = useQueryClient()
  const catalogNavigation = useCatalogNavigation()
  const [restoredSelection] = useState(() => catalogNavigation.selection)
  const destinationRef = useRef<HTMLButtonElement>(null)

  const configQuery = useGetConfig()
  const config = selectConfig(configQuery.data)
  const configuredLists = config?.lists
  const listRefreshState = selectListRefreshState(configQuery.data)
  const configMutationPending = useConfigMutationPending()

  const catalogQuery = useQuery<CatalogResponse>({
    queryKey: ["catalog"],
    queryFn: async () => {
      const response = await fetch("/api/catalog")
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return response.json()
    },
  })

  const [search, setSearch] = useState(
    () =>
      restoredSelection?.search ??
      new URLSearchParams(window.location.search).get("search") ??
      ""
  )
  const [selected, setSelected] = useState(
    () => new Set(restoredSelection?.selectedIds ?? [])
  )
  const [destination, setDestination] = useState(
    restoredSelection?.destination ?? ""
  )
  const [sourceDetour, setSourceDetour] = useState<string | null>(
    restoredSelection?.sourceDetour ?? null
  )
  const [setupIntent, setSetupIntent] = useState<CatalogSetupIntent | null>(
    null
  )
  const setupIntentRef = useRef<CatalogSetupIntent | null>(null)
  const [setupPreview, setSetupPreview] = useState<CatalogSetupPreview | null>(
    null
  )
  const [acceptWarnings, setAcceptWarnings] = useState(false)

  // Only outbounds that can actually carry traffic: urltest groups and
  // interfaces/tables qualify. Ignore and blackhole are verdicts, not egress
  // paths. The backend planner repeats this validation authoritatively.
  const outboundTags = (config?.outbounds ?? [])
    .filter((outbound) => isCatalogRoutableOutboundType(outbound.type))
    .map((outbound) => outbound.tag)
  const outboundDisplayNames = createOutboundDisplayNameMap(
    config?.outbounds ?? []
  )

  const effectiveDestination = resolveCatalogDestination(
    destination,
    outboundTags,
    DIRECT
  )
  const effectiveSourceDetour = sourceDetour ?? catalogQuery.data?.detour ?? ""
  // Empty means the catalogue in the package. The button then only stores the
  // download route, and saying "check now" would promise a fetch that cannot
  // happen.
  const catalogSourceUrl = catalogQuery.data?.url ?? ""

  const refreshMutation = useMutation({
    mutationFn: async () => {
      const response = await fetch("/api/catalog/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ detour: effectiveSourceDetour }),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok || data.error) {
        throw new Error(data.error || `HTTP ${response.status}`)
      }
      return data as { updated?: boolean; packaged?: boolean }
    },
    onSuccess: async (data) => {
      await queryClient.invalidateQueries({ queryKey: ["catalog"] })
      // A packaged catalogue has nothing to fetch, so `updated: false` is the
      // normal answer here and must not be reported as a failed download.
      // What the press did accomplish is storing the route.
      if (data.packaged) {
        toast.success(t("pages.catalog.detourStored"))
        return
      }
      toast.success(
        data.updated
          ? t("pages.catalog.refreshed")
          : t("pages.catalog.refreshFailed")
      )
    },
    onError: (error: Error) =>
      toast.error(<OperationErrorMessage error={error} />, {
        richColors: true,
      }),
  })

  const previewMutation = useMutation({
    mutationFn: previewCatalogSetup,
    onSuccess: (preview, requestedIntent) => {
      if (requestedIntent !== setupIntentRef.current) {
        return
      }
      setSetupPreview(preview)
      setAcceptWarnings(false)
    },
    onError: (error: ApiError, requestedIntent) => {
      if (requestedIntent !== setupIntentRef.current) return
      const repairTarget = getCatalogSetupRepairTarget(error)
      if (repairTarget === "route") {
        void queryClient.invalidateQueries({ queryKey: queryKeys.config() })
      }
      if (!repairTarget) {
        toast.error(<OperationErrorMessage error={error} />, {
          richColors: true,
        })
      }
    },
  })

  const applyMutation = useMutation({
    mutationFn: ({
      intent,
      preview,
      acceptWarnings: accepted,
    }: {
      intent: CatalogSetupIntent
      preview: CatalogSetupPreview
      acceptWarnings: boolean
    }) =>
      applyCatalogSetup({
        intent,
        preview,
        acceptWarnings: accepted,
      }),
    onSuccess: async () => {
      setSelected(new Set())
      setDestination("")
      window.history.replaceState(null, "", window.location.href)
      setupIntentRef.current = null
      setSetupIntent(null)
      setSetupPreview(null)
      setAcceptWarnings(false)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.config() }),
        queryClient.invalidateQueries({
          queryKey: queryKeys.healthService(),
        }),
        queryClient.invalidateQueries({
          queryKey: queryKeys.healthRouting(),
        }),
        queryClient.invalidateQueries({
          queryKey: queryKeys.runtimeOutbounds(),
        }),
        queryClient.invalidateQueries({ queryKey: ["catalog"] }),
      ])
      toast.success(t("pages.catalog.setup.applied"))
    },
    onError: (error: ApiError) => {
      // A conflict means the authoritative config or catalogue changed after
      // preview. Never retry with a stale candidate identity.
      const repairTarget = getCatalogSetupRepairTarget(error)
      if (error.status === 409 || repairTarget) {
        setSetupPreview(null)
        setAcceptWarnings(false)
      }
      if (repairTarget === "route") {
        void queryClient.invalidateQueries({ queryKey: queryKeys.config() })
      }
      if (!repairTarget) {
        toast.error(<OperationErrorMessage error={error} />, {
          richColors: true,
        })
      }
    },
  })

  const presets = catalogQuery.data?.presets ?? EMPTY_PRESETS
  const catalogUpdatedAt = formatCatalogRefreshTimestamp(
    catalogQuery.data?.updated_at,
    { locale: i18n.resolvedLanguage }
  )
  const displayPresets = useMemo(
    () => presets.filter((preset) => !preset.hidden),
    [presets]
  )
  const selectedMode = useMemo(
    () => getCatalogSelectionMode(presets, selected),
    [presets, selected]
  )
  // Обход графа пресетов считался в теле рендера — 1,6–2,0 мс на каждое
  // нажатие в поиске, причём дешёвая фильтрация была мемоизирована, а дорогая
  // работа нет. Обход зависит от каталога и от выбранного, а не от строки
  // поиска, и пересчитывать его на каждую букву незачем.
  // Правило preserve-manual-memoization здесь ошибается: оно не может
  // доказать, что `selected` и `config.lists` не меняются на месте. Не
  // меняются: applyCatalogSelectionToggle возвращает новый Set (catalog-model
  // 209-223), а конфиг приходит из кэша запроса и только заменяется целиком.
  // Компилятор React в сборке не включён, так что без этих useMemo обход графа
  // считается на каждый рендер — замерено 1,6–2,0 мс на нажатие в поиске.
  /* eslint-disable react-hooks/preserve-manual-memoization */
  const installStateByPresetId = useMemo(
    () => resolveCatalogInstallStates(presets, configuredLists),
    [presets, configuredLists]
  )
  const installedIds = new Set<string>()
  for (const id of selected) {
    const state = installStateByPresetId.get(id)
    if (state?.primaryListId) installedIds.add(state.primaryListId)
    for (const companion of state?.companionListIds ?? [])
      installedIds.add(companion)
  }
  const routeEditors = (config?.route?.rules ?? []).flatMap((rule, index) =>
    rule.list?.some((id) => installedIds.has(id)) ? [{ rule, index }] : []
  )
  const hasRoutes = routeEditors.length > 0 && selectedMode === "route"

  const selectedAncestorByPresetId = useMemo(
    () => resolveCatalogAncestorMap(presets, selected),
    [presets, selected]
  )
  /* eslint-enable react-hooks/preserve-manual-memoization */
  const selectedCatalogWarnings = useMemo(
    () =>
      presets.flatMap((preset) => {
        if (!selected.has(preset.id)) {
          return []
        }
        return (preset.warnings ?? []).map((warning) => ({
          key: `${preset.id}:${warning.code}`,
          presetName: getCatalogPresetName(preset, language),
          warning,
          requiresAcceptance: warning.requiresAcceptance ?? false,
        }))
      }),
    [presets, selected, language]
  )

  const categories = useMemo(() => {
    const present = new Set(displayPresets.map((preset) => preset.category))
    return CATEGORY_ORDER.filter((key) => present.has(key))
  }, [displayPresets])

  const categoryTabs = useMemo<SectionTab<string>[]>(() => {
    const counts = new Map<string, number>()
    for (const preset of displayPresets) {
      if (preset.category) {
        counts.set(preset.category, (counts.get(preset.category) ?? 0) + 1)
      }
    }

    return [
      {
        value: "all",
        label: t("pages.catalog.categories.all"),
        count: displayPresets.length,
      },
      ...categories.map((key) => ({
        value: key,
        label: t(`pages.catalog.categories.${key}`),
        count: counts.get(key) ?? 0,
      })),
    ]
  }, [categories, displayPresets, t])
  const [category, setCategory] = useSectionTab(
    categoryTabs.map((tab) => tab.value),
    "all"
  )

  const visible = useMemo(() => {
    return displayPresets.filter(
      (preset) =>
        (category === "all" || preset.category === category) &&
        matchesCatalogSearch(preset, search, language)
    )
  }, [displayPresets, category, search, language])

  const toggle = (id: string) => {
    setSelected((previous) =>
      applyCatalogSelectionToggle(presets, previous, id)
    )
  }

  const navigateWithSelection = (path: string) => {
    const options = catalogNavigationOptions({
      selectedIds: [...selected],
      search,
      category,
      destination: destination || effectiveDestination,
      sourceDetour,
    })
    // Preserve the source entry too, so the browser's Back button restores
    // the same selection as the explicit return action.
    window.history.replaceState(options.state, "", window.location.href)
    navigate(path, options)
  }

  const cancelPreview = () => {
    if (applyMutation.isPending) return
    setupIntentRef.current = null
    previewMutation.reset()
    applyMutation.reset()
    setSetupIntent(null)
    setSetupPreview(null)
    setAcceptWarnings(false)
    setDestination("")
  }

  const openAddDialog = () => {
    if (!config || selected.size === 0) {
      return
    }
    if (selectedMode === "mixed") {
      toast.error(t("pages.catalog.mixedSelection"), { richColors: true })
      return
    }

    const intent = createCatalogSetupIntent({
      destination: hasRoutes ? DIRECT : effectiveDestination || DIRECT,
      directDestination: DIRECT,
      presets,
      selectedIds: selected,
      selectionMode: selectedMode,
      sourceDetour: effectiveSourceDetour,
      combinedDisplayName: t("pages.catalog.routeRuleName", {
        count: selected.size,
      }),
    })
    if (!intent) {
      toast.error(t("pages.catalog.invalidSelection"), { richColors: true })
      return
    }
    setupIntentRef.current = intent
    applyMutation.reset()
    setSetupIntent(intent)
    setSetupPreview(null)
    setAcceptWarnings(false)
    previewMutation.mutate(intent)
  }

  const confirmAdd = () => {
    if (!setupIntent || previewMutation.isPending || applyMutation.isPending) {
      return
    }

    if (!setupPreview) {
      applyMutation.reset()
      previewMutation.mutate(setupIntent)
      return
    }

    applyMutation.mutate({
      intent: setupIntent,
      preview: setupPreview,
      acceptWarnings,
    })
  }

  const updateSetupIntent = (
    update: (current: CatalogSetupIntent) => CatalogSetupIntent
  ) => {
    previewMutation.reset()
    applyMutation.reset()
    setSetupIntent((current) => {
      const next = current ? update(current) : current
      setupIntentRef.current = next
      return next
    })
    setSetupPreview(null)
    setAcceptWarnings(false)
  }

  const routeItems = [
    { value: DIRECT, label: t("pages.catalog.continue.listsOnly") },
    ...outboundTags.map((tag) => ({
      value: tag,
      label: outboundDisplayNames.get(tag) ?? tag,
    })),
  ]
  const dnsItems = [
    { value: "__none__", label: t("pages.listUpsert.dnsRule.none") },
    ...(setupIntent?.mode === "outbound"
      ? [{ value: "__automatic__", label: t("pages.catalog.setup.autoDns") }]
      : []),
    ...(config?.dns?.servers ?? []).map((server) => ({
      value: server.tag,
      label: getDnsServerDisplayName(server),
    })),
  ]
  const changePolicy = (outbound: string, dns: string) => {
    updateSetupIntent((current) =>
      setCatalogRoute(
        current,
        outbound,
        dns,
        current.selections.length === 1
          ? (current.selections[0].display_name ??
              current.selections[0].preset_id)
          : t("pages.catalog.routeRuleName", {
              count: current.selections.length,
            })
      )
    )
  }
  const setupInstallState = setupPreview
    ? getCatalogSetupInstallState(setupPreview)
    : null
  const setupRepairTarget = getCatalogSetupRepairTarget(
    (previewMutation.error ?? applyMutation.error) as ApiError | null
  )
  const setupCompanions = resolveSelectedCatalogRoutingCompanions(
    presets,
    new Set(
      setupIntent?.selections.map((selection) => selection.preset_id) ?? []
    ),
    language
  )
  const setupRouteRuleCount = setupPreview
    ? (setupPreview.summary.route_rules?.length ??
      (setupPreview.summary.route_rule ? 1 : 0))
    : 0
  const setupDnsRuleCount = setupPreview
    ? (setupPreview.summary.dns_rules?.length ??
      (setupPreview.summary.dns_rule ? 1 : 0))
    : 0

  return (
    <div className="space-y-3">
      <PageHeader
        description={t("pages.catalog.description")}
        title={t("pages.catalog.title")}
      />

      <div className="flex flex-wrap items-center justify-between gap-3 border-y border-border px-3 py-2">
        <p className="text-[13px] text-muted-foreground">
          {/* A configured source is an address the operator typed into
              catalog-source.json, so it is shown as text rather than as a
              link: this page must not turn a hand-edited file into something
              a reader clicks. */}
          {catalogSourceUrl
            ? `${t("pages.catalog.source")} ${catalogSourceUrl}`
            : t("pages.catalog.packagedSource")}
          {/* Только когда каталог действительно откуда-то забирается. У
              каталога из пакета эта дата — время сборки пакета, а не признак
              свежести списков: она не отвечает ни на один вопрос, который
              читатель мог бы задать, и лишь предлагает считать её ответом. */}
          {catalogUpdatedAt && catalogSourceUrl
            ? ` · ${t("pages.catalog.updatedAt", {
                date: catalogUpdatedAt,
              })}`
            : null}
          {displayPresets.length > 0
            ? ` · ${t("pages.catalog.count", {
                count: displayPresets.length,
              })}`
            : null}
        </p>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[13px]">{t("pages.catalog.downloadVia")}</span>
          <Select
            items={[
              { value: "", label: t("pages.catalog.directly") },
              ...outboundTags.map((tag) => ({
                value: tag,
                label: outboundDisplayNames.get(tag) ?? tag,
              })),
            ]}
            onValueChange={(value) => setSourceDetour(String(value ?? ""))}
            value={effectiveSourceDetour}
          >
            <SelectTrigger className="w-auto min-w-56" size="sm">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="">{t("pages.catalog.directly")}</SelectItem>
                {outboundTags.map((tag) => (
                  <SelectItem key={tag} value={tag}>
                    {outboundDisplayNames.get(tag) ?? tag}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          <Button
            disabled={refreshMutation.isPending}
            onClick={() => refreshMutation.mutate()}
            size="sm"
            variant="outline"
          >
            <RefreshCw
              className={cn(
                "mr-1 h-4 w-4",
                refreshMutation.isPending && "animate-spin"
              )}
            />
            {catalogSourceUrl
              ? t("pages.catalog.checkNow")
              : t("pages.catalog.rememberDetour")}
          </Button>
        </div>
      </div>

      <SectionTabs
        ariaLabel={t("pages.catalog.categoriesAriaLabel")}
        onValueChange={setCategory}
        tabs={categoryTabs}
        value={category}
      />

      <Input
        onChange={(event) => setSearch(event.target.value)}
        placeholder={t("pages.catalog.searchPlaceholder")}
        value={search}
      />

      {catalogQuery.isLoading ? <TableSkeleton /> : null}

      {!catalogQuery.isLoading && visible.length === 0 ? (
        <ListPlaceholder
          description={t("pages.catalog.empty")}
          title={t("pages.catalog.emptyTitle")}
        />
      ) : null}

      {/* Каталог прокручивается внутри себя: восемьдесят семь заготовок
          уводили нижнюю панель с выбором маршрута далеко за экран, и
          чтобы нажать «Добавить», приходилось листать обратно.

          На телефоне — нет: там это была прокрутка внутри прокрутки, полстраницы
          высотой, и заготовка обрывалась на полуслове. Панель с «Добавить» и
          так прибита к низу экрана, листать обратно не нужно. */}
      <div className="divide-y border-y sm:max-h-[55vh] sm:overflow-y-auto">
        {visible.map((preset) => {
          const notice = getCatalogPresetNotice(preset, language)
          const sourceSummary = getCatalogPresetSourceSummary(preset)
          const companionSummaries = getCatalogRoutingCompanionSourceSummaries(
            preset,
            presets,
            language
          )
          const presetAction = preset.engines?.singbox?.action
          const blocks = presetAction === "reject"
          const staysDirect = presetAction === "direct"
          const installState = installStateByPresetId.get(preset.id)
          const installedListId = installState?.primaryListId
          const installedList = installedListId
            ? config?.lists?.[installedListId]
            : undefined
          const selectedAncestor = selectedAncestorByPresetId.get(preset.id)
          const exactlyInstalled = installState?.kind === "installed"
          const selectionUnavailable = !canSelectCatalogPreset(
            installState,
            selectedAncestor
          )
          const refreshState = installedListId
            ? listRefreshState[installedListId]
            : undefined
          const refreshDetour = refreshState?.last_detour
            ? (outboundDisplayNames.get(refreshState.last_detour) ??
              refreshState.last_detour)
            : undefined

          return (
            <label
              className={cn(
                // По верхнему краю, а не по центру: у заготовки с описанием и
                // временем обновления строка вырастает в блок, и галочка
                // уезжала на его середину — глазом её приходилось искать.
                "flex items-start gap-3 px-3 py-2.5 text-sm",
                selectionUnavailable
                  ? "cursor-not-allowed"
                  : "cursor-pointer hover:bg-secondary"
              )}
              key={preset.id}
            >
              <input
                checked={selected.has(preset.id)}
                className="mt-0.5 size-4 shrink-0 accent-[var(--primary)]"
                disabled={selectionUnavailable}
                onChange={() => toggle(preset.id)}
                type="checkbox"
              />
              {/* На телефоне заготовка — это карточка: сначала название во всю
                  ширину, под ним описание, и только потом мелким шрифтом «что
                  внутри» и «куда пойдёт». Раньше все три части стояли в один
                  ряд, и на «Все AI сервисы» оставалось полтора слова. На
                  широком экране ряд остаётся прежним. */}
              <span className="flex min-w-0 flex-1 flex-col gap-1.5 sm:flex-row sm:items-start sm:gap-3">
                <span className="min-w-0 flex-1">
                  <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span className="min-w-0 break-words sm:truncate">
                      {getCatalogPresetName(preset, language)}
                    </span>
                    {exactlyInstalled ? (
                      <span className="shrink-0 text-xs font-medium text-success">
                        {t("pages.catalog.installed")}
                      </span>
                    ) : installState?.kind === "partial" ? (
                      <span className="shrink-0 text-xs font-medium text-warning-foreground">
                        {t("pages.catalog.partial")}
                      </span>
                    ) : installState?.kind === "covered" &&
                      installState.coveredBy ? (
                      <span className="shrink-0 text-xs font-medium text-primary">
                        {t("pages.catalog.coveredByInstalled", {
                          name: getCatalogPresetName(
                            installState.coveredBy,
                            language
                          ),
                        })}
                      </span>
                    ) : selectedAncestor ? (
                      <span className="shrink-0 text-xs font-medium text-primary">
                        {t("pages.catalog.coveredBySelection", {
                          name: getCatalogPresetName(
                            selectedAncestor,
                            language
                          ),
                        })}
                      </span>
                    ) : null}
                  </span>
                  {notice ? (
                    <span className="mt-1 block text-xs text-muted-foreground">
                      {notice}
                    </span>
                  ) : null}
                  {companionSummaries.length > 0 ? (
                    <span className="mt-1 block space-y-0.5 text-xs font-medium text-primary">
                      {companionSummaries.map((companion) => (
                        <span className="block" key={companion.id}>
                          {companion.cidrCount > 0
                            ? t("pages.catalog.ipCompanionInline", {
                                name: companion.name,
                                count: companion.cidrCount,
                              })
                            : companion.urlBacked
                              ? t("pages.catalog.ipCompanionRemote", {
                                  name: companion.name,
                                })
                              : t("pages.catalog.ipCompanionGeneric", {
                                  name: companion.name,
                                })}
                        </span>
                      ))}
                    </span>
                  ) : null}
                  {(preset.warnings?.length ?? 0) > 0 ? (
                    <span className="mt-1 flex items-start gap-1.5 text-xs text-warning-foreground">
                      <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
                      <span>
                        {preset.warnings?.map((warning) => (
                          <span className="block" key={warning.code}>
                            <CatalogWarningText warning={warning} />
                          </span>
                        ))}
                      </span>
                    </span>
                  ) : null}
                  {installedList?.url ? (
                    <CatalogListRefreshSummary
                      detour={refreshDetour}
                      state={refreshState}
                    />
                  ) : null}
                </span>
                {/* «Что внутри» и «куда пойдёт» — одной строкой на телефоне.
                    `sm:contents` убирает эту обёртку на широком экране, и обе
                    подписи снова становятся отдельными колонками ряда. */}
                <span className="flex flex-wrap items-center gap-1.5 sm:contents">
                  <span className="flex shrink-0 flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                    <span>
                      {sourceSummary.urlBacked
                        ? t("pages.catalog.ruleSet")
                        : sourceSummary.domainCount > 0 &&
                            sourceSummary.cidrCount > 0
                          ? t("pages.catalog.domainsAndCidrs", {
                              domains: sourceSummary.domainCount,
                              cidrs: sourceSummary.cidrCount,
                            })
                          : sourceSummary.cidrCount > 0
                            ? t("pages.catalog.cidrs", {
                                count: sourceSummary.cidrCount,
                              })
                            : t("pages.catalog.domains", {
                                count: sourceSummary.domainCount,
                              })}
                    </span>
                    {sourceSummary.hasIpCompanion ? (
                      <span
                        className="rounded-sm bg-primary/10 px-1.5 py-0.5 font-medium text-primary"
                        title={t("pages.catalog.ipCompanionHint", {
                          count: sourceSummary.companionCount,
                        })}
                      >
                        {t("pages.catalog.ipCompanionBadge")}
                      </span>
                    ) : null}
                  </span>
                  <span
                    className={cn(
                      "shrink-0 rounded-full px-2 py-0.5 text-xs",
                      blocks
                        ? "bg-destructive/10 text-destructive"
                        : staysDirect
                          ? "bg-muted text-muted-foreground"
                          : "bg-success/10 text-success"
                    )}
                  >
                    {blocks
                      ? t("pages.catalog.actionBlock")
                      : staysDirect
                        ? t("pages.catalog.actionDirect")
                        : t("pages.catalog.actionTunnel")}
                  </span>
                </span>
              </span>
            </label>
          )
        })}
      </div>

      {!setupIntent ? (
        <CatalogSourcePreviews
          key={selectConfigRevision(configQuery.data)}
          presets={presets}
          selected={selected}
          detour={effectiveSourceDetour}
        />
      ) : null}

      {selectedCatalogWarnings.length > 0 ? (
        <Alert variant="warning">
          <AlertTriangleIcon className="size-4" />
          <AlertTitle>{t("pages.catalog.risks.title")}</AlertTitle>
          <AlertDescription>
            <ul className="mt-1 space-y-1">
              {selectedCatalogWarnings.map((notice) => (
                <li key={notice.key}>
                  <span className="font-medium">{notice.presetName}:</span>{" "}
                  <CatalogWarningText warning={notice.warning} />
                  {notice.requiresAcceptance
                    ? ` ${t("pages.catalog.risks.requiresAcceptance")}`
                    : null}
                </li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      ) : null}

      <BottomActionBar contentClassName="justify-between">
        <span className="text-[13px] text-muted-foreground">
          {t("pages.catalog.selected", { count: selected.size })}
        </span>
        <div className="flex flex-wrap items-center gap-2">
          {selectedMode === "reject"
            ? t("pages.catalog.blockSelected")
            : selectedMode === "direct"
              ? t("pages.catalog.directSelected")
              : null}
          {selectedMode === "mixed" ? (
            <span className="max-w-80 text-[12px] text-destructive">
              {t("pages.catalog.mixedSelectionShort")}
            </span>
          ) : null}
          <Button
            disabled={
              !config ||
              selected.size === 0 ||
              configMutationPending ||
              previewMutation.isPending ||
              applyMutation.isPending ||
              selectedMode === "mixed"
            }
            onClick={openAddDialog}
          >
            {hasRoutes
              ? t("pages.catalog.setup.manageRoute")
              : t("pages.catalog.add")}
          </Button>
        </div>
      </BottomActionBar>

      <Dialog
        onOpenChange={(open) => {
          if (!open) cancelPreview()
        }}
        open={setupIntent !== null}
      >
        <DialogContent className="max-h-[calc(100dvh-0.75rem)] overflow-y-auto max-sm:top-auto max-sm:bottom-0 max-sm:left-0 max-sm:max-w-none max-sm:translate-x-0 max-sm:translate-y-0 max-sm:rounded-b-none max-sm:border-x-0 max-sm:border-b-0 sm:max-h-[90svh] sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>{t("pages.catalog.naming.title")}</DialogTitle>
            <DialogDescription>
              {t("pages.catalog.naming.description")}
            </DialogDescription>
          </DialogHeader>
          {setupIntent ? (
            <div className="space-y-5">
              {hasRoutes ? (
                <section className="space-y-2">
                  <p>{t("pages.catalog.setup.existingRoute")}</p>
                  {routeEditors.map(({ rule, index }) => (
                    <Button
                      key={index}
                      type="button"
                      variant="link"
                      className="h-auto max-w-full text-left whitespace-normal"
                      disabled={applyMutation.isPending}
                      onClick={() =>
                        navigate(getRuleEditHref("routing-rules", rule, index))
                      }
                    >
                      {t("pages.catalog.setup.editRoute", {
                        name: rule.display_name || rule.id || "#" + (index + 1),
                        outbound:
                          outboundDisplayNames.get(rule.outbound) ??
                          rule.outbound,
                      })}
                      {rule.enabled === false
                        ? t("pages.catalog.setup.inactiveRoute")
                        : null}
                      {(rule.list?.length ?? 0) > 1
                        ? t("pages.catalog.setup.sharedRoute")
                        : null}
                    </Button>
                  ))}
                </section>
              ) : selectedMode === "route" ? (
                <>
                  <div className="space-y-1.5">
                    <Label htmlFor="catalog-outbound">
                      {t("pages.catalog.routeTo")}
                    </Label>
                    <Select
                      items={routeItems}
                      value={setupIntent.outbound_tag ?? DIRECT}
                      disabled={applyMutation.isPending}
                      onValueChange={(value) => {
                        if (!value) return
                        setDestination(value)
                        changePolicy(
                          value === DIRECT ? "" : value,
                          setupIntent.dns_server_tag ?? ""
                        )
                      }}
                    >
                      <SelectTrigger
                        ref={destinationRef}
                        id="catalog-outbound"
                        className="w-full"
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {routeItems.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    {!outboundTags.length ? (
                      <Button
                        type="button"
                        variant="outline"
                        disabled={applyMutation.isPending}
                        onClick={() =>
                          navigateWithSelection("/transports/create")
                        }
                      >
                        <PlusIcon />
                        {t("pages.catalog.addTunnel")}
                      </Button>
                    ) : null}
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="catalog-dns">
                      {t("pages.listUpsert.dnsRule.title")}
                    </Label>
                    <Select
                      items={dnsItems}
                      value={
                        setupIntent.dns_mode === "automatic"
                          ? "__automatic__"
                          : (setupIntent.dns_server_tag ?? "__none__")
                      }
                      disabled={applyMutation.isPending}
                      onValueChange={(value) => {
                        if (value)
                          changePolicy(
                            setupIntent.outbound_tag ?? "",
                            value === "__none__" ? "" : value
                          )
                      }}
                    >
                      <SelectTrigger id="catalog-dns" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {dnsItems.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </div>
                </>
              ) : (
                <p>
                  {t(
                    selectedMode === "reject"
                      ? "pages.catalog.setup.batchPolicyBlock"
                      : "pages.catalog.setup.batchPolicyDirectRoute"
                  )}
                </p>
              )}
              <div className="space-y-3">
                {setupIntent.selections.map((selection, index) => (
                  <div className="space-y-1.5" key={selection.preset_id}>
                    <Label htmlFor={`catalog-list-name-${index}`}>
                      {t("pages.catalog.naming.listName")}
                    </Label>
                    <Input
                      disabled={applyMutation.isPending}
                      id={`catalog-list-name-${index}`}
                      maxLength={80}
                      onChange={(event) =>
                        updateSetupIntent((current) =>
                          updateCatalogSetupSelectionName(
                            current,
                            selection.preset_id,
                            event.target.value
                          )
                        )
                      }
                      value={selection.display_name ?? ""}
                    />
                  </div>
                ))}
              </div>
              <CatalogSourcePreviews
                key={selectConfigRevision(configQuery.data)}
                presets={presets}
                selected={
                  new Set(
                    setupIntent.selections.map(
                      (selection) => selection.preset_id
                    )
                  )
                }
                detour={effectiveSourceDetour}
              />
              {setupIntent.mode !== "none" ? (
                <div className="space-y-1.5 border-t border-border pt-4">
                  <Label htmlFor="catalog-route-rule-name">
                    {t("pages.catalog.naming.routeRuleName")}
                  </Label>
                  <Input
                    disabled={applyMutation.isPending}
                    id="catalog-route-rule-name"
                    maxLength={80}
                    onChange={(event) =>
                      updateSetupIntent((current) =>
                        updateCatalogSetupRuleName(
                          current,
                          "route_display_name",
                          event.target.value
                        )
                      )
                    }
                    value={setupIntent.route_display_name ?? ""}
                  />
                </div>
              ) : null}
              {setupIntent.dns_mode !== "none" ? (
                <div className="space-y-1.5">
                  <Label htmlFor="catalog-dns-rule-name">
                    {t("pages.catalog.naming.dnsRuleName")}
                  </Label>
                  <Input
                    disabled={applyMutation.isPending}
                    id="catalog-dns-rule-name"
                    maxLength={80}
                    onChange={(event) =>
                      updateSetupIntent((current) =>
                        updateCatalogSetupRuleName(
                          current,
                          "dns_display_name",
                          event.target.value
                        )
                      )
                    }
                    value={setupIntent.dns_display_name ?? ""}
                  />
                  {setupIntent.dns_mode === "automatic" ? (
                    <p className="text-xs text-muted-foreground">
                      {t("pages.catalog.setup.automaticDnsHint")}
                    </p>
                  ) : null}
                </div>
              ) : null}

              {previewMutation.isPending ? (
                <div
                  aria-live="polite"
                  className="space-y-2 border-t border-border pt-4"
                >
                  <Skeleton className="h-5 w-48" />
                  <Skeleton className="h-4 w-full" />
                </div>
              ) : null}

              {setupRepairTarget ? (
                <Alert variant="warning">
                  <AlertTitle>
                    {t("pages.catalog.continue.setupIncomplete")}
                  </AlertTitle>
                  <AlertDescription>
                    {setupRepairTarget === "dns"
                      ? t("pages.catalog.continue.configureDns", {
                          route:
                            outboundDisplayNames.get(
                              setupIntent.outbound_tag ?? ""
                            ) ?? t("pages.catalog.continue.selectedVpn"),
                        })
                      : t("pages.catalog.continue.chooseRoute")}
                    <div className="mt-3 flex flex-wrap gap-2">
                      {setupRepairTarget === "dns" ? (
                        <Button
                          variant="outline"
                          onClick={() => navigateWithSelection("/dns-servers")}
                        >
                          {t("pages.catalog.continue.openDns")}
                        </Button>
                      ) : (
                        <Button
                          variant="outline"
                          onClick={() => {
                            setDestination("")
                            changePolicy("", "")
                            requestAnimationFrame(() =>
                              destinationRef.current?.focus()
                            )
                          }}
                        >
                          {t("pages.catalog.continue.selectRoute")}
                        </Button>
                      )}
                    </div>
                  </AlertDescription>
                </Alert>
              ) : null}

              {setupPreview ? (
                <div className="space-y-3 border-t border-border pt-4">
                  <Alert>
                    <ShieldCheckIcon className="size-4" />
                    <AlertTitle>
                      {t("pages.catalog.setup.previewReady")}
                    </AlertTitle>
                    <AlertDescription>
                      {t("pages.catalog.setup.previewSummary", {
                        lists: setupInstallState?.pending.length ?? 0,
                        routes: setupRouteRuleCount,
                        dnsRules: setupDnsRuleCount,
                        route: setupPreview.summary.route_rule
                          ? (outboundDisplayNames.get(
                              setupPreview.summary.route_rule.outbound
                            ) ?? setupPreview.summary.route_rule.outbound)
                          : t("pages.catalog.setup.noRoute"),
                        dns: setupPreview.summary.dns_rule?.server
                          ? (setupPreview.summary.dns_server?.display_name ??
                            config?.dns?.servers?.find(
                              (server) =>
                                server.tag ===
                                setupPreview.summary.dns_rule?.server
                            )?.display_name ??
                            setupPreview.summary.dns_rule.server)
                          : t("pages.catalog.setup.noDnsRule"),
                      })}
                    </AlertDescription>
                  </Alert>

                  <div className="overflow-hidden rounded-md border border-border">
                    <div className="bg-secondary/45 px-3 py-2 text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                      {t("pages.catalog.setup.planTitle")}
                    </div>
                    <div className="divide-y divide-border">
                      {setupPreview.summary.lists.map((list) => {
                        const companion = setupCompanions.get(list.preset_id)
                        const typeLabel = companion
                          ? companion.cidrCount > 0
                            ? t("pages.catalog.setup.ipListCidrs", {
                                count: companion.cidrCount,
                              })
                            : t("pages.catalog.setup.ipListRemote")
                          : list.has_inline_domains && list.has_inline_cidrs
                            ? t("pages.catalog.setup.mixedList")
                            : list.has_inline_cidrs
                              ? t("pages.catalog.setup.ipList")
                              : list.has_inline_domains
                                ? t("pages.catalog.setup.domainList")
                                : list.url_backed
                                  ? t("pages.catalog.setup.remoteList")
                                  : t("pages.catalog.setup.localList")
                        return (
                          <div
                            className="flex min-w-0 items-center justify-between gap-3 px-3 py-2 text-sm"
                            key={`${list.preset_id}:${list.technical_id}`}
                          >
                            <span className="min-w-0">
                              <span className="block truncate font-medium">
                                {list.display_name}
                              </span>
                              <span className="block text-xs text-muted-foreground">
                                {typeLabel}
                              </span>
                            </span>
                            <span
                              className={cn(
                                "shrink-0 text-xs font-medium",
                                list.already_installed
                                  ? "text-success"
                                  : "text-primary"
                              )}
                            >
                              {t(
                                setupInstallState?.singleListUpdate
                                  ? "pages.catalog.setup.willUpdate"
                                  : list.already_installed
                                    ? "pages.catalog.setup.willReuse"
                                    : "pages.catalog.setup.willAdd"
                              )}
                            </span>
                          </div>
                        )
                      })}
                    </div>
                  </div>

                  {setupInstallState &&
                  !setupInstallState.singleListUpdate &&
                  setupInstallState.installed.length > 0 ? (
                    <Alert>
                      <ShieldCheckIcon className="size-4" />
                      <AlertTitle>
                        {t("pages.catalog.setup.alreadyInstalledTitle")}
                      </AlertTitle>
                      <AlertDescription>
                        {t("pages.catalog.setup.alreadyInstalled", {
                          lists: setupInstallState.installed
                            .map((list) => list.display_name)
                            .join(", "),
                        })}
                      </AlertDescription>
                    </Alert>
                  ) : null}

                  {setupPreview.warnings.map((warning) => (
                    <Alert
                      key={`${warning.code}:${warning.path}`}
                      variant="warning"
                    >
                      <AlertTriangleIcon className="size-4" />
                      <AlertTitle>
                        {t("pages.catalog.setup.warningTitle")}
                      </AlertTitle>
                      <AlertDescription>
                        {getCatalogSetupWarningMessage(warning, t)}
                      </AlertDescription>
                    </Alert>
                  ))}

                  {setupPreview.requires_warning_acceptance ? (
                    <label className="flex items-start gap-3 text-sm">
                      <input
                        checked={acceptWarnings}
                        className="mt-0.5 size-4 accent-[var(--primary)]"
                        onChange={(event) =>
                          setAcceptWarnings(event.target.checked)
                        }
                        type="checkbox"
                      />
                      <span>{t("pages.catalog.setup.acceptWarnings")}</span>
                    </label>
                  ) : null}
                </div>
              ) : null}
            </div>
          ) : null}
          <DialogFooter>
            <Button
              disabled={applyMutation.isPending}
              onClick={cancelPreview}
              variant="outline"
            >
              {t("common.cancel")}
            </Button>
            <Button
              disabled={
                configMutationPending ||
                previewMutation.isPending ||
                applyMutation.isPending ||
                Boolean(setupInstallState?.noChanges) ||
                Boolean(
                  setupPreview?.requires_warning_acceptance && !acceptWarnings
                )
              }
              onClick={confirmAdd}
            >
              {applyMutation.isPending
                ? t("pages.catalog.setup.applying")
                : setupInstallState?.noChanges
                  ? t("pages.catalog.setup.alreadyInstalledButton")
                  : setupInstallState?.singleListUpdate
                    ? t("pages.catalog.setup.updateList")
                    : setupPreview
                      ? t("pages.catalog.naming.confirm")
                      : t("pages.catalog.setup.preview")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
