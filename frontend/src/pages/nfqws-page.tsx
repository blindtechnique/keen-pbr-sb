import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BlobSelector, WanIpv6Check } from "@/components/nfqws/strategy-tools"
import { dnsPatchStatus, toggleDnsPatch } from "@/lib/nfqws-dns-patch"
import { NfqwsPanelSettings } from "@/components/nfqws/panel-settings"
import { newStrategyNameAllowed, prepareNfqwsImport } from "@/lib/nfqws-import"
import { CdnLab } from "@/components/nfqws/cdn-lab"
import {
  ArchiveIcon,
  BookmarkIcon,
  ChevronDownIcon,
  DownloadIcon,
  EraserIcon,
  ExternalLinkIcon,
  FilePlusIcon,
  LoaderCircleIcon,
  PlayIcon,
  PowerIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SaveIcon,
  UploadIcon,
  WrenchIcon,
} from "lucide-react"
import { useSearch } from "wouter"
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"

import {
  subscribeComponentTransaction,
  type ComponentTransactionProgress,
} from "@/api/component-transaction-events"
import { useTranslation } from "react-i18next"
import { toast } from "sonner"

import { KeenPencilIcon, KeenTrashIcon } from "@/components/shared/keen-icons"
import { NfqwsProfileCards } from "@/components/nfqws/profile-cards"
import {
  ActivityPanel,
  Studio,
  Versions,
  type Activity,
  type Release,
} from "@/components/nfqws/studio"
import {
  fileInventory,
  unlistedDependencies,
  missingAssets,
  strategyFiles,
  neededLists,
  listSources,
} from "@/lib/nfqws-studio"
import { NfqwsPresetGroup } from "@/components/nfqws/preset-group"
import { NfqwsValidationErrorMessage } from "@/components/nfqws/validation-error-message"
import {
  NfqwsFileContent,
  type NfqwsFileContentResponse,
} from "@/components/nfqws/file-content"
import { StrategyBreakdown } from "@/components/nfqws/strategy-breakdown"
import { DataTable } from "@/components/shared/data-table"
import { ListPlaceholder } from "@/components/shared/list-placeholder"
import { PageActionBar } from "@/components/shared/page-action-bar"
import { PageHeader } from "@/components/shared/page-header"
import { HelpHint } from "@/components/shared/help-hint"
import { SectionHeading } from "@/components/shared/section-heading"
import { SegmentedControl } from "@/components/shared/segmented-control"
import { TableSkeleton } from "@/components/shared/table-skeleton"
import { KeeneticStatus } from "@/components/shared/keenetic-status"
import { OperationErrorMessage } from "@/components/shared/operation-error-message"
import { SectionTabs, type SectionTab } from "@/components/shared/section-tabs"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"

const MODE_OPTIONS = ["MODE_AUTO", "MODE_LIST", "MODE_ALL"] as const

import { Switch } from "@/components/ui/switch"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Checkbox } from "@/components/ui/checkbox"
import { CodeEditor } from "@/components/shared/code-editor"
import {
  Field,
  FieldContent,
  FieldHint,
  FieldLabel,
} from "@/components/shared/field"
import {
  DEFAULT_LOG_FILE_BYTES,
  DEFAULT_LOG_MAX_AGE_DAYS,
  LOG_SETTINGS_QUERY_KEY,
  loadLogSettings,
  logFileSizeChoices,
  logAgeChoices,
  logSizeUnit,
  saveLogSettings,
  updateLogSettingsDraft,
} from "@/lib/log-settings"
import type { LogSettingsRequest } from "@/api/generated/model"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  formatNfqwsConfig,
  nfqwsConfigChanged,
  parseNfqwsConfig,
  type NfqwsConfigForm,
} from "@/lib/nfqws-config"
import {
  ANDROID_CONNECTIVITY_DOMAINS,
  androidConnectivityEnabled,
} from "@/lib/nfqws-connectivity"
import { formatDownloadTimestamp } from "@/lib/download"
import {
  InvalidNfqwsBackupError,
  NfqwsBackupScopeMissingError,
  createNfqwsBackupSelection,
  hasNfqwsBackupFiles,
  parseNfqwsBackupBundle,
  selectNfqwsBackupBundle,
  selectNfqwsBackupFiles,
  type NfqwsBackupScope,
} from "@/lib/nfqws-backup"
import {
  createBackup,
  downloadBackup,
  InvalidBackupBundleError,
  parseBackupBundle,
  restoreBackup as restoreBackupBundle,
  type BackupSelection,
} from "@/lib/backup"
import {
  NFQWS_UPDATE_QUERY_KEY,
  classifyNfqwsUpdateNotice,
  nfqwsAction,
  nfqwsUpdateQueryOptions,
  saveNfqwsConnectivityExclusions,
  nfqwsConnectivityListWasSaved,
  type NfqwsActionResult,
  type NfqwsRotatorState,
  type NfqwsUpdateStatus,
} from "@/api/nfqws"
import { copyText } from "@/lib/clipboard"
import { cn } from "@/lib/utils"
import {
  nfqwsUpgradeBlockKind,
  nfqwsUpgradeAllowed,
  nfqwsUpgradeButton,
  nfqwsUpgradeMissingGuarantees,
  type NfqwsUpgradeCapability,
} from "@/lib/nfqws-upgrade-capability"
import {
  strategySections,
  canonicalNfqwsProfileTier,
  nfqwsBreakdownSubject,
  nfqwsStrategyIsApplied,
  nfqwsBuiltinStrategyDisplayKey,
  nfqwsBuiltinTitle,
  nfqwsBundle,
} from "@/pages/nfqws-strategy-model"

type NfqwsFile = {
  name: string
  category: "config" | "list" | "lua" | "log"
  removable: boolean
  size: number
}
type Strategy = {
  name: string
  builtin: boolean
  overridden: boolean
  // Optional so a page talking to an older backend degrades to the marker
  // rule rather than dropping every bundled profile out of the cards.
  canonical?: boolean
  rollback_snapshot?: boolean
  content: string
}
type Status = {
  installed: boolean
  running: boolean
  process_running: boolean
  queue_active: boolean
  version: string
  blob_files?: string[]
  files: NfqwsFile[]
  strategies: Strategy[]
  active_strategy: string
  config_pending?: boolean
  rotator_state: NfqwsRotatorState & { events?: Activity[] }
  // Optional so a page talking to an older backend degrades to "nothing to
  // say" rather than to a confident wrong answer.
  transaction_state?: string
  restore_point?: string
  upgrade_capability?: NfqwsUpgradeCapability
  restore_capability?: {
    available: boolean
    exact_package_state: boolean
    limitation: string
  }
}
const NFQWS_TAB_VALUES = [
  "strategies",
  "settings",
  "files",
  "probe",
  "diagnostics",
] as const

type Tab = (typeof NFQWS_TAB_VALUES)[number]

type OperationState = {
  open: boolean
  pending: boolean
  success?: boolean
  title: string
  output: string
  error?: unknown
  errorSummary?: string
}

type DraftFile = {
  category: "list" | "lua"
  name: string
  content: string
}

type RunOperation = (
  title: string,
  operation: () => Promise<NfqwsActionResult>,
  successMessage: string,
  errorSummary?: string
) => Promise<boolean>

export function NfqwsPage() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const query = useQuery<Status>({
    queryKey: ["nfqws"],
    queryFn: async () => {
      const response = await fetch("/api/nfqws")
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      return response.json()
    },
    refetchInterval: 10_000,
  })
  const status = query.data
  const upgradeBlockedDescription =
    nfqwsUpgradeBlockKind(status?.upgrade_capability) === "metadata_unverified"
      ? t("nfqws.upgradeMetadataUnverifiedDescription")
      : t("nfqws.upgradeUnavailableDescription")
  const backupImportRef = useRef<HTMLInputElement>(null)
  const [backupOpen, setBackupOpen] = useState(false)
  const [backupImportScope, setBackupImportScope] =
    useState<NfqwsBackupScope>("all")
  const [backupPending, setBackupPending] = useState<{
    action: "download" | "restore"
    scope: NfqwsBackupScope
  } | null>(null)
  const [probeDirty, setProbeDirty] = useState(false)
  const [ttlDirty, setTtlDirty] = useState(false)
  const [backupRevision, setBackupRevision] = useState(0)
  const [configDirty, setConfigDirty] = useState(false)
  // Backward-compatible fallback for panels connected to an older daemon.
  const [localPending, setConfigPending] = useState(false)
  const configPending = status?.config_pending ?? localPending
  const [strategyDirty, setStrategyDirty] = useState(false)
  const [refreshPending, setRefreshPending] = useState(false)
  const search = useSearch()
  const [tab, setTab] = useState<Tab>("strategies")
  useEffect(() => {
    if (new URLSearchParams(search).get("tab") === "probe") setTab("probe")
  }, [search])
  const [maintenance, setMaintenance] = useState(false)
  const [logsOpen, setLogsOpen] = useState(false)
  // Какой из двух файловых редакторов открыт внутри вкладки «Файлы».
  const [filesCategory, setFilesCategory] = useState<"list" | "lua">("list")
  const [upgradeOpen, setUpgradeOpen] = useState(false)
  const [installOpen, setInstallOpen] = useState(false)
  const [release, setRelease] = useState<Release>()
  const [restoreOpen, setRestoreOpen] = useState(false)
  // The component update already captures its restore point. Downloading a
  // separate secret-bearing archive is optional and may ask for a password.
  const [downloadUpgradeBackup, setDownloadUpgradeBackup] = useState(false)
  const [drafts, setDrafts] = useState<Record<string, DraftFile>>({})
  const [operation, setOperation] = useState<OperationState>({
    open: false,
    pending: false,
    title: "",
    output: "",
  })
  const serviceToggleMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) => nfqwsAction(payload),
    onSuccess: async (_, payload) => {
      if (payload.command === "start") setConfigPending(false)
      await queryClient.invalidateQueries({ queryKey: ["nfqws"] })
    },
    onError: (error) => toast.error(error.message, { richColors: true }),
  })
  const updateQuery = useQuery({
    ...nfqwsUpdateQueryOptions(),
    enabled: status?.installed === true,
  })
  // Одно решение на кнопку, посчитанное там же, где живут остальные правила
  // обновления. Страница только рисует то, что ей сказали.
  const upgradeButton = nfqwsUpgradeButton(
    updateQuery.data,
    status?.upgrade_capability,
    operation.pending,
    updateQuery.isFetching
  )

  const runOperation: RunOperation = async (
    title,
    execute,
    successMessage,
    errorSummary
  ) => {
    setOperation({
      open: true,
      pending: true,
      title,
      output: t("nfqws.operationRunning"),
    })
    try {
      const result = await execute()
      await queryClient.invalidateQueries({ queryKey: ["nfqws"] })
      const output = result.output?.trim() || successMessage
      setOperation({
        open: true,
        pending: false,
        success: true,
        title,
        output: result.strategy_created
          ? `${output}\n\n${t("nfqws.defaultStrategyCreated", {
              name: result.strategy_created,
            })}`
          : output,
      })
      return true
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      setOperation({
        open: true,
        pending: false,
        success: false,
        title,
        output: errorSummary ? "" : message,
        ...(errorSummary ? { error, errorSummary } : {}),
      })
      return false
    }
  }

  const runUpgrade = async () => {
    setUpgradeOpen(false)
    if (!nfqwsUpgradeAllowed(status?.upgrade_capability)) {
      toast.error(upgradeBlockedDescription, {
        richColors: true,
      })
      return
    }
    if (downloadUpgradeBackup) {
      const groups: BackupSelection = {
        general: false,
        transports: false,
        outbounds: false,
        dns: false,
        routing: false,
        nfqws_config: true,
        nfqws_lists: true,
      }
      try {
        const backup = await createBackup(groups)
        downloadBackup(
          backup,
          `keen-pbr-sb-nfqws-before-update-${formatDownloadTimestamp()}.json`
        )
      } catch (error) {
        setOperation({
          open: true,
          pending: false,
          success: false,
          title: t("nfqws.upgrade"),
          output: "",
          error,
          errorSummary: t("configTransfer.exportFailed"),
        })
        return
      }
    }
    const completed = await runOperation(
      t("nfqws.upgrade"),
      () =>
        release
          ? nfqwsAction({
              action: "upgrade_version",
              version: release.version,
              sha256: release.sha256,
            })
          : nfqwsAction({ action: "upgrade" }),
      t("nfqws.operationCompleted"),
      t("nfqws.operationFailed")
    )
    if (completed) {
      try {
        const latest = await nfqwsAction<NfqwsUpdateStatus>({
          action: "check_update",
          force: true,
        })
        queryClient.setQueryData(NFQWS_UPDATE_QUERY_KEY, latest)
      } catch {
        await queryClient.invalidateQueries({
          queryKey: NFQWS_UPDATE_QUERY_KEY,
        })
      }
    }
  }

  const runInstall = async () => {
    setInstallOpen(false)
    await runOperation(
      t("nfqws.install"),
      () =>
        nfqwsAction(
          release
            ? {
                action: "install_version",
                version: release.version,
                sha256: release.sha256,
              }
            : { action: "install" }
        ),
      t("nfqws.operationCompleted"),
      t("nfqws.operationFailed")
    )
    // Success or failure, the page's idea of "installed" may have changed;
    // runOperation already invalidated the status query.
  }

  const refreshAll = async () => {
    setRefreshPending(true)
    try {
      const refreshed = await query.refetch()
      if (!refreshed.data?.installed) {
        toast.info(t("nfqws.notInstalled.title"))
        return
      }
      const latest = await nfqwsAction<NfqwsUpdateStatus>({
        action: "check_update",
        force: true,
      })
      queryClient.setQueryData(NFQWS_UPDATE_QUERY_KEY, latest)
      const notice = classifyNfqwsUpdateNotice(latest)
      if (notice === "degraded") {
        toast.warning(t("nfqws.updateStateUnverified"), {
          richColors: true,
        })
      } else if (notice === "available") {
        toast.success(t("nfqws.updateAvailable", { version: latest.latest }))
      } else {
        toast.success(t("nfqws.upToDate"))
      }
    } catch (error) {
      await queryClient.invalidateQueries({
        queryKey: NFQWS_UPDATE_QUERY_KEY,
      })
      toast.error(
        <OperationErrorMessage
          error={error}
          fallbackSummary={t("pages.settings.softwareUpdate.checkFailed")}
        />,
        { richColors: true }
      )
    } finally {
      setRefreshPending(false)
    }
  }

  const saveDrafts = async (restart: boolean) => {
    const files = Object.values(drafts)
    if (files.length === 0) return
    const completed = await runOperation(
      restart ? t("nfqws.saveAndRestart") : t("nfqws.saveDrafts"),
      () => nfqwsAction({ action: "save_files", files, restart }),
      t("nfqws.saved"),
      t("nfqws.settingsSaveFailed")
    )
    if (completed) {
      if (restart) setConfigPending(false)
      setDrafts({})
      await queryClient.invalidateQueries({ queryKey: ["nfqws", "file"] })
    }
  }
  const listDraftCount = Object.values(drafts).filter(
    (draft) => draft.category === "list"
  ).length
  const luaDraftCount = Object.values(drafts).filter(
    (draft) => draft.category === "lua"
  ).length
  const configScopeDirty =
    configDirty || strategyDirty || probeDirty || ttlDirty || luaDraftCount > 0
  const scopeHasDrafts = (scope: NfqwsBackupScope) =>
    (scope !== "list" && configScopeDirty) ||
    (scope !== "config" && listDraftCount > 0)

  const exportBackup = async (scope: NfqwsBackupScope) => {
    setBackupPending({ action: "download", scope })
    try {
      const suffix =
        scope === "config" ? "config" : scope === "list" ? "lists" : "all"
      downloadBackup(
        selectNfqwsBackupBundle(
          await createBackup(createNfqwsBackupSelection(scope)),
          scope
        ),
        `keen-pbr-sb-nfqws-${suffix}-${formatDownloadTimestamp()}.json`
      )
      toast.success(t("nfqws.backup.downloaded"))
    } catch (error) {
      toast.error(
        <OperationErrorMessage
          error={error}
          fallbackSummary={t("configTransfer.exportFailed")}
        />,
        { richColors: true }
      )
    } finally {
      setBackupPending(null)
    }
  }

  const chooseBackup = (scope: NfqwsBackupScope) => {
    if (scopeHasDrafts(scope)) {
      toast.error(t("nfqws.backup.unsavedBlocked"), { richColors: true })
      return
    }
    setBackupImportScope(scope)
    backupImportRef.current?.click()
  }

  const restoreBackup = async (file?: File) => {
    if (!file) return
    const scope = backupImportScope
    if (scopeHasDrafts(scope)) {
      toast.error(t("nfqws.backup.unsavedBlocked"), { richColors: true })
      if (backupImportRef.current) backupImportRef.current.value = ""
      return
    }

    setBackupPending({ action: "restore", scope })
    try {
      const parsed: unknown = JSON.parse(await file.text())
      let execute: () => Promise<NfqwsActionResult>
      try {
        const bundle = selectNfqwsBackupBundle(parseBackupBundle(parsed), scope)
        execute = async () => {
          await restoreBackupBundle(bundle)
          return { ok: true, output: t("nfqws.backup.restored") }
        }
      } catch (error) {
        if (!(error instanceof InvalidBackupBundleError)) throw error
        const legacyBundle = parseNfqwsBackupBundle(parsed)
        const files = selectNfqwsBackupFiles(legacyBundle.files, scope)
        if (!hasNfqwsBackupFiles(files)) {
          throw new NfqwsBackupScopeMissingError()
        }
        execute = async () => {
          await nfqwsAction({ action: "import_bundle", files })
          const restarted = await nfqwsAction<NfqwsActionResult>({
            action: "service",
            command: "restart",
          })
          return {
            ...restarted,
            output: [t("nfqws.backup.restored"), restarted.output?.trim()]
              .filter(Boolean)
              .join("\n\n"),
          }
        }
      }

      setBackupOpen(false)
      const completed = await runOperation(
        t("nfqws.backup.restoreTitle"),
        execute,
        t("nfqws.backup.restored"),
        t("nfqws.operationFailed")
      )
      if (completed) {
        await queryClient.invalidateQueries({ queryKey: ["nfqws", "file"] })
        setBackupRevision((revision) => revision + 1)
      }
    } catch (error) {
      const summary =
        error instanceof NfqwsBackupScopeMissingError
          ? t("nfqws.backup.scopeMissing")
          : error instanceof InvalidBackupBundleError ||
              error instanceof InvalidNfqwsBackupError ||
              error instanceof SyntaxError
            ? t("configTransfer.invalidFormat")
            : undefined
      if (summary) {
        // SyntaxError can include an excerpt of the uploaded backup. Keep
        // known local format/scope errors as the existing localized message.
        toast.error(summary, { richColors: true })
      } else {
        toast.error(
          <OperationErrorMessage
            error={error}
            fallbackSummary={t("nfqws.operationFailed")}
          />,
          { richColors: true }
        )
      }
    } finally {
      setBackupPending(null)
      if (backupImportRef.current) backupImportRef.current.value = ""
    }
  }
  const nfqwsTabs: SectionTab<Tab>[] = NFQWS_TAB_VALUES.map((value) => ({
    value,
    label: t(`nfqws.tabs.${value}`),
  }))

  const versions = !query.isLoading && (
    <Versions
      current={status?.version}
      blocked={
        operation.pending ||
        configScopeDirty ||
        listDraftCount > 0 ||
        !!(status?.transaction_state && status.transaction_state !== "none") ||
        (status?.installed === true &&
          status.upgrade_capability?.available === false)
      }
      choose={(r) => {
        setRelease(r)
        if (status?.installed) setUpgradeOpen(true)
        else setInstallOpen(true)
      }}
    />
  )
  const serviceControls = status?.installed ? (
    <NfqwsSection
      title={
        // Знак вопроса у названия раздела — приём KeeneticOS: объяснение
        // под рукой, но не занимает экран у того, кто и так знает. По
        // подписям не видно, чем «Перезапустить» отличается от
        // «Перечитать конфигурацию», а «Обновить данные» — от «Обновить
        // пакет», и держать это в голове человек не обязан.
        <span className="inline-flex flex-wrap items-center gap-1">
          {t("nfqws.service")}
          <HelpHint
            label={t("nfqws.serviceHelp.label")}
            text={<ServiceActionsHelp />}
          />
        </span>
      }
      // Версия и обе плашки — одной строкой под заголовком. Раньше
      // версия стояла слева, а плашки уезжали в правый угол секции, и
      // одно состояние службы читалось по разным углам экрана.
      description={
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span>{t("nfqws.version", { version: status.version || "—" })}</span>
          <KeeneticStatus tone={status.running ? "success" : "neutral"}>
            {status.running ? t("nfqws.running") : t("nfqws.stopped")}
          </KeeneticStatus>
          <KeeneticStatus
            tone={updateQuery.data?.available ? "success" : "neutral"}
          >
            {updateQuery.data?.available
              ? t("common.updateStatus.available")
              : updateQuery.data
                ? t("common.updateStatus.current")
                : t("common.updateStatus.checking")}
          </KeeneticStatus>
        </span>
      }
    >
      {/* Выключатель и три кнопки — одной строкой слева. Пока кнопок
                было семь, ряд разводился `justify-between`; с тремя это
                оставляло посреди блока пустоту в пол-экрана. */}
      <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:gap-3">
        <label className="flex cursor-pointer items-center gap-2">
          <Switch
            aria-label={status.running ? t("nfqws.stop") : t("nfqws.start")}
            checked={status.running}
            disabled={serviceToggleMutation.isPending || operation.pending}
            onCheckedChange={(checked) =>
              serviceToggleMutation.mutate({
                action: "service",
                command: checked ? "start" : "stop",
              })
            }
          />
          <span className="text-sm text-muted-foreground">
            {status.running ? t("nfqws.stop") : t("nfqws.start")}
          </span>
        </label>
        {/* На телефоне — сетка в две равные колонки, как в панели действий
                  на остальных страницах. В обычном `flex-wrap` каждая кнопка
                  занимала ширину своей подписи, и пять кнопок вставали лесенкой
                  2 + 2 + 1 разной длины.

                  Подписи стали длиннее («Перезапустить службу» вместо
                  «Перезапустить»), и в половину телефонного экрана они больше
                  не влезают: у кнопок базовый `whitespace-nowrap` и жёсткая
                  высота, поэтому текст вылезал за рамку на соседнюю кнопку.
                  На узком экране разрешаем перенос и высоту по содержимому —
                  с `items-stretch` кнопки в ряду всё равно одной высоты. */}
        {/* A package operation that never reported an end. Shown here
                  and not only when the next upgrade refuses: a reboot in the
                  middle of one leaves this record, and the moment to learn
                  about it is before deciding what to do next. */}
        {status?.transaction_state === "abandoned" ||
        status?.transaction_state === "unreadable" ? (
          <Alert variant="destructive">
            <AlertTitle>{t("nfqws.interruptedTransactionTitle")}</AlertTitle>
            <AlertDescription>
              {t("nfqws.interruptedTransactionDescription")}
              {/* The daemon already looked at this journal at boot -
                        the backend only publishes the record when it talks
                        about this very journal. Without this line "did not
                        finish" reads as "nobody did anything"; the wording
                        must still not overclaim, so a failed recovery says
                        failed, not "kept on purpose". */}
              {status.upgrade_capability?.boot_recovery_last ? (
                <>
                  {" "}
                  {t(
                    status.upgrade_capability.boot_recovery_last.outcome ===
                      "failed"
                      ? "nfqws.bootRecoveryFailed"
                      : "nfqws.bootRecoveryRan",
                    {
                      plan: status.upgrade_capability.boot_recovery_last.plan,
                      outcome:
                        status.upgrade_capability.boot_recovery_last.outcome,
                    }
                  )}
                </>
              ) : null}
            </AlertDescription>
          </Alert>
        ) : null}
        {status.upgrade_capability?.available === false ? (
          <Alert>
            <AlertTitle>{t("nfqws.upgradeUnavailableTitle")}</AlertTitle>
            <AlertDescription>{upgradeBlockedDescription}</AlertDescription>
          </Alert>
        ) : null}
        {/* Ежедневных действий здесь два: перезапустить службу и
                  перечитать состояние. Остальные пять — про обслуживание
                  пакета и про то, как вернуться назад; они редкие и лежат
                  под одной кнопкой. Семь равнозначных кнопок в два ряда
                  занимали 190 px на широком экране и 358 px на телефоне
                  раньше, чем начиналось содержимое, и не давали понять, что
                  из этого делают каждый день. */}
        <div className="grid grid-cols-2 items-stretch gap-2 *:h-auto *:min-h-8 *:w-full *:py-1 *:leading-tight *:whitespace-normal sm:flex sm:flex-wrap sm:items-center sm:*:h-8 sm:*:w-auto sm:*:py-0 sm:*:whitespace-nowrap">
          <Button
            disabled={operation.pending}
            onClick={() =>
              void runOperation(
                t("nfqws.restart"),
                async () => {
                  const result = await nfqwsAction({
                    action: "service",
                    command: "restart",
                  })
                  setConfigPending(false)
                  return result
                },
                t("nfqws.operationCompleted")
              )
            }
            title={t("nfqws.serviceHelp.restart")}
            variant="outline"
          >
            {/* Перезапуск — это выключение и включение службы, отсюда
                      знак питания. С RefreshCwIcon он был неотличим от
                      «Обновить данные». */}
            <PowerIcon />
            {t("nfqws.restart")}
          </Button>
          <Button
            disabled={
              query.isFetching || updateQuery.isFetching || refreshPending
            }
            onClick={() => void refreshAll()}
            title={t("nfqws.serviceHelp.refresh")}
            variant="outline"
          >
            <RefreshCwIcon
              className={
                query.isFetching || updateQuery.isFetching || refreshPending
                  ? "animate-spin"
                  : ""
              }
            />
            {t("nfqws.refresh")}
          </Button>
          {/* Обновление уехало из «Обслуживания» на видное место: это не
                    редкое действие, а то, ради чего страницу и открывают,
                    когда вышла новая версия. Логика — та же, что у кнопки
                    sing-box: кнопка не исчезает, когда обновлять нечего, а
                    гаснет и подсказкой говорит, почему. */}
          <Tooltip>
            <TooltipTrigger
              render={
                <span className="flex py-0! sm:inline-flex">
                  {/* Обёртка нужна: выключенная кнопка не шлёт события
                            мыши, а подсказка на выключенной кнопке — ровно
                            та, которая оператору нужнее всего.

                            Но обёртка не должна менять размер кнопки, а она
                            меняла — потому что размеры этому ряду раздаются
                            через `*:`, а `*:` достаётся только прямым детям.
                            Прямой ребёнок здесь — обёртка, и весь рецепт
                            (`h-auto min-h-8 py-1 leading-tight
                            whitespace-normal`) оседал на ней, пока кнопка
                            внутри оставалась с жёстким `h-8`. Поэтому рецепт
                            повторён на самой кнопке, а обёртке отменён
                            вертикальный отступ — её `py-1` лежал бы снаружи
                            рамки кнопки и сдвигал бы её от края ячейки.

                            `leading-tight` здесь не лишний: кнопка объявляет
                            свою `line-height` через `text-sm`, и объявление
                            бьёт унаследованное. Уберёте — двухстрочная
                            подпись станет выше соседних. */}
                  <Button
                    className="h-auto min-h-8 w-full py-1 leading-tight whitespace-normal sm:h-8 sm:w-auto sm:py-0 sm:whitespace-nowrap"
                    disabled={!upgradeButton.enabled}
                    onClick={() => {
                      setRelease(undefined)
                      setUpgradeOpen(true)
                    }}
                    variant="outline"
                  >
                    <DownloadIcon />
                    {t("nfqws.upgrade")}
                  </Button>
                </span>
              }
            />
            <TooltipContent>{t(upgradeButton.tooltipKey)}</TooltipContent>
          </Tooltip>
          <NfqwsMaintenanceMenu
            items={[
              {
                key: "captureRestorePoint",
                icon: BookmarkIcon,
                label: t("nfqws.captureRestorePoint"),
                hint: t("nfqws.serviceHelp.captureRestorePoint"),
                disabled: operation.pending || !status?.installed,
                onSelect: () =>
                  void runOperation(
                    t("nfqws.captureRestorePoint"),
                    () => nfqwsAction({ action: "capture_restore_point" }),
                    t("nfqws.operationCompleted")
                  ),
              },
              {
                key: "restoreComponent",
                icon: RotateCcwIcon,
                label: t("nfqws.restoreComponent"),
                hint: t("nfqws.serviceHelp.restoreComponent"),
                disabled:
                  operation.pending ||
                  !status?.installed ||
                  status?.restore_point !== "usable",
                disabledReason:
                  status?.restore_point === "usable"
                    ? undefined
                    : t("nfqws.restorePointMissing"),
                onSelect: () => setRestoreOpen(true),
              },
              {
                key: "backup",
                icon: ArchiveIcon,
                label: t("nfqws.backup.button"),
                hint: t("nfqws.serviceHelp.backup"),
                disabled: !status?.installed || backupPending !== null,
                onSelect: () => setBackupOpen(true),
              },
            ]}
          />
        </div>
      </div>
      {versions}
    </NfqwsSection>
  ) : null

  return (
    <div className="space-y-3">
      <PageHeader
        actions={
          status?.installed && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm max-md:-mt-3">
              <span className="text-foreground/70">
                {status.version || "—"}
              </span>
              <button
                type="button"
                className="inline-flex min-h-10 items-center gap-1 text-primary hover:underline"
                aria-expanded={maintenance}
                aria-controls="nfqws-maintenance"
                onClick={() => setMaintenance(!maintenance)}
              >
                {t("nfqws.maintenance")}
                {updateQuery.data?.available && (
                  <Badge variant="secondary">
                    {t("common.updateStatus.available")}
                  </Badge>
                )}
                <ChevronDownIcon
                  className={cn("size-4", maintenance && "rotate-180")}
                />
              </button>
            </div>
          )
        }
        description={status?.installed ? "" : t("nfqws.description")}
        // The heading is a link, so the tab text is given explicitly.
        documentTitle="nfqws2"
        title={
          <span className="inline-flex flex-wrap items-center gap-3">
            <a
              aria-label={t("nfqws.repository")}
              className="inline-flex items-center gap-1.5 text-inherit no-underline outline-none hover:text-inherit hover:no-underline focus-visible:ring-2 focus-visible:ring-ring"
              href="https://github.com/nfqws/nfqws2-keenetic"
              rel="noreferrer"
              target="_blank"
            >
              nfqws2
              <ExternalLinkIcon className="size-4" />
            </a>
            {status?.installed && (
              <KeeneticStatus tone={status.running ? "success" : "neutral"}>
                {status.running ? t("nfqws.running") : t("nfqws.stopped")}
              </KeeneticStatus>
            )}
          </span>
        }
      />
      <input
        accept="application/json,.json"
        className="hidden"
        onChange={(event) => void restoreBackup(event.target.files?.[0])}
        ref={backupImportRef}
        type="file"
      />

      {query.isLoading ? <TableSkeleton /> : null}

      {!status?.installed && !query.isLoading ? (
        <NotInstalled
          installBlocked={
            status !== undefined &&
            status.transaction_state !== undefined &&
            status.transaction_state !== "none"
          }
          onInstall={() => {
            setRelease(undefined)
            setInstallOpen(true)
          }}
        />
      ) : null}

      {!status?.installed && versions}
      {status?.installed ? (
        <>
          <div id="nfqws-maintenance" hidden={!maintenance}>
            {maintenance && serviceControls}
          </div>
          {!maintenance &&
            status.transaction_state &&
            status.transaction_state !== "none" && (
              <Alert variant="destructive">
                <AlertTitle>
                  {t("nfqws.interruptedTransactionTitle")}
                </AlertTitle>
                <AlertDescription>
                  <button
                    type="button"
                    className="underline"
                    onClick={() => setMaintenance(true)}
                  >
                    {t("nfqws.maintenance")}
                  </button>
                </AlertDescription>
              </Alert>
            )}
          <SectionTabs
            ariaLabel={t("nfqws.tabs.ariaLabel")}
            onValueChange={setTab}
            tabs={nfqwsTabs}
            value={tab}
          />
          <div
            role="tabpanel"
            aria-label={t(`nfqws.tabs.${tab}`)}
            className="min-w-0 pt-2"
          >
            {(tab === "strategies" || strategyDirty) && (
              <div hidden={tab !== "strategies"}>
                <StrategiesEditor
                  onDirtyChange={setStrategyDirty}
                  blockLists={listDraftCount > 0 || configDirty}
                  configDirty={configDirty}
                  configPending={configPending}
                  onApplied={() => setConfigPending(false)}
                  refresh={() => void query.refetch()}
                  runOperation={runOperation}
                  status={status}
                />
              </div>
            )}
            {(tab === "settings" || configDirty || ttlDirty) && (
              <div hidden={tab !== "settings"} className="min-w-0 space-y-4">
                <SettingsEditor
                  key={`settings-${backupRevision}`}
                  onDirtyChange={setConfigDirty}
                  onTtlDirtyChange={setTtlDirty}
                  configPending={configPending}
                  setConfigPending={setConfigPending}
                  status={status}
                  refresh={() => void query.refetch()}
                />
              </div>
            )}
            {(tab === "probe" || probeDirty) && (
              <div hidden={tab !== "probe"}>
                <NfqwsPanelSettings
                  section="probe"
                  onDirtyChange={setProbeDirty}
                />
              </div>
            )}
            {tab === "files" && (
              <div className="min-w-0 space-y-4">
                <SectionHeading
                  title={t("nfqws.tabs.files")}
                  description={t("nfqws.workspace.paths")}
                />
                {/* Переключатель из двух пунктов на всю ширину экрана выглядел
                  бы важнее самого содержимого — держим его в ширину поля. */}
                <SegmentedControl
                  className="max-w-[480px]"
                  ariaLabel={t("nfqws.tabs.files")}
                  onChange={setFilesCategory}
                  options={[
                    { value: "list", label: t("nfqws.tabs.lists") },
                    { value: "lua", label: t("nfqws.tabs.lua") },
                  ]}
                  value={filesCategory}
                />
                <FilesEditor
                  category={filesCategory}
                  drafts={drafts}
                  files={status.files}
                  key={filesCategory}
                  onDraftChange={(draft) =>
                    setDrafts((current) => ({
                      ...current,
                      [`${draft.category}/${draft.name}`]: draft,
                    }))
                  }
                  onDraftRemove={(category, name) =>
                    setDrafts((current) => {
                      const next = { ...current }
                      delete next[`${category}/${name}`]
                      return next
                    })
                  }
                  onSaveDrafts={saveDrafts}
                  refresh={() => void query.refetch()}
                />
              </div>
            )}
            {tab === "diagnostics" ? (
              <div className="min-w-0 divide-y [&>*]:py-2">
                <CdnLab>
                  <ActivityPanel events={status.rotator_state?.events} />
                </CdnLab>
                <details
                  open={logsOpen}
                  onToggle={(e) => setLogsOpen(e.currentTarget.open)}
                >
                  <summary className="cursor-pointer py-2 text-sm text-primary">
                    {t("nfqws.tabs.logs")}
                  </summary>
                  {logsOpen && (
                    <FilesEditor
                      category="log"
                      drafts={drafts}
                      files={status.files}
                      onDraftChange={() => undefined}
                      onDraftRemove={() => undefined}
                      onSaveDrafts={saveDrafts}
                      refresh={() => void query.refetch()}
                      readonly
                    />
                  )}
                </details>
              </div>
            ) : null}
          </div>
          <NfqwsUpgradeDialog
            capability={status.upgrade_capability}
            downloadBackup={downloadUpgradeBackup}
            latest={release?.version ?? updateQuery.data?.latest}
            selected={release}
            onDownloadBackupChange={setDownloadUpgradeBackup}
            onOpenChange={setUpgradeOpen}
            onUpgrade={() => void runUpgrade()}
            open={upgradeOpen}
          />
          <NfqwsRestoreComponentDialog
            onOpenChange={setRestoreOpen}
            onRestore={() => {
              setRestoreOpen(false)
              void runOperation(
                t("nfqws.restoreComponent"),
                () => nfqwsAction({ action: "restore_component" }),
                t("nfqws.operationCompleted"),
                t("nfqws.operationFailed")
              )
            }}
            open={restoreOpen}
          />
          <NfqwsBackupDialog
            busy={backupPending}
            configDirty={configScopeDirty}
            listDraftCount={listDraftCount}
            onDownload={(scope) => void exportBackup(scope)}
            onOpenChange={setBackupOpen}
            onRestore={chooseBackup}
            open={backupOpen}
          />
        </>
      ) : null}
      {/* Outside the installed-only branch on purpose: the install runs
          exactly when nothing is installed, and its progress/result dialog
          must render then too. */}
      <NfqwsOperationDialog
        onClose={() => setOperation((current) => ({ ...current, open: false }))}
        operation={operation}
      />
      <NfqwsConfirmDialog
        confirmLabel={t("nfqws.install")}
        description={
          release
            ? t("nfqws.studio.confirm", { version: release.filename })
            : t("nfqws.installConfirmDescription")
        }
        destructive={false}
        onConfirm={() => void runInstall()}
        onOpenChange={setInstallOpen}
        open={installOpen}
        title={t("nfqws.installConfirmTitle")}
      />
    </div>
  )
}

// Step names the backend can send, mapped to the text an operator reads. A
// name missing here shows nothing rather than a guess, which is why the map is
// exhaustive over the handler's steps and asserted by a test.
const progressStepKeys: Record<string, string> = {
  backup: "progressStepBackup",
  capture: "progressStepCapture",
  install: "progressStepInstall",
  verify: "progressStepVerify",
  rollback: "progressStepRollback",
  remove: "progressStepRemove",
  stop: "progressStepStop",
  restore: "progressStepRestore",
  start: "progressStepStart",
}

function useComponentTransactionProgress() {
  const [progress, setProgress] = useState<ComponentTransactionProgress | null>(
    null
  )
  useEffect(() => subscribeComponentTransaction(setProgress), [])
  return progress
}

function NfqwsOperationDialog({
  onClose,
  operation,
}: {
  onClose: () => void
  operation: OperationState
}) {
  const { t } = useTranslation()
  // Progress arrives on the shared status stream, not in the response to the
  // request that is still running. Unknown step names fall back to the plain
  // "running" text rather than being printed raw: a backend step this page has
  // never heard of is not something to show an operator as an explanation.
  const progress = useComponentTransactionProgress()
  const progressStep =
    operation.pending && progress && progressStepKeys[progress.step]
      ? t(`nfqws.${progressStepKeys[progress.step]}`)
      : ""
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open && !operation.pending) onClose()
      }}
      open={operation.open}
    >
      <DialogContent
        className="overflow-hidden sm:max-w-xl"
        closeDisabled={operation.pending}
      >
        <DialogHeader>
          <DialogTitle>{operation.title}</DialogTitle>
          <DialogDescription
            className={
              operation.pending
                ? undefined
                : operation.success
                  ? "text-emerald-700 dark:text-emerald-400"
                  : "text-destructive"
            }
          >
            {operation.pending
              ? progressStep
                ? t("nfqws.operationRunningStep", { step: progressStep })
                : t("nfqws.operationRunning")
              : operation.success
                ? t("nfqws.operationSucceeded")
                : t("nfqws.operationFailed")}
          </DialogDescription>
        </DialogHeader>
        <div className="relative h-[min(22rem,55dvh)] overflow-y-auto rounded-md border bg-muted/60 p-3 font-mono text-xs whitespace-pre-wrap text-foreground">
          {operation.pending ? (
            <LoaderCircleIcon className="mr-2 inline size-4 animate-spin" />
          ) : null}
          {operation.errorSummary ? (
            <div className="font-sans text-sm whitespace-normal">
              <NfqwsValidationErrorMessage
                error={operation.error}
                fallbackSummary={operation.errorSummary}
              />
            </div>
          ) : (
            operation.output
          )}
        </div>
        <DialogFooter>
          <Button
            disabled={operation.pending}
            onClick={onClose}
            variant="outline"
          >
            {t("nfqws.closeResult")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function NfqwsBackupDialog({
  busy,
  configDirty,
  listDraftCount,
  onDownload,
  onOpenChange,
  onRestore,
  open,
}: {
  busy: {
    action: "download" | "restore"
    scope: NfqwsBackupScope
  } | null
  configDirty: boolean
  listDraftCount: number
  onDownload: (scope: NfqwsBackupScope) => void
  onOpenChange: (open: boolean) => void
  onRestore: (scope: NfqwsBackupScope) => void
  open: boolean
}) {
  const { t } = useTranslation()
  const rows: {
    scope: NfqwsBackupScope
    title: string
    description: string
  }[] = [
    {
      scope: "config",
      title: t("nfqws.backup.configTitle"),
      description: t("nfqws.backup.configDescription"),
    },
    {
      scope: "list",
      title: t("nfqws.backup.listsTitle"),
      description: t("nfqws.backup.listsDescription"),
    },
    {
      scope: "all",
      title: t("nfqws.backup.allTitle"),
      description: t("nfqws.backup.allDescription"),
    },
  ]
  const isBlocked = (scope: NfqwsBackupScope) =>
    (scope !== "list" && configDirty) ||
    (scope !== "config" && listDraftCount > 0)

  return (
    <Dialog
      onOpenChange={(nextOpen) => {
        if (!nextOpen && busy) return
        onOpenChange(nextOpen)
      }}
      open={open}
    >
      <DialogContent
        className="overflow-hidden max-sm:top-auto max-sm:bottom-0 max-sm:left-0 max-sm:max-h-[calc(100dvh-0.75rem)] max-sm:max-w-none max-sm:translate-x-0 max-sm:translate-y-0 max-sm:rounded-b-none max-sm:border-x-0 max-sm:border-b-0 sm:max-w-[640px]"
        closeDisabled={Boolean(busy)}
      >
        <DialogHeader>
          <DialogTitle>{t("nfqws.backup.title")}</DialogTitle>
          <DialogDescription>{t("nfqws.backup.description")}</DialogDescription>
        </DialogHeader>
        <div className="min-h-0 overflow-y-auto">
          <div className="divide-y">
            {rows.map(({ description, scope, title }) => {
              const blocked = isBlocked(scope)
              return (
                <div
                  className="flex flex-col gap-3 py-4 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
                  key={scope}
                >
                  <div className="min-w-0">
                    <p className="font-medium">{title}</p>
                    <p className="mt-1 text-sm text-muted-foreground">
                      {description}
                    </p>
                    {blocked ? (
                      <p className="mt-1 text-sm text-destructive">
                        {t("nfqws.backup.unsavedBlocked")}
                      </p>
                    ) : null}
                  </div>
                  <div className="flex shrink-0 flex-wrap gap-2 sm:justify-end">
                    <Button
                      disabled={busy !== null}
                      onClick={() => onDownload(scope)}
                      variant="outline"
                    >
                      {busy?.action === "download" && busy.scope === scope ? (
                        <LoaderCircleIcon className="animate-spin" />
                      ) : (
                        <DownloadIcon />
                      )}
                      {t("nfqws.backup.download")}
                    </Button>
                    <Button
                      disabled={busy !== null || blocked}
                      onClick={() => onRestore(scope)}
                      variant="outline"
                    >
                      {busy?.action === "restore" && busy.scope === scope ? (
                        <LoaderCircleIcon className="animate-spin" />
                      ) : (
                        <UploadIcon />
                      )}
                      {t("nfqws.backup.restore")}
                    </Button>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
}

function NfqwsUpgradeDialog({
  selected,
  capability,
  downloadBackup,
  latest,
  onDownloadBackupChange,
  onOpenChange,
  onUpgrade,
  open,
}: {
  capability?: NfqwsUpgradeCapability
  selected?: Release
  downloadBackup: boolean
  latest?: string
  onDownloadBackupChange: (checked: boolean) => void
  onOpenChange: (open: boolean) => void
  onUpgrade: () => void
  open: boolean
}) {
  const { t } = useTranslation()
  // Warn about what this router cannot do, not about what the mode string
  // meant when the text was written.
  const missingGuarantees = nfqwsUpgradeMissingGuarantees(capability)
  return (
    <Dialog onOpenChange={onOpenChange} open={open}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("nfqws.upgradeConfirmTitle")}</DialogTitle>
          <DialogDescription>
            {selected
              ? t("nfqws.studio.confirm", { version: selected.filename })
              : t("nfqws.upgradeConfirmDescription", {
                  version: latest ?? "—",
                })}
          </DialogDescription>
        </DialogHeader>
        <Alert>
          <AlertTitle>{t("nfqws.automaticBackupTitle")}</AlertTitle>
          <AlertDescription>
            {t("nfqws.automaticBackupDescription")}
          </AlertDescription>
        </Alert>
        {missingGuarantees.length > 0 ? (
          <Alert variant="destructive">
            <AlertTitle>{t("nfqws.upgradeGuardedTitle")}</AlertTitle>
            <AlertDescription>
              <ul className="list-disc space-y-1 pl-4">
                {missingGuarantees.map((guarantee) => (
                  <li key={guarantee}>
                    {t(`nfqws.upgradeMissing.${guarantee}`)}
                  </li>
                ))}
              </ul>
            </AlertDescription>
          </Alert>
        ) : null}
        <label className="flex cursor-pointer items-start gap-3 rounded-md border p-3">
          <Checkbox
            checked={downloadBackup}
            onCheckedChange={(checked) =>
              onDownloadBackupChange(checked === true)
            }
          />
          <span className="text-sm">
            {t("nfqws.downloadBackupBeforeUpgrade")}
          </span>
        </label>
        <DialogFooter>
          <Button onClick={() => onOpenChange(false)} variant="outline">
            {t("common.cancel")}
          </Button>
          <Button onClick={onUpgrade}>
            <DownloadIcon />
            {t("nfqws.upgrade")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// Confirmation, not a plain button. This replaces installed binaries with
// older ones and restarts the component; it is the same class of action as the
// upgrade and gets the same pause before it happens.
function NfqwsRestoreComponentDialog({
  onOpenChange,
  onRestore,
  open,
}: {
  onOpenChange: (open: boolean) => void
  onRestore: () => void
  open: boolean
}) {
  const { t } = useTranslation()
  return (
    <Dialog onOpenChange={onOpenChange} open={open}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("nfqws.restoreComponentConfirmTitle")}</DialogTitle>
          <DialogDescription>
            {t("nfqws.restoreComponentConfirmDescription")}
          </DialogDescription>
        </DialogHeader>
        <Alert>
          <AlertTitle>{t("nfqws.restoreComponentLimitTitle")}</AlertTitle>
          <AlertDescription>
            {t("nfqws.restoreComponentLimitDescription")}
          </AlertDescription>
        </Alert>
        <DialogFooter>
          <Button onClick={() => onOpenChange(false)} variant="outline">
            {t("common.cancel")}
          </Button>
          <Button onClick={onRestore} variant="destructive">
            <RotateCcwIcon />
            {t("nfqws.restoreComponent")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function NotInstalled({
  installBlocked,
  onInstall,
}: {
  /** Незавершённая транзакция пакета: установка откажет с 409, поэтому
      кнопка честно выключена, а не даёт нажать и упасть. */
  installBlocked: boolean
  onInstall: () => void
}) {
  const { t } = useTranslation()
  return (
    <Alert variant="destructive">
      <AlertTitle>{t("nfqws.notInstalled.title")}</AlertTitle>
      <AlertDescription className="space-y-3">
        <p>{t("nfqws.notInstalled.description")}</p>
        <div className="space-y-1">
          <Button
            className="w-full sm:w-auto"
            disabled={installBlocked}
            onClick={onInstall}
          >
            {t("nfqws.install")}
          </Button>
          <p className="text-xs">
            {installBlocked
              ? t("nfqws.installBlockedByTransaction")
              : t("nfqws.installHint")}
          </p>
        </div>
        <div>
          <p className="mb-1 font-medium">
            {t("nfqws.notInstalled.ourInstaller")}
          </p>
          <code className="block rounded bg-muted p-2 text-xs break-all text-foreground">
            sh -c &quot;$(curl -fsSL
            https://raw.githubusercontent.com/blindtechnique/keen-pbr-sb/main/install.sh)&quot;
          </code>
        </div>
        <div>
          <p className="mb-1 font-medium">{t("nfqws.notInstalled.original")}</p>
          <code className="block rounded bg-muted p-2 text-xs break-all text-foreground">
            echo &quot;src/gz nfqws2-keenetic
            https://nfqws.github.io/nfqws2-keenetic/all&quot; &gt;
            /opt/etc/opkg/nfqws2-keenetic.conf &amp;&amp; opkg update &amp;&amp;
            opkg install nfqws2-keenetic
          </code>
        </div>
      </AlertDescription>
    </Alert>
  )
}

async function readFile(file: NfqwsFile) {
  return nfqwsAction<NfqwsFileContentResponse>({
    action: "read_file",
    category: file.category,
    name: file.name,
  })
}

async function ensureStrategyLists(form: NfqwsConfigForm, files: NfqwsFile[]) {
  for (const name of neededLists(form)) {
    if (files.some((f) => f.category === "list" && f.name === name)) continue
    await nfqwsAction({
      action: "create_file",
      category: "list",
      name,
      content: (await listSources[name]()).default,
    })
  }
}

function SettingsEditor({
  configPending,
  setConfigPending,
  onTtlDirtyChange,
  onDirtyChange,
  status,
  refresh,
}: {
  onDirtyChange: (dirty: boolean) => void
  onTtlDirtyChange: (dirty: boolean) => void
  status: Status
  refresh: () => void
  configPending: boolean
  setConfigPending: (pending: boolean) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const file = status.files.find(
    (item) => item.category === "config" && item.name === "nfqws2.conf"
  )
  const fileName = file?.name
  const [source, setSource] = useState("")
  const [form, setForm] = useState<NfqwsConfigForm | null>(null)
  const [baselineForm, setBaselineForm] = useState<NfqwsConfigForm | null>(null)
  const [connectivityEnabled, setConnectivityEnabled] = useState(false)
  const [baselineConnectivity, setBaselineConnectivity] = useState(false)
  const [loadRevision, setLoadRevision] = useState(0)
  const [loadError, setLoadError] = useState<unknown>(null)
  const [saveError, setSaveError] = useState<unknown>(null)
  const [saving, setSaving] = useState(false)
  const [confirmApply, setConfirmApply] = useState(false)
  const [restartFailed, setRestartFailed] = useState(false)
  const savingRef = useRef(false)
  const excludeExists = status.files.some(
    (item) => item.category === "list" && item.name === "exclude.list"
  )
  useEffect(() => {
    let cancelled = false
    if (fileName) {
      setLoadError(null)
      void Promise.all([
        nfqwsAction<{ content: string }>({
          action: "read_file",
          category: "config",
          name: fileName,
        }),
        excludeExists
          ? nfqwsAction<{ content: string }>({
              action: "read_file",
              category: "list",
              name: "exclude.list",
            })
          : Promise.resolve({ content: "" }),
      ])
        .then(([{ content }, exclusions]) => {
          if (cancelled) return
          const parsed = parseNfqwsConfig(content)
          setSource(content)
          setForm(parsed)
          setBaselineForm(parsed)
          const enabled = androidConnectivityEnabled(exclusions.content)
          setConnectivityEnabled(enabled)
          setBaselineConnectivity(enabled)
        })
        .catch((error: unknown) => {
          if (!cancelled) setLoadError(error)
        })
    }
    return () => {
      cancelled = true
    }
    // A status refresh must not replace edits in the open form.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fileName, loadRevision])
  const configDirty = nfqwsConfigChanged(form, baselineForm)
  const connectivityDirty = connectivityEnabled !== baselineConnectivity
  const dirty = configDirty || connectivityDirty
  useEffect(() => {
    onDirtyChange(dirty)
  }, [dirty, onDirtyChange])
  useEffect(
    () => () => {
      onDirtyChange(false)
    },
    [onDirtyChange]
  )
  const save = async (apply: boolean) => {
    if (
      !file ||
      !form ||
      (!dirty && !(apply && configPending)) ||
      savingRef.current
    )
      return
    savingRef.current = true
    setSaving(true)
    setSaveError(null)
    setRestartFailed(false)
    let restarting = false
    try {
      if (configDirty) {
        const nextSource = formatNfqwsConfig(source, form)
        await ensureStrategyLists(form, status.files)
        await nfqwsAction({
          action: "save_file",
          category: "config",
          name: file.name,
          expected: source,
          content: nextSource,
        })
        setSource(nextSource)
        setBaselineForm(form)
        setConfigPending(true)
        void queryClient.invalidateQueries({ queryKey: ["nfqws", "file"] })
      }
      if (connectivityDirty) {
        await saveNfqwsConnectivityExclusions({
          enabled: connectivityEnabled,
          existingFile: excludeExists,
          restart: false,
        })
        setBaselineConnectivity(connectivityEnabled)
        setConfigPending(true)
      }
      if (apply) {
        restarting = true
        await nfqwsAction({ action: "service", command: "restart" })
        setConfigPending(false)
      }
      toast.success(
        apply
          ? t("nfqws.strategyAppliedAndRestarted")
          : t("nfqws.workspace.pending")
      )
    } catch (error) {
      if (connectivityDirty && nfqwsConnectivityListWasSaved(error)) {
        setBaselineConnectivity(connectivityEnabled)
        setConfigPending(true)
      }
      setRestartFailed(restarting)
      setSaveError(error)
    } finally {
      savingRef.current = false
      setSaving(false)
      refresh()
    }
  }
  // Форма ещё грузится — это не «файла нет». Раньше обе ситуации показывали
  // одну и ту же красную мысль «nfqws2.conf не найден», и она мигала при
  // каждом нормальном открытии вкладки.
  if (loadError)
    return (
      <Alert variant="destructive">
        <AlertDescription className="space-y-3">
          <OperationErrorMessage
            error={loadError}
            fallbackSummary={t("nfqws.settingsLoadFailed")}
          />
          <Button
            variant="outline"
            onClick={() => setLoadRevision((value) => value + 1)}
          >
            {t("common.retry")}
          </Button>
        </AlertDescription>
      </Alert>
    )
  if (file && !form) return <TableSkeleton />
  if (!file)
    return (
      <Alert>
        <AlertDescription>{t("nfqws.configMissing")}</AlertDescription>
      </Alert>
    )

  const settingsForm: NfqwsConfigForm = form as NfqwsConfigForm
  const dnsPatch = dnsPatchStatus(settingsForm)
  const field = (key: keyof NfqwsConfigForm) => (
    <NfqwsField
      key={key}
      onChange={(next) => setForm({ ...settingsForm, [key]: next })}
      variable={key}
      value={String(settingsForm[key])}
    />
  )
  const toggle = (key: "IPV6_ENABLED" | "POLICY_EXCLUDE" | "LOG_LEVEL") => (
    <label
      className="flex min-h-10 max-w-[480px] cursor-pointer items-start gap-3 py-1"
      key={key}
    >
      <Checkbox
        checked={settingsForm[key]}
        className="mt-0.5"
        onCheckedChange={(checked) =>
          setForm({ ...settingsForm, [key]: checked === true })
        }
      />
      <span className="min-w-0">
        <span className="block text-sm">{t(`nfqws.fields.${key}.label`)}</span>
        <span className="block text-xs text-muted-foreground">
          {t(`nfqws.fields.${key}.hint`)}
        </span>
      </span>
    </label>
  )

  return (
    <fieldset className="min-w-0 space-y-6" disabled={saving}>
      <SectionHeading
        description={t("nfqws.settingsDescription")}
        title={t("nfqws.settingsTitle")}
      />
      <label className="flex min-h-10 max-w-[480px] items-start gap-3 py-1">
        <Checkbox
          aria-label={t("nfqws.dnsPatch")}
          aria-describedby="nfqws-dns-patch-hint"
          checked={dnsPatch === "on"}
          className="mt-0.5"
          disabled={dnsPatch === "conflict"}
          onCheckedChange={(value) =>
            setForm(toggleDnsPatch(settingsForm, value === true, baselineForm))
          }
        />
        <span className="min-w-0">
          <span className="block text-sm">{t("nfqws.dnsPatch")}</span>
          <span
            id="nfqws-dns-patch-hint"
            className="block text-xs text-muted-foreground"
          >
            {t(
              dnsPatch === "conflict"
                ? "nfqws.dnsPatchConflict"
                : "nfqws.dnsPatchHint"
            )}
          </span>
        </span>
      </label>
      <BlobSelector
        form={settingsForm}
        base={baselineForm}
        files={status.blob_files}
        change={setForm}
      />
      <details className="space-y-4 border-t pt-2">
        <summary className="cursor-pointer py-2 text-sm text-primary">
          {t("nfqws.workspace.advanced")}
        </summary>
        <div className="space-y-4">
          <NfqwsPanelSettings section="ttl" onDirtyChange={onTtlDirtyChange} />
          <SectionHeading
            description={t("nfqws.groups.scopeDescription")}
            size="compact"
            title={t("nfqws.groups.scope")}
          />
          {field("ISP_INTERFACE")}
          <WanIpv6Check
            key={settingsForm.ISP_INTERFACE}
            wan={settingsForm.ISP_INTERFACE}
          />
          {field("TCP_PORTS")}
          {field("UDP_PORTS")}
          {field("POLICY_NAME")}
          {toggle("POLICY_EXCLUDE")}
          {toggle("IPV6_ENABLED")}
          <div className="max-w-[480px] space-y-2">
            <label className="flex min-h-10 cursor-pointer items-start gap-3 py-1">
              <Checkbox
                checked={connectivityEnabled}
                className="mt-0.5"
                onCheckedChange={(checked) =>
                  setConnectivityEnabled(checked === true)
                }
              />
              <span className="min-w-0">
                <span className="block text-sm">
                  {t("nfqws.connectivity.label")}
                </span>
                <span className="block text-xs text-muted-foreground">
                  {t("nfqws.connectivity.hint")}
                </span>
              </span>
            </label>
            <details className="ml-7 text-xs text-muted-foreground">
              <summary className="cursor-pointer rounded-sm focus-visible:outline-2 focus-visible:outline-ring">
                {t("nfqws.connectivity.domains")}
              </summary>
              <p className="mt-2">{t("nfqws.connectivity.scope")}</p>
              <ul className="mt-2 space-y-1">
                {ANDROID_CONNECTIVITY_DOMAINS.map((domain) => (
                  <li key={domain} className="font-mono break-all">
                    {domain}
                  </li>
                ))}
              </ul>
              <p className="mt-2">{t("nfqws.connectivity.preserve")}</p>
            </details>
            {connectivityDirty ? (
              <p className="ml-7 text-xs text-muted-foreground">
                {status.process_running
                  ? t("nfqws.connectivity.applyRunning")
                  : t("nfqws.connectivity.applyStopped")}
              </p>
            ) : null}
          </div>
        </div>

        <div className="space-y-4">
          <SectionHeading
            description={t("nfqws.groups.bypassDescription")}
            size="compact"
            title={t("nfqws.groups.bypass")}
          />
          <div className="grid max-w-[480px] gap-1.5">
            <Label>{t("nfqws.fields.NFQWS_EXTRA_ARGS.label")}</Label>
            <Select
              items={MODE_OPTIONS.map((mode) => ({
                value: mode,
                label: t(`nfqws.modes.${mode}`),
              }))}
              onValueChange={(value) =>
                setForm({
                  ...settingsForm,
                  NFQWS_EXTRA_ARGS: (value ??
                    settingsForm.NFQWS_EXTRA_ARGS) as NfqwsConfigForm["NFQWS_EXTRA_ARGS"],
                })
              }
              value={settingsForm.NFQWS_EXTRA_ARGS}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {MODE_OPTIONS.map((mode) => (
                    <SelectItem key={mode} value={mode}>
                      {t(`nfqws.modes.${mode}`)}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">
              {t("nfqws.fields.NFQWS_EXTRA_ARGS.hint")}
            </p>
          </div>
          {field("NFQWS_BASE_ARGS")}
          {field("NFQWS_ARGS")}
          {field("NFQWS_ARGS_QUIC")}
          {field("NFQWS_ARGS_UDP")}
          {field("NFQWS_ARGS_CUSTOM")}
          {field("NFQWS_ARGS_IPSET")}
        </div>

        <div className="space-y-4">
          <SectionHeading
            description={t("nfqws.groups.otherDescription")}
            size="compact"
            title={t("nfqws.groups.other")}
          />
          {toggle("LOG_LEVEL")}
        </div>
      </details>

      {saveError ? (
        <Alert variant="destructive">
          <AlertDescription>
            <NfqwsValidationErrorMessage
              error={saveError}
              summary={
                restartFailed
                  ? t("nfqws.connectivity.savedRestartFailed")
                  : undefined
              }
              fallbackSummary={t("nfqws.settingsSaveFailed")}
            />
          </AlertDescription>
        </Alert>
      ) : null}
      {configPending && (
        <p role="status" className="text-sm text-warning-foreground">
          {t("nfqws.workspace.pending")}
        </p>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        {dirty && (
          <Button
            variant="ghost"
            disabled={saving}
            onClick={() => {
              setForm(baselineForm)
              setConnectivityEnabled(baselineConnectivity)
              setSaveError(null)
            }}
          >
            {t("nfqws.workspace.undo")}
          </Button>
        )}
        <Button
          variant="outline"
          className="max-sm:w-full"
          disabled={!dirty || saving}
          onClick={() => void save(false)}
        >
          <SaveIcon />
          {t("nfqws.save")}
        </Button>
        <Button
          className="max-sm:w-full"
          disabled={(!dirty && !configPending) || saving}
          onClick={() => setConfirmApply(true)}
        >
          {saving ? (
            <LoaderCircleIcon className="animate-spin" />
          ) : (
            <PlayIcon />
          )}
          {dirty
            ? t("nfqws.saveAndRestart")
            : restartFailed
              ? t("nfqws.connectivity.retryApply")
              : t("nfqws.applyStrategy")}
        </Button>
      </div>
      <NfqwsConfirmDialog
        open={confirmApply}
        onOpenChange={setConfirmApply}
        destructive={false}
        title={t("nfqws.workspace.applySettings")}
        description={
          status.process_running
            ? t("nfqws.workspace.restart")
            : t("nfqws.workspace.start")
        }
        confirmLabel={
          dirty ? t("nfqws.saveAndRestart") : t("nfqws.applyStrategy")
        }
        onConfirm={() => {
          setConfirmApply(false)
          void save(true)
        }}
      >
        {configDirty && (
          <StrategyDifference
            active={source}
            target={formatNfqwsConfig(source, settingsForm)}
          />
        )}
        {connectivityDirty && (
          <p className="text-sm">
            {t("nfqws.connectivity.label")}:{" "}
            {connectivityEnabled ? t("common.enabled") : t("common.disabled")}
          </p>
        )}
        {configPending && (
          <p className="text-sm">{t("nfqws.workspace.pending")}</p>
        )}
      </NfqwsConfirmDialog>
    </fieldset>
  )
}

/**
 * Одно поле настроек nfqws2.
 *
 * Подпись человеческая, под ней объяснение, а исходное имя переменной стоит
 * рядом мелким моноширинным шрифтом. Раньше подписью было само имя —
 * `NFQWS_ARGS_QUIC`, — и человеку, который открыл эту страницу впервые,
 * оставалось гадать, что туда писать.
 */
function NfqwsField({
  onChange,
  value,
  variable,
}: {
  onChange: (next: string) => void
  value: string
  variable: keyof NfqwsConfigForm
}) {
  const { t } = useTranslation()

  if (String(variable).includes("ARGS")) {
    return (
      <ArgsField
        // Ключ подсказки записан буквально, а не собран из имени переменной:
        // пояснение есть пока только у базовых аргументов, а шаблонная строка
        // потребовала бы объявлять целое семейство ключей ради одного.
        help={
          variable === "NFQWS_BASE_ARGS"
            ? t("nfqws.fields.NFQWS_BASE_ARGS.help")
            : undefined
        }
        hint={t(`nfqws.fields.${variable}.hint`)}
        label={t(`nfqws.fields.${variable}.label`)}
        onChange={onChange}
        value={value}
        variable={variable}
      />
    )
  }

  return (
    <div className="grid max-w-[480px] gap-1.5">
      <Label className="flex flex-wrap items-baseline gap-2">
        {t(`nfqws.fields.${variable}.label`)}
        <span className="font-mono text-[11px] font-normal text-muted-foreground">
          {variable}
        </span>
      </Label>
      <Input
        className="font-mono"
        onChange={(event) => onChange(event.target.value)}
        value={value}
      />
      <p className="text-xs text-muted-foreground">
        {t(`nfqws.fields.${variable}.hint`)}
      </p>
    </div>
  )
}

type StrategyWrite = {
  name: string
  content: string
  // Freeze the write intent along with the preview. A status refresh must
  // never turn a plain Apply into an overwrite of the saved strategy.
  edited?: boolean
  create?: boolean
  expected?: string
  builder?: boolean
}

export function StrategiesEditor({
  blockLists = false,
  configDirty = false,
  configPending = false,
  onApplied,
  onDirtyChange,
  refresh,
  runOperation,
  status,
}: {
  blockLists?: boolean
  configDirty?: boolean
  configPending?: boolean
  onApplied?: () => void
  onDirtyChange: (dirty: boolean) => void
  refresh: () => void
  runOperation: RunOperation
  status: Status
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [selected, setSelected] = useState("")
  const [showEditor, setShowEditor] = useState(false)
  const importFile = useRef<HTMLInputElement>(null)
  const [imported, setImported] =
    useState<ReturnType<typeof prepareNfqwsImport>>(null)
  async function importStrategy(file: File | undefined) {
    if (!file) return
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error()
      const input = new TextDecoder("utf-8", { fatal: true }).decode(
        await file.arrayBuffer()
      )
      const result = prepareNfqwsImport(input)
      if (!result) throw new Error()
      setImported(result)
    } catch {
      toast.error(t("nfqws.workspace.invalid"))
    }
  }
  const [draftContent, setDraftContent] = useState<Record<string, string>>({})
  const [builder, setBuilder] = useState<{
    name?: string
    source: string
    expected?: string
  } | null>(null)
  const builderRef = useRef<HTMLDivElement>(null)
  const [writing, setWriting] = useState(false)
  const writingRef = useRef(false)
  const [naming, setNaming] = useState<{
    content: string
    apply: boolean
    builder?: boolean
  } | null>(null)
  const dirty =
    !!builder ||
    Object.entries(draftContent).some(([name, content]) => {
      const persisted = status.strategies.find((item) => item.name === name)
      return persisted === undefined || persisted.content !== content
    })
  useEffect(() => {
    onDirtyChange(dirty)
  }, [dirty, onDirtyChange])
  useEffect(
    () => () => {
      onDirtyChange(false)
    },
    [onDirtyChange]
  )
  const effectiveSelected = nfqwsBreakdownSubject({
    activeStrategy: status.active_strategy,
    draftNames: Object.keys(draftContent),
    selected,
    strategyNames: status.strategies.map((item) => item.name),
  })
  const strategy = status.strategies.find(
    (item) => item.name === effectiveSelected
  )
  const content = draftContent[effectiveSelected] ?? strategy?.content ?? ""
  const selectedHasEdits =
    draftContent[effectiveSelected] !== undefined &&
    draftContent[effectiveSelected] !== strategy?.content
  // Rows, editor and submit must agree: only unchanged active content is applied.
  const strategyIsApplied = (name: string) =>
    !configPending &&
    status.process_running &&
    nfqwsStrategyIsApplied({
      name,
      activeStrategy: status.active_strategy,
      savedContent: status.strategies.find((item) => item.name === name)
        ?.content,
      draftContent: draftContent[name],
    })
  const selectedIsApplied = strategyIsApplied(effectiveSelected)
  const [editorViewChoice, setEditorViewChoice] = useState<"breakdown" | "raw">(
    "breakdown"
  )
  // «Подробнее» на карточке профиля открывает разбор ниже по странице — и
  // должно туда доводить. Раньше кнопка только меняла выбранную стратегию:
  // на длинной странице разбор оставался за экраном, и нажатие выглядело
  // так, будто ничего не произошло. Счётчик, а не флаг: повторное нажатие
  // на ту же карточку тоже должно прокручивать.
  const detailsRef = useRef<HTMLDivElement>(null)
  const [detailsRequest, setDetailsRequest] = useState(0)
  useEffect(() => {
    if (detailsRequest === 0) return
    detailsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" })
    detailsRef.current
      ?.querySelector("textarea")
      ?.focus({ preventScroll: true })
  }, [detailsRequest])
  const openDetails = (name: string) => {
    setShowEditor(true)
    setSelected(name)
    setEditorViewChoice("breakdown")
    setDetailsRequest((current) => current + 1)
  }
  const openEditor = (name: string) => {
    setShowEditor(true)
    setSelected(name)
    setEditorViewChoice("raw")
    // A repeated click on the already selected draft must still reveal it.
    setDetailsRequest((current) => current + 1)
  }
  const rawOnly = effectiveSelected.toLowerCase().endsWith(".list")
  const editorView = rawOnly ? "raw" : editorViewChoice
  const [creating, setCreating] = useState(false)
  const [deleting, setDeleting] = useState<string | null>(null)
  const [applying, setApplying] = useState<StrategyWrite | null>(null)
  useEffect(() => {
    if (builder) builderRef.current?.scrollIntoView({ block: "start" })
  }, [builder])
  const deletingIsOverride = Boolean(
    status.strategies.find((item) => item.name === deleting)?.overridden
  )
  // An unmatched config may also be a vendor default installed outside our UI.
  // Absence from the catalog is not evidence of manual editing.
  const customConfig = !status.active_strategy
  // Текущий nfqws2.conf держим под рукой, чтобы его можно было сохранить
  // стратегией до того, как «Применить» его перезапишет.
  const activeConfigQuery = useQuery({
    queryKey: [
      "nfqws",
      "file",
      "config",
      "nfqws2.conf",
      status.active_strategy,
    ],
    queryFn: () =>
      nfqwsAction<{ content: string }>({
        action: "read_file",
        category: "config",
        name: "nfqws2.conf",
      }),
  })
  const reservedNames = [
    ...status.strategies.map((s) => s.name),
    ...Object.keys(draftContent),
  ]
  const contentOf = (name: string) =>
    draftContent[name] ??
    status.strategies.find((item) => item.name === name)?.content ??
    ""
  const inventory = useMemo(
    () =>
      fileInventory(
        [
          ...status.files
            .filter(
              (f) =>
                f.category === "list" || (f.category === "lua" && f.size !== 0)
            )
            .map((f) => (f.category === "list" ? "lists/" : "lua/") + f.name),
          ...(status.blob_files ?? []).map((name) => "blobs/" + name),
        ],
        Array.isArray(status.blob_files)
      ),
    [status.files, status.blob_files]
  )
  const requiredByContent = useMemo(
    () =>
      new Map(
        status.strategies.map(
          ({ content }) =>
            [content, strategyFiles(parseNfqwsConfig(content))] as const
        )
      ),
    [status.strategies]
  )
  const fileNotice = (source: string) => {
    const paths =
      requiredByContent.get(source) ?? strategyFiles(parseNfqwsConfig(source))
    const files = missingAssets(paths, inventory)
    return files.length
      ? t("nfqws.studio.needsFiles", { files: files.join(", ") })
      : ""
  }
  const applyingProblem = applying ? fileNotice(applying.content) : ""
  const externalLists = applying
    ? unlistedDependencies(strategyFiles(parseNfqwsConfig(applying.content)), inventory)
    : []
  const editorProblem =
    showEditor && !rawOnly && !selectedIsApplied && fileNotice(content)
  const showLiveRotatorState =
    !configPending &&
    effectiveSelected === status.active_strategy &&
    !Object.hasOwn(draftContent, effectiveSelected) &&
    activeConfigQuery.data?.content !== undefined
  const breakdownContent = showLiveRotatorState
    ? (activeConfigQuery.data?.content ?? content)
    : content
  const clearDraft = (name: string, saved?: string) => {
    setDraftContent((current) => {
      if (
        !Object.hasOwn(current, name) ||
        (saved !== undefined && current[name] !== saved)
      )
        return current
      const next = { ...current }
      delete next[name]
      return next
    })
  }
  const persist = async (target: StrategyWrite) => {
    const { name, content, create, expected } = target
    await nfqwsAction({
      action: "save_strategy",
      name,
      content,
      create_only: create,
      expected,
    })
    if (target.builder) clearDraft(name, draftContent[name])
    else clearDraft(name, content)
    // If activation fails, the named strategy still exists. Keep both the
    // selected blocks and the new name for a retry without creating a copy.
    if (target.builder)
      setBuilder(
        (current) => current && { ...current, name, expected: content }
      )
    refresh()
  }
  const saveStrategy = async (target: StrategyWrite) => {
    if (writingRef.current) return
    writingRef.current = true
    setWriting(true)
    try {
      await persist(target)
      if (target.builder) setBuilder(null)
      setSelected(target.name)
      toast.success(t("nfqws.studio.saved", { name: target.name }))
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error), {
        richColors: true,
      })
    } finally {
      writingRef.current = false
      setWriting(false)
    }
  }
  const deleteStrategy = async (name: string) => {
    try {
      if (status.strategies.some((item) => item.name === name))
        await nfqwsAction({ action: "delete_strategy", name })
      clearDraft(name)
      toast.success(t("nfqws.saved"))
      refresh()
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error), {
        richColors: true,
      })
    }
  }
  const targetFor = (name: string): StrategyWrite => {
    const saved = status.strategies.find((s) => s.name === name)
    return {
      name,
      content: contentOf(name),
      create: !saved,
      edited: contentOf(name) !== saved?.content,
      expected:
        saved && (!saved.builtin || saved.overridden)
          ? saved.content
          : undefined,
    }
  }
  const requestApply = (target: StrategyWrite) => {
    if (configDirty) {
      toast.error(t("nfqws.workspace.saveSettingsFirst"))
      return
    }
    setApplying(target)
  }
  const needsSave = (target: StrategyWrite) =>
    target.create || target.builder || target.edited
  const activate = async (target: StrategyWrite) => {
    if (writingRef.current || configDirty) return
    writingRef.current = true
    setWriting(true)
    try {
      const completed = await runOperation(
        t("nfqws.applyStrategy"),
        async () => {
          if (needsSave(target)) await persist(target)
          await ensureStrategyLists(
            parseNfqwsConfig(target.content),
            status.files
          )
          return nfqwsAction({
            action: "apply_strategy",
            name: target.name,
            content: target.content,
          })
        },
        t("nfqws.strategyAppliedAndRestarted"),
        t("nfqws.settingsSaveFailed")
      )
      if (completed) {
        if (target.builder) setBuilder(null)
        onApplied?.()
        setSelected(target.name)
      }
      await queryClient.invalidateQueries({ queryKey: ["nfqws", "file"] })
      refresh()
    } finally {
      writingRef.current = false
      setWriting(false)
    }
  }
  const { profiles, customNames, modernNames, stockNames, historyNames } =
    strategySections(
      status.strategies,
      draftContent,
      configPending || !status.process_running ? "" : status.active_strategy
    )
  const displayStrategyName = (name: string | null): string => {
    if (!name) return ""
    const item = status.strategies.find((candidate) => candidate.name === name)
    const stockVersion = /^default \(nfqws2 ([0-9.]+)\)$/.exec(name)?.[1]
    if (stockVersion && item?.builtin && item.canonical !== false)
      return t("nfqws.standardStrategyName", { name: stockVersion })
    if (/^default \(\d{4}\.\d{2}\.\d{2}\)(?: \d+)?$/.test(name)) {
      return t("nfqws.standardStrategyName", { name })
    }
    if (item?.rollback_snapshot) {
      const match = /^rev-(\d+)-(.+)-[a-f0-9]{16}$/.exec(name)
      return match
        ? t("nfqws.workspace.revision", {
            name: match[2],
            time: new Date(Number(match[1]) * 1000).toLocaleString(),
          })
        : t("nfqws.workspace.snapshot", { id: name.slice(-8) })
    }
    if (!item?.builtin) return name
    const tier = canonicalNfqwsProfileTier(item)
    if (tier) return t(`nfqws.profiles.tier.${tier}`)
    const key = nfqwsBuiltinStrategyDisplayKey(item)
    if (key) return t(`nfqws.strategyDisplayNames.${key}`)
    const id = nfqwsBundle(name)?.id ?? name
    if (id === "default") return t("nfqws.studio.stock")
    return nfqwsBuiltinTitle(name)
  }

  const strategyRow = (name: string): ReactNode[] => {
    const item = status.strategies.find((candidate) => candidate.name === name)
    const isApplied = strategyIsApplied(name)
    const isDraft = item === undefined
    const isEditing = name === effectiveSelected
    const issue = !isApplied && fileNotice(contentOf(name))

    return [
      <button
        className={cn(
          "flex w-full min-w-0 cursor-pointer items-center gap-2 text-left font-mono",
          isEditing && "font-bold"
        )}
        key="name"
        onClick={() => openDetails(name)}
        type="button"
      >
        <span
          className={item?.rollback_snapshot ? "text-left font-sans [overflow-wrap:anywhere]" : "truncate"}
          title={name}
        >
          {displayStrategyName(name)}
        </span>
      </button>,
      <span className="text-xs text-muted-foreground" key="origin">
        {isDraft
          ? t("nfqws.strategyOrigin.draft")
          : item.builtin && item.overridden
            ? t("nfqws.strategyOrigin.overridden")
            : item.builtin
              ? t("nfqws.strategyOrigin.builtin")
              : t("nfqws.strategyOrigin.custom")}
      </span>,
      isApplied ? (
        <KeeneticStatus key="state" tone="success">
          {t("nfqws.strategyState.active")}
        </KeeneticStatus>
      ) : (
        <span
          className="text-xs [overflow-wrap:anywhere] text-muted-foreground"
          key="state"
        >
          {issue || t("nfqws.strategyState.inactive")}
        </span>
      ),
      <span className="flex items-center justify-end gap-1" key="actions">
        <Button
          aria-label={
            isApplied ? t("nfqws.profiles.applied") : t("nfqws.applyStrategy")
          }
          disabled={isDraft || isApplied || writing || !!issue}
          onClick={() => {
            setSelected(name)
            requestApply(targetFor(name))
          }}
          size="sm"
          title={
            isDraft
              ? t("nfqws.strategySaveBeforeApply")
              : isApplied
                ? t("nfqws.strategyAlreadyApplied")
                : t("nfqws.applyStrategy")
          }
          variant="outline"
        >
          <PlayIcon />
          {isApplied ? t("nfqws.profiles.applied") : t("nfqws.applyStrategy")}
        </Button>
        <span className="keen-row-actions flex items-center gap-1">
          <Button
            aria-label={t("nfqws.editStrategy")}
            className="keen-row-action size-8 rounded-[4px]"
            onClick={() => openEditor(name)}
            size="icon"
            title={t("nfqws.editStrategy")}
            variant="outline"
          >
            <KeenPencilIcon className="size-4" />
          </Button>
          <Button
            aria-label={t("common.delete")}
            className="keen-row-action keen-row-action--danger size-8 rounded-[4px]"
            onClick={() => setDeleting(name)}
            size="icon"
            title={
              item?.builtin && item.overridden
                ? t("nfqws.restoreBuiltin")
                : t("common.delete")
            }
            variant="outline"
          >
            <KeenTrashIcon className="size-4" />
          </Button>
        </span>
      </span>,
    ]
  }
  const strategyColumnClassNames = [
    "w-full [&:where(td)]:max-w-0",
    "min-w-[10rem]",
    "min-w-[10rem]",
    undefined,
  ]
  const strategyHeaders = [
    t("nfqws.strategyHeaders.name"),
    t("nfqws.strategyHeaders.origin"),
    t("nfqws.strategyHeaders.state"),
    t("nfqws.strategyHeaders.actions"),
  ]

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
            {configPending || !status.process_running
              ? t("nfqws.workspace.onDisk")
              : t("nfqws.workspace.current")}
          </h3>
          {customConfig ? (
            <strong>nfqws2.conf</strong>
          ) : (
            <button
              type="button"
              className="cursor-pointer text-left text-base font-semibold [overflow-wrap:anywhere] hover:text-primary"
              onClick={() => openDetails(status.active_strategy)}
            >
              {displayStrategyName(status.active_strategy)}
            </button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-x-4">
          <Button
            className="px-0"
            variant="link"
            disabled={!activeConfigQuery.data?.content}
            onClick={() =>
              setNaming({
                content: activeConfigQuery.data!.content,
                apply: false,
              })
            }
          >
            {customConfig
              ? t("nfqws.snapshotActive")
              : t("nfqws.workspace.copy")}
          </Button>
          <Button
            className="px-0"
            variant="link"
            onClick={() => importFile.current?.click()}
          >
            {t("nfqws.workspace.import")}
          </Button>
          <input
            type="file"
            className="hidden"
            accept=".conf"
            ref={importFile}
            onChange={(e) => {
              void importStrategy(e.target.files?.[0])
              e.target.value = ""
            }}
          />
        </div>
      </div>
      {configPending && (
        <p role="status" className="text-sm text-warning-foreground">
          {t("nfqws.workspace.pending")}
        </p>
      )}
      {customConfig ? (
        <Alert>
          <AlertTitle>{t("nfqws.customConfigTitle")}</AlertTitle>
          <AlertDescription>
            {t("nfqws.customConfigDescription")}
          </AlertDescription>
        </Alert>
      ) : null}

      <NfqwsProfileCards
        activeName={
          configPending ? "" : displayStrategyName(status.active_strategy)
        }
        onApply={(name) => {
          setSelected(name)
          requestApply(targetFor(name))
        }}
        onOpen={openDetails}
        onRestore={setDeleting}
        unavailable={(name) => fileNotice(contentOf(name))}
        profiles={profiles}
        key={status.active_strategy}
      />
      <div className="space-y-2 border-t pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
            {t("nfqws.customStrategiesTitle")}
          </h3>
          <div className="flex flex-wrap gap-x-4">
            <Button
              className="px-0"
              variant="link"
              onClick={() => setCreating(true)}
            >
              <FilePlusIcon />
              {t("nfqws.addStrategy")}
            </Button>
            {!builder && (
              <Button
                className="px-0"
                variant="link"
                disabled={!activeConfigQuery.data?.content || writing}
                onClick={() => {
                  const source = activeConfigQuery.data?.content
                  if (source) {
                    setShowEditor(false)
                    setBuilder({ source })
                  }
                }}
              >
                {t("nfqws.studio.builder")}
              </Button>
            )}
          </div>
        </div>
        {builder && (
          <div ref={builderRef} className="min-w-0 scroll-mt-20 space-y-3">
            <Studio
              source={builder.source}
              name={builder.name}
              displayName={displayStrategyName}
              busy={writing}
              onCancel={() => setBuilder(null)}
              onSubmit={(content, action) => {
                if (!builder.name || action === "copy") {
                  setNaming({
                    content,
                    apply: action === "apply",
                    builder: true,
                  })
                  return
                }
                const target = {
                  name: builder.name,
                  content,
                  expected: builder.expected,
                  builder: true,
                  create: builder.expected === undefined,
                }
                if (action === "apply") requestApply(target)
                else void saveStrategy(target)
              }}
              refresh={refresh}
              version={status.version}
              strategies={status.strategies}
              inventory={inventory}
              blockLists={blockLists}
            />
          </div>
        )}
        {customNames.length > 0 ? (
          <div className="space-y-2">
            <DataTable
              columnClassNames={strategyColumnClassNames}
              headers={strategyHeaders}
              narrowColumns={[1, 2]}
              rows={customNames.map(strategyRow)}
            />
          </div>
        ) : null}

        <NfqwsPresetGroup
          kind="modern"
          activeName={status.active_strategy}
          columnClassNames={strategyColumnClassNames}
          headers={strategyHeaders}
          names={modernNames}
          renderRow={strategyRow}
        />
        <NfqwsPresetGroup
          kind="stock"
          activeName={status.active_strategy}
          columnClassNames={strategyColumnClassNames}
          headers={strategyHeaders}
          names={stockNames}
          renderRow={strategyRow}
        />
        <NfqwsPresetGroup
          kind="legacy"
          activeName={status.active_strategy}
          columnClassNames={strategyColumnClassNames}
          headers={strategyHeaders}
          names={historyNames}
          renderRow={strategyRow}
        />
      </div>

      {showEditor && effectiveSelected ? (
        <div className="scroll-mt-4 space-y-3" ref={detailsRef}>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <SectionHeading
              description={
                editorView === "breakdown"
                  ? t("nfqws.strategyBreakdownDescription")
                  : t("nfqws.strategyEditorDescription")
              }
              size="compact"
              title={
                editorView === "breakdown"
                  ? t("nfqws.strategyBreakdownTitle", {
                      name: displayStrategyName(effectiveSelected),
                    })
                  : t("nfqws.strategyEditorTitle", {
                      name: displayStrategyName(effectiveSelected),
                    })
              }
            />
            {!rawOnly ? (
              <SegmentedControl
                ariaLabel={t("nfqws.editorView.ariaLabel")}
                onChange={setEditorViewChoice}
                options={[
                  {
                    value: "breakdown",
                    label: t("nfqws.editorView.breakdown"),
                  },
                  { value: "raw", label: t("nfqws.editorView.raw") },
                ]}
                value={editorView}
              />
            ) : null}
          </div>
          {editorView === "breakdown" ? (
            <StrategyBreakdown
              content={breakdownContent}
              rotatorState={
                showLiveRotatorState ? status.rotator_state : undefined
              }
            />
          ) : (
            <CodeEditor
              className="h-[50vh] max-h-[40rem] min-h-[18rem]"
              onChange={(next) =>
                setDraftContent((current) => ({
                  ...current,
                  [effectiveSelected]: next,
                }))
              }
              syntax={rawOnly ? "list" : "nfqws"}
              value={content}
            />
          )}
          {editorProblem && (
            <p role="status" className="text-sm [overflow-wrap:anywhere]">
              {editorProblem}
            </p>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="ghost" onClick={() => setShowEditor(false)}>
              {t("nfqws.workspace.closeEditor")}
            </Button>
            {!rawOnly && (
              <Button
                variant="link"
                disabled={!!builder || writing || !content}
                onClick={() => {
                  const editable =
                    !strategy?.builtin && !strategy?.rollback_snapshot
                  setBuilder({
                    name: editable ? effectiveSelected : undefined,
                    source: content,
                    expected: editable ? strategy?.content : undefined,
                  })
                  setShowEditor(false)
                }}
              >
                {t("nfqws.studio.builder")}
              </Button>
            )}
            <Button
              variant="link"
              disabled={!content || writing}
              onClick={() => setNaming({ content, apply: false })}
            >
              {t("nfqws.workspace.copy")}
            </Button>
            {selectedHasEdits && (
              <Button
                variant="ghost"
                disabled={writing}
                onClick={() => {
                  clearDraft(effectiveSelected)
                  if (!strategy) setShowEditor(false)
                }}
              >
                {t("nfqws.workspace.undo")}
              </Button>
            )}
            <Button
              className="max-sm:w-full"
              disabled={!selectedHasEdits || writing || !content}
              onClick={() =>
                strategy?.rollback_snapshot
                  ? setNaming({ content, apply: false })
                  : void saveStrategy(targetFor(effectiveSelected))
              }
              title={
                selectedHasEdits
                  ? t("nfqws.saveStrategy")
                  : t("nfqws.strategyNoChanges")
              }
              variant="outline"
            >
              <SaveIcon />
              {strategy?.rollback_snapshot ? t("nfqws.studio.saveAs") : t("nfqws.saveStrategy")}
            </Button>
            <Button
              className="max-sm:w-full"
              disabled={
                selectedIsApplied || !content || writing || !!editorProblem
              }
              onClick={() =>
                strategy?.rollback_snapshot && selectedHasEdits
                  ? setNaming({ content, apply: true })
                  : requestApply(targetFor(effectiveSelected))
              }
              title={
                selectedIsApplied
                  ? t("nfqws.strategyAlreadyApplied")
                  : selectedHasEdits
                    ? t("nfqws.saveAndRestart")
                    : t("nfqws.applyStrategy")
              }
            >
              <PlayIcon />
              {selectedIsApplied
                ? t("nfqws.profiles.applied")
                : selectedHasEdits
                  ? t("nfqws.saveAndRestart")
                  : t("nfqws.applyStrategy")}
            </Button>
          </div>
        </div>
      ) : null}

      <NfqwsNameDialog
        reserved={reservedNames}
        confirmLabel={t("nfqws.workspace.draft")}
        description={t("nfqws.workspace.importHint")}
        label={t("nfqws.strategyName")}
        onOpenChange={(open) => {
          if (!open) setImported(null)
        }}
        onSubmit={(name) => {
          if (!imported) return
          setDraftContent((current) => ({
            ...current,
            [name]: imported.content,
          }))
          openEditor(name)
        }}
        open={!!imported}
        title={t("nfqws.workspace.import")}
      >
        {imported && imported.replacements.length > 0 && (
          <div className="max-h-40 space-y-1 overflow-auto text-sm">
            <strong>{t("nfqws.workspace.replaced")}</strong>
            {imported.replacements.map(([from, to]) => (
              <p key={from} className="font-mono text-xs break-all">
                {from} → {to}
              </p>
            ))}
          </div>
        )}
      </NfqwsNameDialog>
      <NfqwsNameDialog
        reserved={reservedNames}
        confirmLabel={t("nfqws.addStrategy")}
        description={t("nfqws.strategyNameDescription")}
        label={t("nfqws.strategyName")}
        onOpenChange={setCreating}
        onSubmit={(name) => {
          setDraftContent((current) => ({ ...current, [name]: "" }))
          openEditor(name)
        }}
        open={creating}
        placeholder="my-strategy"
        title={t("nfqws.addStrategy")}
      />
      <NfqwsNameDialog
        reserved={reservedNames}
        confirmLabel={
          naming?.apply ? t("nfqws.workspace.compare") : t("nfqws.saveStrategy")
        }
        description={t("nfqws.studio.nameHint")}
        label={t("nfqws.strategyName")}
        onOpenChange={(open) => {
          if (!open) setNaming(null)
        }}
        onSubmit={(name) => {
          if (!naming) return
          const target = {
            name,
            content: naming.content,
            create: true,
            builder: naming.builder,
          }
          if (naming.apply) requestApply(target)
          else void saveStrategy(target)
        }}
        open={!!naming}
        placeholder="my-current-config"
        title={
          naming?.builder ? t("nfqws.studio.saveAs") : t("nfqws.workspace.copy")
        }
      />
      <NfqwsConfirmDialog
        confirmLabel={
          applying && needsSave(applying)
            ? t("nfqws.saveAndRestart")
            : t("nfqws.applyStrategy")
        }
        description={
          customConfig
            ? t("nfqws.applyOverCustomDescription", {
                name: displayStrategyName(applying?.name ?? null),
              })
            : t("nfqws.applyDescription", {
                name: displayStrategyName(applying?.name ?? null),
              })
        }
        destructive={customConfig}
        confirmDisabled={!!applyingProblem}
        onConfirm={() => {
          if (applying && !applyingProblem) void activate(applying)
          setApplying(null)
        }}
        onOpenChange={(open) => !open && setApplying(null)}
        open={applying !== null}
        title={t("nfqws.applyConfirmTitle")}
      >
        {externalLists.length > 0 && (
          <p role="status" className="text-sm [overflow-wrap:anywhere]">
            {t("nfqws.studio.unlisted", { files: externalLists.join(", ") })}
          </p>
        )}
        {applyingProblem && (
          <p role="alert" className="text-sm [overflow-wrap:anywhere]">
            {applyingProblem}
          </p>
        )}
        {applying && (
          <StrategyDifference
            active={activeConfigQuery.data?.content}
            target={applying.content}
          />
        )}
      </NfqwsConfirmDialog>
      <NfqwsConfirmDialog
        confirmLabel={t("common.delete")}
        description={
          deletingIsOverride
            ? t("nfqws.restoreBuiltinDescription", {
                name: displayStrategyName(deleting),
              })
            : t("nfqws.deleteStrategyDescription", {
                name: displayStrategyName(deleting),
              })
        }
        onConfirm={() => {
          if (deleting) void deleteStrategy(deleting)
          setDeleting(null)
        }}
        onOpenChange={(open) => !open && setDeleting(null)}
        open={deleting !== null}
        title={
          deletingIsOverride
            ? t("nfqws.restoreBuiltin")
            : t("nfqws.deleteStrategyTitle")
        }
      />
    </div>
  )
}

function StrategyDifference({
  active,
  target,
}: {
  active?: string
  target: string
}) {
  const { t } = useTranslation()
  if (active === undefined)
    return <p className="text-sm">{t("nfqws.workspace.unknown")}</p>
  const before = parseNfqwsConfig(active)
  const after = parseNfqwsConfig(target)
  const changed = (Object.keys(before) as (keyof NfqwsConfigForm)[]).filter(
    (key) => before[key] !== after[key]
  )
  if (!changed.length)
    return (
      <p className="text-sm">
        {active === target
          ? t("nfqws.workspace.same")
          : t("nfqws.workspace.unparsed")}
      </p>
    )
  return (
    <section className="max-h-[36dvh] space-y-2 overflow-auto text-sm">
      <h3 className="font-semibold">{t("nfqws.workspace.changed")}</h3>
      {changed.map((key) => (
        <details key={key}>
          <summary className="cursor-pointer break-all text-primary">
            {key}
          </summary>
          <pre className="my-1 text-xs break-all whitespace-pre-wrap text-muted-foreground">
            − {String(before[key]) || "—"}
          </pre>
          <pre className="text-xs break-all whitespace-pre-wrap">
            + {String(after[key]) || "—"}
          </pre>
        </details>
      ))}
    </section>
  )
}

function FilesEditor({
  category,
  drafts,
  files,
  onDraftChange,
  onDraftRemove,
  onSaveDrafts,
  refresh,
  readonly = false,
}: {
  category: NfqwsFile["category"]
  drafts: Record<string, DraftFile>
  files: NfqwsFile[]
  onDraftChange: (draft: DraftFile) => void
  onDraftRemove: (category: "list" | "lua", name: string) => void
  onSaveDrafts: (restart: boolean) => Promise<void>
  refresh: () => void
  readonly?: boolean
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const available = useMemo(
    () => files.filter((item) => item.category === category),
    [files, category]
  )
  const [selected, setSelected] = useState(available[0]?.name ?? "")
  const current =
    available.find((item) => item.name === selected) ?? available[0]
  const currentKey = current ? `${current.category}/${current.name}` : ""
  const fileQuery = useQuery({
    queryKey: [
      "nfqws",
      "file",
      current?.category,
      current?.name,
      current?.size,
    ],
    queryFn: () => readFile(current!),
    enabled: current !== undefined,
  })
  const editableCategory = category === "list" || category === "lua"
  const draftCount = Object.keys(drafts).length
  const [creating, setCreating] = useState(false)
  const [deleting, setDeleting] = useState<NfqwsFile | null>(null)
  const [clearing, setClearing] = useState<NfqwsFile | null>(null)
  const create = async (stem: string) => {
    const extension = category === "lua" ? ".lua" : ".list"
    const name = stem.endsWith(extension) ? stem : stem + extension
    await nfqwsAction({ action: "create_file", category, name, content: "" })
    setSelected(name)
    refresh()
  }
  const remove = async (file: NfqwsFile) => {
    await nfqwsAction({ action: "delete_file", category, name: file.name })
    if (editableCategory) onDraftRemove(category, file.name)
    setSelected("")
    refresh()
  }
  const clearLog = async (file: NfqwsFile) => {
    await nfqwsAction({ action: "clear_log", name: file.name })
    await queryClient.invalidateQueries({ queryKey: ["nfqws", "file"] })
    toast.success(t("nfqws.logCleared"))
    refresh()
  }
  const tabKey =
    category === "list" ? "lists" : category === "lua" ? "lua" : "logs"

  return (
    <div className="space-y-3">
      <SectionHeading
        description={t(`nfqws.fileSections.${tabKey}`)}
        title={t(`nfqws.tabs.${tabKey}`)}
      />
      {category === "log" ? <NfqwsLogLimitSettings /> : null}
      {!readonly ? (
        <PageActionBar
          primary={
            <Button onClick={() => setCreating(true)}>
              <FilePlusIcon />
              {t("nfqws.newFile")}
            </Button>
          }
        />
      ) : null}

      {/* Файлы списком, а не выпадающим меню: имя файла ничего не говорит о
          том, что внутри и когда его правили в последний раз, а из свёрнутого
          меню не видно даже сколько их. */}
      {available.length === 0 ? (
        <ListPlaceholder
          action={
            readonly ? undefined : (
              <Button onClick={() => setCreating(true)}>
                <FilePlusIcon />
                {t("nfqws.newFile")}
              </Button>
            )
          }
          description={t(`nfqws.fileEmpty.${tabKey}`)}
          title={t("nfqws.fileEmptyTitle")}
        />
      ) : (
        <DataTable
          columnClassNames={[
            "w-full [&:where(td)]:max-w-0",
            "min-w-[8rem]",
            undefined,
          ]}
          headers={[
            t("nfqws.fileHeaders.name"),
            t("nfqws.fileHeaders.size"),
            t("nfqws.fileHeaders.actions"),
          ]}
          narrowColumns={[1]}
          rows={available.map((file) => {
            const isEditing = file.name === current?.name
            const hasDraft = Object.hasOwn(
              drafts,
              `${file.category}/${file.name}`
            )

            return [
              <button
                className={cn(
                  "flex w-full min-w-0 cursor-pointer items-center gap-2 text-left font-mono",
                  isEditing && "font-bold"
                )}
                key="name"
                onClick={() => setSelected(file.name)}
                type="button"
              >
                <span className="truncate">{file.name}</span>
                {hasDraft ? (
                  <Badge size="xs" variant="warning">
                    {t("nfqws.fileDraftBadge")}
                  </Badge>
                ) : null}
              </button>,
              <span
                className="text-xs text-muted-foreground tabular-nums"
                key="size"
              >
                {formatFileSize(file.size)}
              </span>,
              <span
                className="keen-row-actions flex items-center justify-end gap-1"
                key="acts"
              >
                <Button
                  aria-label={t("nfqws.openFile")}
                  className="keen-row-action size-8 rounded-[4px]"
                  onClick={() => setSelected(file.name)}
                  size="icon"
                  title={t("nfqws.openFile")}
                  variant="outline"
                >
                  <KeenPencilIcon className="size-4" />
                </Button>
                {category === "log" ? (
                  <Button
                    aria-label={t("nfqws.clearLog")}
                    className="keen-row-action size-8 rounded-[4px]"
                    onClick={() => setClearing(file)}
                    size="icon"
                    title={t("nfqws.clearLog")}
                    variant="outline"
                  >
                    <EraserIcon className="size-4" />
                  </Button>
                ) : null}
                <Button
                  aria-label={t("common.delete")}
                  className={cn(
                    "keen-row-action size-8 rounded-[4px]",
                    file.removable && "keen-row-action--danger"
                  )}
                  disabled={!file.removable}
                  onClick={() => setDeleting(file)}
                  size="icon"
                  title={
                    file.removable
                      ? t("common.delete")
                      : t("nfqws.fileNotRemovable")
                  }
                  variant="outline"
                >
                  <KeenTrashIcon className="size-4" />
                </Button>
              </span>,
            ]
          })}
        />
      )}

      {current ? (
        <div className="space-y-3">
          <SectionHeading
            size="compact"
            title={t("nfqws.fileEditorTitle", { name: current.name })}
          />
          <NfqwsFileContent
            data={fileQuery.data}
            draftContent={drafts[currentKey]?.content}
            error={fileQuery.error}
            loading={fileQuery.isLoading}
            onChange={(next) => {
              if (category === "list" || category === "lua")
                onDraftChange({ category, name: current.name, content: next })
            }}
            onRetry={() => void fileQuery.refetch()}
            readonly={readonly}
          />
          {!readonly ? (
            <div className="flex flex-wrap items-center justify-end gap-2">
              {draftCount > 0 ? (
                <span className="mr-auto text-sm text-muted-foreground">
                  {t("nfqws.draftCount", { count: draftCount })}
                </span>
              ) : null}
              <Button
                className="max-sm:w-full"
                disabled={draftCount === 0}
                onClick={() => void onSaveDrafts(false)}
                variant="outline"
              >
                <SaveIcon />
                {t("nfqws.saveDrafts")}
              </Button>
              <Button
                className="max-sm:w-full"
                disabled={draftCount === 0}
                onClick={() => void onSaveDrafts(true)}
              >
                <RefreshCwIcon />
                {t("nfqws.saveAndRestart")}
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}

      <NfqwsNameDialog
        confirmLabel={t("nfqws.newFile")}
        description={t(`nfqws.fileNameDescription.${tabKey}`)}
        label={t("nfqws.fileName")}
        onOpenChange={setCreating}
        onSubmit={(name) => void create(name)}
        open={creating}
        placeholder={category === "lua" ? "my-script.lua" : "my-list.list"}
        title={t("nfqws.newFile")}
      />
      <NfqwsConfirmDialog
        confirmLabel={t("common.delete")}
        description={t("nfqws.deleteFileDescription", {
          name: deleting?.name ?? "",
        })}
        onConfirm={() => {
          if (deleting) void remove(deleting)
          setDeleting(null)
        }}
        onOpenChange={(open) => !open && setDeleting(null)}
        open={deleting !== null}
        title={t("nfqws.deleteFileTitle")}
      />
      <NfqwsConfirmDialog
        confirmLabel={t("nfqws.clearLog")}
        description={t("nfqws.clearLogDescription", {
          name: clearing?.name ?? "",
        })}
        onConfirm={() => {
          if (clearing) void clearLog(clearing)
          setClearing(null)
        }}
        onOpenChange={(open) => !open && setClearing(null)}
        open={clearing !== null}
        title={t("nfqws.clearLog")}
      />
    </div>
  )
}

function formatFileSize(bytes: number) {
  if (!Number.isFinite(bytes) || bytes < 0) return "—"
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

/** Имя новой стратегии или файла — вместо window.prompt, который выглядит как
 *  системное окно браузера и не умеет ни подсказки, ни примера. */
export function NfqwsLogLimitSettings() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const query = useQuery({
    queryKey: LOG_SETTINGS_QUERY_KEY,
    queryFn: loadLogSettings,
  })
  const [draft, setDraft] = useState<LogSettingsRequest>({})
  const baseline = {
    nfqws_max_file_bytes:
      query.data?.nfqws_max_file_bytes ?? DEFAULT_LOG_FILE_BYTES,
    nfqws_size_limit_enabled: query.data?.nfqws_size_limit_enabled ?? true,
    nfqws_age_limit_enabled: query.data?.nfqws_age_limit_enabled ?? false,
    nfqws_max_age_days:
      query.data?.nfqws_max_age_days ?? DEFAULT_LOG_MAX_AGE_DAYS,
  }
  const value = draft.nfqws_max_file_bytes ?? baseline.nfqws_max_file_bytes
  const sizeEnabled =
    draft.nfqws_size_limit_enabled ?? baseline.nfqws_size_limit_enabled
  const ageEnabled =
    draft.nfqws_age_limit_enabled ?? baseline.nfqws_age_limit_enabled
  const maximumAge = draft.nfqws_max_age_days ?? baseline.nfqws_max_age_days
  const updateDraft = (patch: LogSettingsRequest) =>
    setDraft(updateLogSettingsDraft(draft, patch, baseline))
  const mutation = useMutation({
    mutationFn: () => saveLogSettings(draft),
    onSuccess: (settings) => {
      queryClient.setQueryData(LOG_SETTINGS_QUERY_KEY, settings)
      setDraft({})
      toast.success(t("nfqws.logLimitSaved"))
    },
  })
  const sizeLabel = (bytes: number) => {
    const unit = logSizeUnit(bytes)
    return unit.key === "pages.settings.logging.sizeKiB"
      ? t("pages.settings.logging.sizeKiB", { size: unit.size })
      : t("pages.settings.logging.sizeMiB", { size: unit.size })
  }
  if (query.isError) {
    return (
      <Alert variant="destructive">
        <AlertDescription>
          <OperationErrorMessage
            error={query.error}
            fallbackSummary={t("nfqws.logLimitLoadFailed")}
          />
        </AlertDescription>
      </Alert>
    )
  }
  return (
    <div className="space-y-3 rounded-[4px] border p-4">
      <div className="flex items-center gap-3">
        <Checkbox
          id="nfqws-log-size-enabled"
          checked={sizeEnabled}
          disabled={query.isPending || mutation.isPending}
          onCheckedChange={(checked) =>
            updateDraft({ nfqws_size_limit_enabled: checked === true })
          }
        />
        <Label htmlFor="nfqws-log-size-enabled">
          {t("pages.settings.logging.sizeLimitEnabled")}
        </Label>
      </div>
      <Field width="short">
        <FieldLabel htmlFor="nfqws-log-max-bytes">
          {t("nfqws.logLimitLabel")}
        </FieldLabel>
        <FieldContent>
          <Select
            disabled={!sizeEnabled || query.isPending || mutation.isPending}
            value={String(value)}
            onValueChange={(selected) => {
              if (selected !== null)
                updateDraft({ nfqws_max_file_bytes: Number(selected) })
            }}
          >
            <SelectTrigger id="nfqws-log-max-bytes">
              <SelectValue>{() => sizeLabel(value)}</SelectValue>
            </SelectTrigger>
            <SelectContent>
              {logFileSizeChoices(value).map((size) => (
                <SelectItem key={size} value={String(size)}>
                  {sizeLabel(size)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <FieldHint description={t("nfqws.logLimitHint")} />
        </FieldContent>
      </Field>
      <div className="flex items-center gap-3">
        <Checkbox
          id="nfqws-log-age-enabled"
          checked={ageEnabled}
          disabled={query.isPending || mutation.isPending}
          onCheckedChange={(checked) =>
            updateDraft({ nfqws_age_limit_enabled: checked === true })
          }
        />
        <Label htmlFor="nfqws-log-age-enabled">
          {t("pages.settings.logging.ageLimitEnabled")}
        </Label>
      </div>
      <Field width="short">
        <FieldLabel htmlFor="nfqws-log-max-age">
          {t("pages.settings.logging.maxAgeDays")}
        </FieldLabel>
        <FieldContent>
          <Select
            disabled={!ageEnabled || query.isPending || mutation.isPending}
            value={String(maximumAge)}
            onValueChange={(selected) => {
              if (selected !== null)
                updateDraft({ nfqws_max_age_days: Number(selected) })
            }}
          >
            <SelectTrigger id="nfqws-log-max-age">
              <SelectValue>{() => String(maximumAge)}</SelectValue>
            </SelectTrigger>
            <SelectContent>
              {logAgeChoices(maximumAge).map((days) => (
                <SelectItem key={days} value={String(days)}>
                  {days}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <FieldHint description={t("nfqws.logAgeHint")} />
        </FieldContent>
      </Field>
      {!sizeEnabled && !ageEnabled ? (
        <p className="text-xs text-muted-foreground">
          {t("pages.settings.logging.retentionDisabled")}
        </p>
      ) : null}
      {mutation.error ? (
        <Alert variant="destructive">
          <AlertDescription>
            <OperationErrorMessage
              error={mutation.error}
              fallbackSummary={t("nfqws.settingsSaveFailed")}
            />
          </AlertDescription>
        </Alert>
      ) : null}
      <Button
        disabled={
          query.isPending ||
          Object.keys(draft).length === 0 ||
          mutation.isPending
        }
        onClick={() => mutation.mutate()}
      >
        {mutation.isPending ? (
          <LoaderCircleIcon className="animate-spin" />
        ) : (
          <SaveIcon />
        )}
        {mutation.isPending ? t("common.saving") : t("common.save")}
      </Button>
    </div>
  )
}

function NfqwsNameDialog({
  reserved,
  children,
  confirmLabel,
  description,
  label,
  onOpenChange,
  onSubmit,
  open,
  placeholder,
  title,
}: {
  reserved?: readonly string[]
  children?: ReactNode
  confirmLabel: string
  description?: string
  label: string
  onOpenChange: (open: boolean) => void
  onSubmit: (name: string) => void
  open: boolean
  placeholder?: string
  title: string
}) {
  const { t } = useTranslation()
  const [name, setName] = useState("")
  const valid = reserved
    ? newStrategyNameAllowed(name.trim(), reserved)
    : !!name.trim()
  // Чистим поле при закрытии, а не при открытии: через onOpenChange проходят и
  // Esc, и клик мимо окна, и «Отмена», так что в следующий раз окно открывается
  // пустым без эффекта, гоняющего лишний рендер.
  const changeOpen = (next: boolean) => {
    if (!next) setName("")
    onOpenChange(next)
  }

  const submit = () => {
    const trimmed = name.trim()
    if (!valid) return
    onSubmit(trimmed)
    changeOpen(false)
  }

  return (
    <Dialog onOpenChange={changeOpen} open={open}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {description ? (
            <DialogDescription>{description}</DialogDescription>
          ) : null}
        </DialogHeader>
        <div className="grid gap-1.5">
          {children}
          <Label htmlFor="nfqws-name-dialog">{label}</Label>
          <Input
            autoFocus
            id="nfqws-name-dialog"
            onChange={(event) => setName(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault()
                submit()
              }
            }}
            placeholder={placeholder}
            value={name}
          />
          {name.trim() && !valid && (
            <p role="alert" className="text-sm text-destructive">
              {t("nfqws.workspace.nameError")}
            </p>
          )}
        </div>
        <DialogFooter>
          <Button onClick={() => changeOpen(false)} variant="outline">
            {t("common.cancel")}
          </Button>
          <Button disabled={!valid} onClick={submit}>
            {confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Подтверждение удаления — вместо window.confirm: тот показывает адрес
 *  роутера вместо названия панели и не говорит, что именно будет удалено. */
function NfqwsConfirmDialog({
  children,
  confirmLabel,
  confirmDisabled,
  description,
  destructive = true,
  onConfirm,
  onOpenChange,
  open,
  title,
}: {
  confirmLabel: string
  confirmDisabled?: boolean
  description: string
  children?: ReactNode
  /** Красная кнопка — только там, где действие правда необратимо. */
  destructive?: boolean
  onConfirm: () => void
  onOpenChange: (open: boolean) => void
  open: boolean
  title: string
}) {
  const { t } = useTranslation()

  return (
    <Dialog onOpenChange={onOpenChange} open={open}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {children}
        <DialogFooter>
          <Button onClick={() => onOpenChange(false)} variant="outline">
            {t("common.cancel")}
          </Button>
          <Button
            onClick={onConfirm}
            disabled={confirmDisabled}
            variant={destructive ? "destructive" : "default"}
          >
            {confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function NfqwsSection({
  action,
  children,
  className,
  description,
  title,
}: {
  action?: ReactNode
  children: ReactNode
  className?: string
  description?: ReactNode
  title: ReactNode
}) {
  return (
    <section className={cn("space-y-4 py-2", className)}>
      {/* На телефоне заголовок и плашки состояния идут друг под другом. Пока
          они стояли в один ряд, плашки были `shrink-0` и забирали почти всю
          ширину — заголовку оставалось столько, что «Служба nfqws2» и
          «Установленная версия: 1.2.4» ломались посреди слова. */}
      <div className="flex min-w-0 flex-col gap-2 sm:flex-row sm:items-start sm:justify-between sm:gap-3">
        <SectionHeading description={description} title={title} />
        {action ? <div className="sm:shrink-0">{action}</div> : null}
      </div>
      {children}
    </section>
  )
}

/**
 * Редкие действия под одной кнопкой: обновление пакета, точки возврата,
 * резервные копии, перечитывание конфигурации.
 *
 * Пояснение стоит у самого пункта, а не только под знаком вопроса у
 * заголовка: решение принимается здесь, и разница между «Сохранить точку
 * возврата» и «Резервные копии» должна читаться в момент выбора. Недоступный
 * пункт говорит причину вместо объяснения, зачем он нужен, — иначе человек
 * читает, что кнопка делает, и не понимает, почему она не нажимается.
 */
function NfqwsMaintenanceMenu({
  items,
}: {
  items: readonly {
    key: string
    icon: typeof ArchiveIcon
    label: string
    hint: string
    disabled?: boolean
    disabledReason?: string
    onSelect: () => void
  }[]
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)

  return (
    <Popover onOpenChange={setOpen} open={open}>
      <PopoverTrigger
        render={
          <Button
            aria-label={t("nfqws.backup.button")}
            title={t("nfqws.maintenanceHint")}
            variant="outline"
          />
        }
      >
        <WrenchIcon />
        {t("nfqws.backup.button")}
        <ChevronDownIcon className="size-3.5 opacity-60" />
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 p-0 py-1">
        <div className="flex flex-col">
          {items.map((item) => {
            const Icon = item.icon
            const reason = item.disabled ? item.disabledReason : undefined
            return (
              <button
                className="flex w-full items-start gap-2.5 px-3 py-2 text-left outline-none hover:bg-accent focus-visible:bg-accent disabled:pointer-events-none disabled:opacity-50"
                disabled={item.disabled}
                key={item.key}
                onClick={() => {
                  setOpen(false)
                  item.onSelect()
                }}
                type="button"
              >
                <Icon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                <span className="min-w-0">
                  <span className="block text-sm font-medium">
                    {item.label}
                  </span>
                  <span className="block text-xs text-muted-foreground">
                    {reason ?? item.hint}
                  </span>
                </span>
              </button>
            )
          })}
        </div>
      </PopoverContent>
    </Popover>
  )
}

/**
 * Что делает каждая кнопка службы — списком «подпись → объяснение».
 *
 * Развёрнуто, потому что разница между «Перезапустить службу» и «Перечитать
 * конфигурацию» — это разница между «соединения оборвутся» и «не оборвутся»,
 * и по одним подписям её не восстановить. Тот же текст висит в `title` на
 * каждой кнопке — для мыши.
 */
function ServiceActionsHelp() {
  const { t } = useTranslation()

  return (
    <dl className="grid gap-2.5">
      <div>
        <dt className="font-medium">{t("nfqws.stop")}</dt>
        <dd className="text-muted-foreground">
          {t("nfqws.serviceHelp.toggle")}
        </dd>
      </div>
      <div>
        <dt className="font-medium">{t("nfqws.restart")}</dt>
        <dd className="text-muted-foreground">
          {t("nfqws.serviceHelp.restart")}
        </dd>
      </div>
      <div>
        <dt className="font-medium">{t("nfqws.refresh")}</dt>
        <dd className="text-muted-foreground">
          {t("nfqws.serviceHelp.refresh")}
        </dd>
      </div>
      <div>
        <dt className="font-medium">{t("nfqws.upgrade")}</dt>
        <dd className="text-muted-foreground">
          {t("nfqws.serviceHelp.upgrade")}
        </dd>
      </div>
      <div>
        <dt className="font-medium">{t("nfqws.backup.button")}</dt>
        <dd className="text-muted-foreground">
          {t("nfqws.serviceHelp.maintenance")}
        </dd>
      </div>
    </dl>
  )
}

const ARGS_COLLAPSE_THRESHOLD = 240

function ArgsField({
  help,
  hint,
  label,
  value,
  variable,
  onChange,
}: {
  /** Что это за аргументы вообще — под знаком вопроса, а не строкой под полем. */
  help?: string
  hint?: string
  label: string
  value: string
  variable?: string
  onChange: (next: string) => void
}) {
  const { t } = useTranslation()
  const [expanded, setExpanded] = useState(false)
  const [copied, setCopied] = useState(false)
  const collapsible = value.length > ARGS_COLLAPSE_THRESHOLD
  const open = expanded || !collapsible
  const argumentCount = value
    .split(/\s+/)
    .filter((token) => token.startsWith("--")).length

  return (
    // Компактная ширина, как у всех полей настроек (решение владельца):
    // пусть страница длиннее, но в едином стиле.
    <div className="grid max-w-[480px] gap-1.5">
      <div className="flex flex-wrap items-center gap-2">
        <Label className="flex flex-wrap items-center gap-2">
          {label}
          {variable ? (
            <span className="font-mono text-[11px] font-normal text-muted-foreground">
              {variable}
            </span>
          ) : null}
          {help ? <HelpHint text={help} /> : null}
        </Label>
        {collapsible ? (
          <>
            {/* Кнопки в размер остальных кнопок панели: здесь стояли 28px —
                единственные во всём интерфейсе. */}
            <Button
              onClick={() => setExpanded((current) => !current)}
              size="sm"
              type="button"
              variant="ghost"
            >
              {expanded ? t("nfqws.hideArgs") : t("nfqws.showArgs")}
              <ChevronDownIcon
                className={cn(
                  "size-3.5 transition-transform",
                  expanded && "rotate-180"
                )}
              />
            </Button>
            <Button
              onClick={() => {
                void copyText(value).then((ok) => {
                  setCopied(ok)
                  window.setTimeout(() => setCopied(false), 1500)
                })
              }}
              size="sm"
              type="button"
              variant="ghost"
            >
              {copied ? t("common.copied") : t("common.copy")}
            </Button>
          </>
        ) : null}
      </div>
      {open ? (
        <CodeEditor
          className="min-h-24"
          onChange={onChange}
          syntax="nfqws"
          value={value}
        />
      ) : (
        <Button
          className="h-auto w-full justify-start px-3 py-2 text-left text-xs font-normal whitespace-normal text-muted-foreground"
          onClick={() => setExpanded(true)}
          type="button"
          variant="outline"
        >
          {t("nfqws.argsSummary", {
            count: argumentCount,
            chars: value.length,
          })}
        </Button>
      )}
      {hint ? <p className="text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  )
}
