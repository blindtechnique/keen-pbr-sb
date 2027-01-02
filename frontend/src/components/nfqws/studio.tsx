import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"
import { nfqwsAction } from "@/api/nfqws"
import {
  nfqwsBundle,
  nfqwsBuiltinTitle,
  primaryEdition,
} from "@/pages/nfqws-strategy-model"
import { Button } from "@/components/ui/button"
import {
  formatNfqwsConfig,
  parseNfqwsConfig,
  type NfqwsConfigForm,
} from "@/lib/nfqws-config"
import {
  appendEntries,
  blockOptions,
  missingAssets,
  unlistedDependencies,
  type FileInventory,
  blocks,
  compose,
  listDifference,
  neededLists,
  strategyFiles,
  type Block,
  type Comparison,
  type Preset,
} from "@/lib/nfqws-studio"

const disclosure =
  "min-w-0 space-y-3 text-sm [&_summary]:cursor-pointer [&_summary]:font-medium [&>p]:text-muted-foreground"

function ToolTitle({ children }: { children: string }) {
  return <summary>{children}</summary>
}
const select =
  "w-full min-w-0 rounded-md border bg-background px-2 py-2 text-sm"
const pre =
  "max-h-48 overflow-auto rounded bg-muted p-2 text-xs break-all whitespace-pre-wrap"
export type Release = {
  version: string
  sha256: string
  prerelease: boolean
  filename: string
}
export function Versions({
  current,
  blocked,
  choose,
}: {
  current?: string
  blocked: boolean
  choose: (r: Release) => void
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [choice, setChoice] = useState("")
  const q = useQuery({
    queryKey: ["nfqws", "release-choices"],
    queryFn: () =>
      nfqwsAction<{ versions: Release[] }>({ action: "list_versions" }),
    enabled: open,
    staleTime: 3600000,
    retry: false,
  })
  const versions = q.data?.versions ?? []
  const selected =
    versions.find((r) => r.sha256 === choice) ??
    (!choice ? versions.find((r) => !r.prerelease) : undefined)
  return (
    <details
      className={disclosure}
      onToggle={(e) => setOpen(e.currentTarget.open)}
    >
      <ToolTitle>{t("nfqws.studio.versions")}</ToolTitle>
      <p>{t("nfqws.studio.versionHint")}</p>
      {q.error && <p role="alert">{String(q.error)}</p>}
      <select
        className={select}
        aria-label={t("nfqws.studio.versions")}
        value={selected?.sha256 ?? ""}
        onChange={(e) => setChoice(e.target.value)}
      >
        <option value="">—</option>
        {versions.map((r) => (
          <option key={r.sha256} value={r.sha256}>
            {r.filename}
            {r.prerelease ? " · " + t("nfqws.studio.preview") : ""}
          </option>
        ))}
      </select>
      <div className="flex flex-wrap gap-2">
        <Button
          variant="outline"
          disabled={q.isFetching}
          onClick={() => void q.refetch()}
        >
          {t("nfqws.studio.reload")}
        </Button>
        <Button
          disabled={
            blocked ||
            !selected ||
            selected.version === current?.replace(/^v/, "")
          }
          onClick={() => selected && choose(selected)}
        >
          {t("nfqws.studio.selectVersion")}
        </Button>
      </div>
    </details>
  )
}

export type Activity = {
  time: number
  pool: string
  server: string
  protocol: string
  slot: number
  next: number
  bytes: number
  reason: string
}
export function ActivityPanel({ events = [] }: { events?: Activity[] }) {
  const { t } = useTranslation()
  const labels: Record<string, string> = {
    attempt: t("nfqws.studio.attempt"),
    growth: t("nfqws.studio.growth"),
    small_replies: t("nfqws.studio.small"),
    slow_start: t("nfqws.studio.video.slowStart"),
    unknown: t("nfqws.studio.unknown"),
    failure: t("nfqws.studio.failure"),
    detector_success: t("nfqws.studio.success"),
    tls_timeout: t("nfqws.studio.cdnTls"),
    tls_retry: t("nfqws.studio.cdnTlsRetry"),
    retry_series: t("nfqws.studio.retrySeries"),
    resume_late: t("nfqws.studio.resumeLate"),
    resume_delayed: t("nfqws.studio.resumeDelayed"),
    resume_same: t("nfqws.studio.resumeSame"),
    resume_restored: t("nfqws.studio.resumeRestored"),
    resume_failed: t("nfqws.studio.resumeFailed"),
    resume_retry: t("nfqws.studio.resumeRetry"),
    upload_wait: t("nfqws.studio.uploadWait"),
    priority_applied: t("nfqws.studio.priorityApplied"),
    priority_requested: t("nfqws.studio.priorityApplied"),
    priority_idle: t("nfqws.studio.priorityIdle"),
    priority_unmarked: t("nfqws.studio.priorityUnmarked"),
    priority_classified: t("nfqws.studio.priorityClassified"),
    priority_cpu_request: t("nfqws.studio.priorityCpuRequest"),
    priority_cpu_failed: t("nfqws.studio.priorityCpuFailed"),
    priority_rule_active: t("nfqws.studio.priorityRuleActive"),
    priority_partial: t("nfqws.studio.priorityPartial"),
    priority_unknown: t("nfqws.studio.priorityUnknown"),
    priority_unavailable: t("nfqws.studio.priorityUnavailable"),
    upload_queued: t("nfqws.studio.uploadQueued"),
    fill_queued: t("nfqws.studio.fillQueued"),
    fill_recovered: t("nfqws.studio.fillRecovered"),
    fill_retry: t("nfqws.studio.fillRetry"),
    resume_return: t("nfqws.studio.resumeReturn"),
    late_growth: t("nfqws.studio.video.lateGrowth"),
    late_series: t("nfqws.studio.lateSeries"),
    buffered: t("nfqws.studio.video.buffered"),
    tls_answered: t("nfqws.studio.tlsAnswered"),
    tls_closed: t("nfqws.studio.tlsClosed"),
    tls_cooldown: t("nfqws.studio.tlsCooldown"),
    tls_decided: t("nfqws.studio.tlsDecided"),
    tls_held: t("nfqws.studio.tlsHeld"),
    tls_late: t("nfqws.studio.tlsLate"),
    tls_newer: t("nfqws.studio.tlsNewer"),
    tls_not_initial: t("nfqws.studio.tlsNotInitial"),
    tls_pause: t("nfqws.studio.tlsPause"),
    tls_send_failed: t("nfqws.studio.tlsSendFailed"),
    tls_unavailable: t("nfqws.studio.tlsUnavailable"),
    auto_recovered: t("nfqws.studio.autoRecovered"),
    auto_recheck: t("nfqws.studio.autoRecheck"),
    auto_pause: t("nfqws.studio.autoPause"),
  }
  return (
    <details className={disclosure}>
      <ToolTitle>{t("nfqws.studio.activity")}</ToolTitle>
      <p>{t("nfqws.studio.activityHint")}</p>
      {!events.length && <p>{t("nfqws.studio.noEvents")}</p>}
      <ol className="divide-y">
        {events.map((e, i) => (
          <li className="py-2 [overflow-wrap:anywhere]" key={e.time + "-" + i}>
            <time>{new Date(e.time * 1000).toLocaleString()}</time> · {e.pool} ·{" "}
            {e.protocol.toUpperCase()} · {e.server}
            <div>
              <strong
                className={
                  e.reason === "auto_recovered" ? "text-success" : undefined
                }
              >
                {e.slot !== e.next && !["auto_pause", "fill_retry", "resume_retry", "resume_return"].includes(e.reason)
                  ? t("nfqws.studio.autoSwitched") + " "
                  : ""}
                #{e.slot}
                {e.slot !== e.next ? " → #" + e.next : ""}
              </strong>{" "}
              · {labels[e.reason] ?? e.reason}
              {e.bytes > 0 ? " · " + e.bytes.toLocaleString() + " B" : ""}
            </div>
          </li>
        ))}
      </ol>
    </details>
  )
}

function ListMerge({ item, done }: { item: Comparison; done: () => void }) {
  const { t } = useTranslation()
  const diff = listDifference(item.current, item.incoming)
  const [chosen, setChosen] = useState<string[]>([])
  const [limit, setLimit] = useState(100)
  const available = new Set(diff.add)
  const selected = chosen.filter((line) => available.has(line))
  const checked = new Set(selected)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState("")
  const save = async () => {
    setPending(true)
    try {
      await nfqwsAction({
        action: "save_file",
        category: "list",
        name: item.name,
        expected: item.current,
        content: appendEntries(item.current, selected),
      })
      setChosen([])
      setError("")
      done()
    } catch (e) {
      setError(String(e))
    } finally {
      setPending(false)
    }
  }
  return (
    <details className={disclosure}>
      <summary>
        {item.name} · +{diff.add.length}
      </summary>
      <p>{t("nfqws.studio.localOnly")}</p>
      <pre className={pre}>{diff.local.join("\n") || "—"}</pre>
      <Button
        type="button"
        variant="outline"
        disabled={pending}
        onClick={() => setChosen(selected.length ? [] : diff.add)}
      >
        {chosen.length ? t("nfqws.studio.clear") : t("nfqws.studio.all")}
      </Button>
      <div className="max-h-64 overflow-auto">
        {diff.add.slice(0, limit).map((row) => (
          <label key={row} className="flex items-start gap-2 py-1 break-all">
            <input
              type="checkbox"
              disabled={pending}
              checked={checked.has(row)}
              onChange={(e) =>
                setChosen(
                  e.target.checked
                    ? [...selected, row]
                    : selected.filter((x) => x !== row)
                )
              }
            />
            {row}
          </label>
        ))}
        {limit < diff.add.length && (
          <Button
            type="button"
            variant="outline"
            onClick={() => setLimit(limit + 100)}
          >
            {t("nfqws.studio.more")}
          </Button>
        )}
      </div>
      <Button
        type="button"
        disabled={pending || !selected.length}
        onClick={() => void save()}
      >
        {t("nfqws.studio.append")} ({selected.length})
      </Button>
      {error && <p role="alert">{error}</p>}
    </details>
  )
}
function configPreset(name: string, source: string): Preset {
  const form = parseNfqwsConfig(source)
  return { id: name, name, base: form.NFQWS_BASE_ARGS, args: form }
}

export function Studio({
  source,
  name,
  busy = false,
  onSubmit,
  onCancel,
  displayName,
  refresh,
  inventory,
  version,
  strategies,
  blockLists,
}: {
  source: string
  name?: string
  busy?: boolean
  onSubmit: (content: string, action: "save" | "copy" | "apply") => void
  onCancel: () => void
  displayName?: (name: string) => string
  refresh: () => void
  inventory: FileInventory
  version: string
  strategies: {
    name: string
    content: string
    builtin: boolean
    overridden: boolean
  }[]
  blockLists: boolean
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(true)
  const [compare, setCompare] = useState(false)
  const [choices, setChoices] = useState<Partial<Record<Block, string>>>({})
  const form = parseNfqwsConfig(source)
  const catalog = useQuery({
    queryKey: ["nfqws", "catalog"],
    queryFn: async () => (await import("@/data/nfqws/catalog.json")).default,
    enabled: open,
    staleTime: Infinity,
  })
  const diff = useQuery({
    queryKey: ["nfqws", "compare-defaults"],
    queryFn: () =>
      nfqwsAction<{ changes: Comparison[] }>({ action: "compare_defaults" }),
    enabled: compare,
    retry: false,
  })
  const changes = diff.data?.changes ?? []
  const incoming = changes.find((i) => i.category === "config")
  const currentFields = incoming && parseNfqwsConfig(incoming.current)
  const updateFields = incoming && parseNfqwsConfig(incoming.incoming)
  const compatible =
    /^v?(?:1\.(?:5\.(?:[1-9]\d*)|[6-9]\d*\.|\d{2,}\.)|[2-9]\d*\.)/.test(version)
  const [expanded, setExpanded] = useState(false)
  const edition = primaryEdition(strategies)
  const options: Preset[] = [
    ...(incoming && incoming.current === source
      ? [configPreset("opkg", incoming.incoming)]
      : []),
    ...strategies
      .filter((s) => {
        const bundle = nfqwsBundle(s.name)
        return (
          s.builtin &&
          !s.overridden &&
          bundle &&
          (!edition || edition === bundle.edition)
        )
      })
      .map((s) => configPreset(s.name, s.content)),
    ...(catalog.data
      ? [catalog.data.defaultPreset, ...catalog.data.presets]
      : []),
  ]
  const rows = new Map(
    blocks.map(
      (key) =>
        [
          key,
          blockOptions(options, key, inventory, choices[key], expanded),
        ] as const
    )
  )
  const hasGroups =
    expanded ||
    [...rows.values()].some((list) => list.some((row) => row.alternatives))
  const picks: Partial<Record<Block, Preset>> = {}
  let invalid = false
  for (const key of blocks)
    if (choices[key]) {
      const p = rows.get(key)?.find((o) => o.preset.id === choices[key])?.preset
      if (p) picks[key] = p
      else invalid = true
    }
  let candidate = form,
    error = ""
  try {
    candidate = compose(form, picks)
  } catch (e) {
    error = String(e)
  }
  const keys = (Object.keys(candidate) as (keyof NfqwsConfigForm)[]).filter(
    (k) => form[k] !== candidate[k]
  )
  const missing = neededLists(candidate).filter(
    (n) => !inventory.available.has("lists/" + n)
  )
  const dependencies = strategyFiles(candidate)
  const requirements = missingAssets(dependencies, inventory)
  const externalLists = unlistedDependencies(dependencies, inventory)
  const disabled = busy || !compatible || invalid || !!error || !keys.length
  const content = formatNfqwsConfig(source, candidate)
  return (
    <>
      <details
        className={disclosure}
        open={open}
        onToggle={(e) => setOpen(e.currentTarget.open)}
      >
        <ToolTitle>
          {t("nfqws.studio.builder") + (name ? " · " + name : "")}
        </ToolTitle>
        <p>{t("nfqws.studio.builderHint")}</p>
        {!compatible && <p>{t("nfqws.studio.requires")}</p>}
        {catalog.error && <p role="alert">{String(catalog.error)}</p>}
        <div className="grid min-w-0 gap-3 sm:grid-cols-2">
          {blocks.map((key, i) => (
            <label key={key} className="min-w-0">
              {["TCP", "QUIC", "UDP", "Custom"][i]}
              <select
                className={select}
                disabled={!compatible || busy}
                value={choices[key] ?? ""}
                onChange={(e) =>
                  setChoices({ ...choices, [key]: e.target.value })
                }
              >
                <option value="">{t("nfqws.studio.keep")}</option>
                {rows
                  .get(key)
                  ?.map(({ preset: o, missing: absent, alternatives }) => (
                    <option value={o.id} key={o.id} disabled={!!absent.length}>
                      {o.id === "opkg"
                        ? t("nfqws.studio.incoming")
                        : o.id === "default"
                          ? t("nfqws.studio.stockCatalog")
                          : displayName &&
                              strategies.some((s) => s.name === o.id)
                            ? displayName(o.name)
                            : nfqwsBuiltinTitle(o.name)}
                      {alternatives ? " (+" + alternatives + ")" : ""}
                      {absent.length
                        ? " — " +
                          t("nfqws.studio.needsFiles", {
                            files: absent
                              .map((path) => path.split("/").pop())
                              .join(", "),
                          })
                        : ""}
                    </option>
                  ))}
              </select>
            </label>
          ))}
        </div>
        {hasGroups && (
          <button
            type="button"
            className="text-primary hover:underline"
            onClick={() => setExpanded(!expanded)}
          >
            {expanded
              ? t("nfqws.studio.groupAliases")
              : t("nfqws.studio.showAliases")}
          </button>
        )}
        {!inventory.blobsKnown && <p>{t("nfqws.studio.blobsUnknown")}</p>}
        {!!requirements.length && (
          <div role="alert" className="[overflow-wrap:anywhere]">
            <p>
              {t("nfqws.studio.needsFiles", { files: requirements.join(", ") })}
            </p>
            <button
              type="button"
              className="text-primary hover:underline"
              onClick={() => refresh()}
            >
              {t("nfqws.studio.refreshFiles")}
            </button>
          </div>
        )}
        {invalid && <p role="alert">{t("nfqws.studio.stale")}</p>}
        {error && (
          <p role="alert">
            {t("nfqws.studio.conflict")} {error}
          </p>
        )}
        {keys.map((key) => (
          <details key={key}>
            <summary>{key}</summary>
            <pre className={pre}>{String(form[key])}</pre>
            <pre className={pre}>{String(candidate[key])}</pre>
          </details>
        ))}
        {externalLists.length > 0 && (
          <p role="status" className="text-sm [overflow-wrap:anywhere]">
            {t("nfqws.studio.unlisted", { files: externalLists.join(", ") })}
          </p>
        )}
        {missing.length > 0 && (
          <p>
            {t("nfqws.studio.missing")} {missing.join(", ")}
          </p>
        )}
        {keys.length > 0 && !error && !invalid && (
          <details>
            <summary>{t("nfqws.studio.configPreview")}</summary>
            {dependencies.length > 0 && (
              <div className="space-y-1 text-xs [overflow-wrap:anywhere]">
                <p>{t("nfqws.studio.dependencies")}</p>
                {dependencies.map((path) => (
                  <p key={path}>
                    {path} —{" "}
                    {inventory.available.has(path)
                      ? t("nfqws.studio.found")
                      : requirements.includes(path)
                        ? t("nfqws.studio.missingFile")
                        : missing.includes(path.slice(6)) &&
                            path.startsWith("lists/")
                          ? t("nfqws.studio.addOnApply")
                          : t("nfqws.studio.checkOnApply")}
                  </p>
                ))}
              </div>
            )}
            <pre className={pre}>{content}</pre>
          </details>
        )}
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            className="max-sm:w-full"
            disabled={disabled}
            onClick={() => onSubmit(content, "save")}
          >
            {name ? t("nfqws.saveStrategy") : t("nfqws.studio.saveAs")}
          </Button>
          {name && (
            <Button
              type="button"
              variant="outline"
              disabled={disabled}
              onClick={() => onSubmit(content, "copy")}
            >
              {t("nfqws.workspace.copy")}
            </Button>
          )}
          <Button
            type="button"
            variant="outline"
            className="max-sm:w-full"
            disabled={disabled || !!requirements.length}
            onClick={() => onSubmit(content, "apply")}
          >
            {t("nfqws.saveAndRestart")}
          </Button>
          <Button
            type="button"
            variant="ghost"
            disabled={busy}
            onClick={onCancel}
          >
            {t("common.cancel")}
          </Button>
        </div>
      </details>
      <details
        className={disclosure}
        onToggle={(e) => setCompare(e.currentTarget.open)}
      >
        <ToolTitle>{t("nfqws.studio.compare")}</ToolTitle>
        <p>{t("nfqws.studio.compareHint")}</p>
        <Button
          type="button"
          variant="outline"
          disabled={diff.isFetching}
          onClick={() => void diff.refetch()}
        >
          {t("nfqws.studio.reload")}
        </Button>
        {diff.error && <p role="alert">{String(diff.error)}</p>}
        {diff.isSuccess && !changes.length && (
          <p>{t("nfqws.studio.noChanges")}</p>
        )}
        {incoming && (
          <details>
            <summary>nfqws2.conf</summary>
            <p>
              {incoming.current === source
                ? t("nfqws.studio.compareConfig")
                : t("nfqws.studio.stale")}
            </p>
            {currentFields &&
              updateFields &&
              (Object.keys(currentFields) as (keyof NfqwsConfigForm)[])
                .filter((key) => currentFields[key] !== updateFields[key])
                .map((key) => (
                  <details className={disclosure} key={key}>
                    <summary>{key}</summary>
                    <div className="grid min-w-0 gap-2 lg:grid-cols-2">
                      <div className="min-w-0">
                        {t("nfqws.studio.localFile")}
                        <pre className={pre}>{String(currentFields[key])}</pre>
                      </div>
                      <div className="min-w-0">
                        {t("nfqws.studio.incoming")}
                        <pre className={pre}>{String(updateFields[key])}</pre>
                      </div>
                    </div>
                    {blocks.map((block) => {
                      if (block !== key) return null
                      const offered = rows
                        .get(block)
                        ?.find((row) => row.preset.id === "opkg")
                      if (!offered) return null
                      return (
                        <div key={block}>
                          {!!offered.missing.length && (
                            <p className="text-sm [overflow-wrap:anywhere]">
                              {t("nfqws.studio.needsFiles", {
                                files: offered.missing.join(", "),
                              })}
                            </p>
                          )}
                          <Button
                            type="button"
                            variant="outline"
                            disabled={
                              !compatible ||
                              busy ||
                              incoming.current !== source ||
                              !!offered.missing.length
                            }
                            onClick={() =>
                              setChoices({ ...choices, [block]: "opkg" })
                            }
                          >
                            {choices[block] === "opkg"
                              ? t("nfqws.studio.picked")
                              : t("nfqws.studio.take")}
                          </Button>
                        </div>
                      )
                    })}
                  </details>
                ))}
            <details>
              <summary>{t("nfqws.studio.fullFiles")}</summary>
              <div className="grid min-w-0 gap-2 lg:grid-cols-2">
                <pre className={pre}>{incoming.current}</pre>
                <pre className={pre}>{incoming.incoming}</pre>
              </div>
            </details>
          </details>
        )}
        {blockLists ? (
          <p>{t("nfqws.studio.stale")}</p>
        ) : (
          changes
            .filter((i) => i.category === "list")
            .map((item) => (
              <ListMerge
                key={item.name}
                item={item}
                done={() => {
                  refresh()
                  void diff.refetch()
                }}
              />
            ))
        )}
      </details>
    </>
  )
}
