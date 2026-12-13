import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"
import { ChevronRightIcon } from "lucide-react"
import { nfqwsAction } from "@/api/nfqws"
import { nfqwsBundle } from "@/pages/nfqws-strategy-model"
import { Button } from "@/components/ui/button"
import { parseNfqwsConfig, type NfqwsConfigForm } from "@/lib/nfqws-config"
import {
  appendEntries,
  blocks,
  compose,
  listDifference,
  neededLists,
  type Block,
  type Comparison,
  type Preset,
} from "@/lib/nfqws-studio"

const disclosure =
  "min-w-0 space-y-3 text-sm [&_summary]:cursor-pointer [&_summary]:font-medium [&>p]:text-muted-foreground"

function ToolTitle({ children }: { children: string }) {
  return (
    <summary className="flex min-h-10 list-none items-center gap-2 text-primary hover:underline focus-visible:outline-ring [&::-webkit-details-marker]:hidden [[open]>&>svg]:rotate-90">
      <ChevronRightIcon aria-hidden="true" className="size-4 shrink-0" />
      {children}
    </summary>
  )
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
    unknown: t("nfqws.studio.unknown"),
    failure: t("nfqws.studio.failure"),
    detector_success: t("nfqws.studio.success"),
  }
  return (
    <details className={disclosure}>
      <ToolTitle>{t("nfqws.studio.activity")}</ToolTitle>
      <p>{t("nfqws.studio.activityHint")}</p>
      {!events.length && <p>{t("nfqws.studio.noEvents")}</p>}
      <ol className="divide-y">
        {events.map((e, i) => (
          <li className="py-2 break-all" key={e.time + "-" + i}>
            <time>{new Date(e.time * 1000).toLocaleString()}</time> · {e.pool} ·{" "}
            {e.protocol.toUpperCase()} · {e.server}
            <div>
              <strong>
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
  form,
  source,
  change,
  refresh,
  files,
  version,
  strategies,
  blockLists,
}: {
  form: NfqwsConfigForm
  source: string
  change: (v: NfqwsConfigForm) => void
  refresh: () => void
  files: string[]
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
  const [previous, setPrevious] = useState<NfqwsConfigForm>()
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
  const options: Preset[] = [
    ...(incoming && incoming.current === source
      ? [configPreset("opkg", incoming.incoming)]
      : []),
    ...strategies
      .filter((s) => s.builtin && !s.overridden && nfqwsBundle(s.name))
      .map((s) => configPreset(s.name, s.content)),
    ...(catalog.data
      ? [catalog.data.defaultPreset, ...catalog.data.presets]
      : []),
  ]
  const picks: Partial<Record<Block, Preset>> = {}
  let invalid = false
  for (const key of blocks)
    if (choices[key]) {
      const p = options.find((o) => o.id === choices[key])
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
  const missing = neededLists(candidate).filter((n) => !files.includes(n))
  return (
    <>
      <details
        className={disclosure}
        open={open}
        onToggle={(e) => setOpen(e.currentTarget.open)}
      >
        <ToolTitle>{t("nfqws.studio.builder")}</ToolTitle>
        <p>{t("nfqws.studio.builderHint")}</p>
        {!compatible && <p>{t("nfqws.studio.requires")}</p>}
        {catalog.error && <p role="alert">{String(catalog.error)}</p>}
        <div className="grid min-w-0 gap-3 sm:grid-cols-2">
          {blocks.map((key, i) => (
            <label key={key} className="min-w-0">
              {["TCP", "QUIC", "UDP", "Custom"][i]}
              <select
                className={select}
                disabled={!compatible}
                value={choices[key] ?? ""}
                onChange={(e) =>
                  setChoices({ ...choices, [key]: e.target.value })
                }
              >
                <option value="">{t("nfqws.studio.keep")}</option>
                {options.map((o) => (
                  <option value={o.id} key={o.id}>
                    {o.id === "opkg"
                      ? t("nfqws.studio.incoming")
                      : o.id === "default"
                        ? t("nfqws.studio.stock")
                        : o.name}
                  </option>
                ))}
              </select>
            </label>
          ))}
        </div>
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
        {missing.length > 0 && (
          <p>
            {t("nfqws.studio.missing")} {missing.join(", ")}
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            disabled={!compatible || invalid || !!error || !keys.length}
            onClick={() => {
              setPrevious(form)
              change(candidate)
              setChoices({})
            }}
          >
            {t("nfqws.studio.draft")}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={!previous}
            onClick={() => {
              if (previous) {
                change(previous)
                setPrevious(undefined)
                setChoices({})
              }
            }}
          >
            {t("nfqws.studio.undo")}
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
                    {blocks.map(
                      (block) =>
                        block === key && (
                          <Button
                            type="button"
                            key={block}
                            variant="outline"
                            disabled={
                              !compatible || incoming.current !== source
                            }
                            onClick={() =>
                              setChoices({ ...choices, [block]: "opkg" })
                            }
                          >
                            {choices[block] === "opkg"
                              ? t("nfqws.studio.picked")
                              : t("nfqws.studio.take")}
                          </Button>
                        )
                    )}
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
