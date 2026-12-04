import type { NfqwsConfigForm } from "./nfqws-config"

export const blocks = [
  "NFQWS_ARGS",
  "NFQWS_ARGS_QUIC",
  "NFQWS_ARGS_UDP",
  "NFQWS_ARGS_CUSTOM",
] as const
export type Block = (typeof blocks)[number]
export type Preset = {
  id: string
  name: string
  base: string
  args: Record<Block, string>
}
export const listSources: Record<string, () => Promise<{ default: string }>> = {
  "ipset_amazon.list": () => import("@/data/nfqws/amazon.json"),
  "ipset_cf_full.list": () => import("@/data/nfqws/cf_full.json"),
  "ipset_do.list": () => import("@/data/nfqws/do.json"),
  "ipset_ovh.list": () => import("@/data/nfqws/ovh.json"),
}
export const tokens = (s: string) =>
  s
    .replace(/^\s*#.*$/gm, "")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
export function neededLists(form: NfqwsConfigForm) {
  const words = tokens(blocks.map((k) => form[k]).join("\n"))
  return Object.keys(listSources).filter((name) =>
    words.some((w) => w.endsWith("/lists/" + name))
  )
}
export function mergePorts(values: string[]) {
  const ranges = values
    .flatMap((v) => v.split(","))
    .filter(Boolean)
    .map((v) => {
      const m = /^(\d+)(?:[:-](\d+))?$/.exec(v.trim())
      if (!m) throw Error(v)
      const start = Number(m[1]),
        end = Number(m[2] ?? m[1])
      if (start < 1 || end < start || end > 65535) throw Error(v)
      return [start, end]
    })
    .sort((a, b) => a[0] - b[0])
  const merged: number[][] = []
  for (const [a, b] of ranges) {
    const last = merged.at(-1)
    if (last && a <= last[1] + 1) last[1] = Math.max(b, last[1])
    else merged.push([a, b])
  }
  if (merged.reduce((n, [a, b]) => n + (a === b ? 1 : 2), 0) > 15)
    throw Error("xt_multiport > 15")
  return merged.map(([a, b]) => (a === b ? String(a) : a + ":" + b)).join(",")
}

function profiles(raw: string) {
  const result: { marker: string; args: string[] }[] = []
  for (const word of tokens(raw)) {
    if (/^--new(?:=|$)/.test(word)) {
      result.push({ marker: word, args: [] })
    } else {
      if (!result.length) result.push({ marker: "", args: [] })
      result[result.length - 1].args.push(word)
    }
  }
  return result
}

function appendCustom(existing: string, extra: string) {
  // Preserve local order, names, comments and the boundary after the
  // final matcher. A named profile must never shadow another of that name.
  const current = profiles(existing)
  let result = existing
  for (const item of profiles(extra)) {
    const body = item.args.join(" ")
    if (!body || current.some((p) => p.args.join(" ") === body)) continue
    if (
      item.marker.startsWith("--new=") &&
      current.some((p) => p.marker === item.marker)
    )
      throw Error(item.marker)
    const marker = item.marker || (current.length ? "--new" : "")
    result = [result.trimEnd(), [marker, body].filter(Boolean).join(" ")]
      .filter(Boolean)
      .join("\n")
    current.push(item)
  }
  return result
}

export function compose(
  form: NfqwsConfigForm,
  picks: Partial<Record<Block, Preset>>
) {
  if (!blocks.some((key) => picks[key])) return form
  const next = { ...form }
  for (const key of blocks) {
    const preset = picks[key]
    if (!preset) continue
    next[key] =
      key === "NFQWS_ARGS_CUSTOM"
        ? appendCustom(form[key], preset.args[key])
        : preset.args[key]
  }
  const active = tokens(blocks.map((k) => next[k]).join("\n"))
  const base = tokens(form.NFQWS_BASE_ARGS)
  const additions: string[] = []
  for (const preset of Object.values(picks)) {
    for (const arg of tokens(preset.base)) {
      if (base.includes(arg)) continue
      const alias = /^--blob=(\w+):/.exec(arg)?.[1]
      if (alias) {
        if (!active.some((w) => w.split(/[=,:#]/).includes(alias))) continue
        if (base.some((b) => b.startsWith("--blob=" + alias + ":")))
          throw Error("--blob=" + alias)
      } else if (
        arg === "--writable=/var/run/keen-pbr-nfqws" ||
        arg ===
          "--lua-init=@/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua" ||
        arg === "--ipcache-hostname"
      ) {
        // Fixed package-owned paths only. Never accept arbitrary Lua from an update.
      } else if (arg.startsWith("--fastpath-workaround=")) {
        // Global Keenetic switch, not a dependency of the chosen block.
        // Preserve the local value, including absence on upstream engines.
        continue
      } else if (
        !/^--lua-init=@\/opt\/etc\/nfqws2\/lua\/zapret-(lib|antidpi|auto)\.lua$/.test(
          arg
        )
      )
        throw Error(arg)
      base.push(arg)
      additions.push(arg)
    }
  }
  if (additions.length) {
    const writable = "--writable=/var/run/keen-pbr-nfqws"
    const ordered = base.includes(writable)
      ? [writable, ...base.filter((arg) => arg !== writable)]
      : base
    // The backend recognizes its own reporter by the canonical first
    // token followed by a space and a separate indented reporter line.
    next.NFQWS_BASE_ARGS =
      ordered[0] === writable
        ? writable + " " + ordered.slice(1).join("\n")
        : ordered.join("\n")
  }
  for (const protocol of ["tcp", "udp"] as const) {
    const key = protocol === "tcp" ? "TCP_PORTS" : "UDP_PORTS"
    const filters = active
      .filter((w) => w.startsWith("--filter-" + protocol + "="))
      .map((w) => w.split("=")[1])
    next[key] = mergePorts([form[key], ...filters])
  }
  return next
}

export type Comparison = {
  category: "config" | "list"
  name: string
  current: string
  incoming: string
}
export function listDifference(current: string, incoming: string) {
  const entries = (text: string) =>
    new Map(
      text
        .split(/\r?\n/)
        .map(
          (row) => [row.replace(/#.*/, "").trim().toLowerCase(), row] as const
        )
        .filter(([key]) => key)
    )
  const before = entries(current),
    after = entries(incoming)
  return {
    add: [...after].filter(([k]) => !before.has(k)).map(([, row]) => row),
    local: [...before].filter(([k]) => !after.has(k)).map(([, row]) => row),
  }
}
export function appendEntries(current: string, selected: string[]) {
  if (!selected.length) return current
  return (
    current +
    (current && !current.endsWith("\n") ? "\n" : "") +
    selected.join("\n") +
    "\n"
  )
}
