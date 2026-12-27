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
    .replace(/(^|[ \t])#.*$/gm, "")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
export function neededLists(form: NfqwsConfigForm) {
  const words = tokens(blocks.map((k) => form[k]).join("\n"))
  return Object.keys(listSources).filter((name) =>
    words.some((w) => w.endsWith("/lists/" + name))
  )
}
// File names returned by /api/nfqws are relative to /opt/etc/nfqws2.
// Only Lua uses a transparent .gz fallback; blobs must match exactly.
export function fileInventory(files: readonly string[], blobsKnown = true) {
  const available = new Set(files)
  for (const file of files)
    if (file.startsWith("lua/") && file.endsWith(".lua.gz"))
      available.add(file.slice(0, -3))
  return { available, blobsKnown }
}

export type FileInventory = ReturnType<typeof fileInventory>

export function missingAssets(
  paths: readonly string[],
  inventory: FileInventory
) {
  return paths.filter(
    (path) =>
      (path.startsWith("lua/") ||
        (inventory.blobsKnown && path.startsWith("blobs/"))) &&
      !inventory.available.has(path)
  )
}

// A list missing from the editable inventory may be supplied by the
// installed package. Surface it before save, without blocking a valid import.
export function unlistedDependencies(paths: readonly string[], inventory: FileInventory) {
  return paths.filter((path) =>
    path.startsWith("lists/") && !inventory.available.has(path) &&
    !Object.hasOwn(listSources, path.slice(6))
  )
}

// Only literal file references under the standard directories. Dynamic
// expressions and package-owned assets are validated by the service.
function referencedFiles(words: string[]) {
  const paths = new Set<string>()
  for (const word of words) {
    for (const [, path] of word.matchAll(
      /[=:](?:\+\d+)?@?\/opt\/etc\/nfqws2\/((?:lists|lua|blobs)\/[\w.-]+)(?=:|$)/g
    ))
      if (path) paths.add(path)
  }
  return [...paths]
}

export function strategyFiles(form: NfqwsConfigForm) {
  return referencedFiles(
    tokens(
      [
        form.NFQWS_BASE_ARGS,
        ...blocks.map((key) => form[key]),
        form.NFQWS_ARGS_IPSET,
      ].join("\n")
    )
  )
}

const luaRoot = "--lua-init=@/opt/etc/nfqws2/lua/"
const quicUpgrade = luaRoot + "quic-upgrade.lua"
const writable = "--writable=/var/run/keen-pbr-nfqws"
const reporter =
  "--lua-init=@/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua"
const blobAlias = /^--blob=(\w+):/

// Resolve each block against its own declarations, not against the global
// set of aliases from other selected presets or from the original profile.
function blockDependencies(preset: Preset, key: Block) {
  const active = profiles(preset.args[key]).flatMap(({ args }) =>
    args.includes("--skip") ? [] : args
  )
  if (!active.length) return { active, base: [] }
  const blobs = new Set<string>()
  const actions = new Set<string>()
  for (const word of active) {
    const action = /^--lua-desync=([^:]+)/.exec(word)?.[1]
    if (!action) continue
    actions.add(action)
    for (const [, value] of word.matchAll(
      /:(?:blob|seqovl_pattern|pattern|seqovl)=([^:]+)/g
    )) {
      for (const alias of value.match(/\w+/g) ?? []) blobs.add(alias)
    }
  }
  const base = tokens(preset.base)
    .map((arg) =>
      arg.startsWith(luaRoot) && arg.endsWith(".lua.gz")
        ? arg.slice(0, -3)
        : arg
    )
    .filter((option) => {
      const alias = blobAlias.exec(option)?.[1]
      if (alias) return blobs.has(alias)
      if (option === quicUpgrade) return actions.has("quic_upgrade")
      if (option === luaRoot + "zapret-auto.lua")
        return actions.has("circular") || actions.has("per_instance_condition")
      return !option.startsWith("--fastpath-workaround=")
    })
  // Some older exports omit the declaration. Keep the logical Lua path
  // even when the file on the device is compressed.
  if (actions.has("quic_upgrade") && !base.includes(quicUpgrade))
    base.push(quicUpgrade)
  return { active, base }
}

// Compare the executable block *and its own dependencies*. Identical text
// may refer to a different file in a different preset. Do not equate profiles
// merely because they share a title, number, or current availability.
export function blockOptions(
  presets: Preset[],
  key: Block,
  inventory: FileInventory,
  selected?: string,
  expanded = false
) {
  type Choice = { preset: Preset; missing: string[]; alternatives: number }
  const groups = new Map<string, Choice>()
  for (const preset of presets) {
    const { active, base } = blockDependencies(preset, key)
    if (!active.length) continue
    const signature =
      expanded || preset.id === "opkg"
        ? preset.id
        : // Blob bindings are global and unordered. Preserve Lua load order
          // and the exact sequence of actions when comparing variants.
          JSON.stringify([
            tokens(preset.args[key]),
            base.filter((option) => !blobAlias.test(option)),
            base.filter((option) => blobAlias.test(option)).sort(),
          ])
    const previous = groups.get(signature)
    if (previous) {
      previous.alternatives++
      if (preset.id === selected) previous.preset = preset
    } else {
      groups.set(signature, {
        preset,
        alternatives: 0,
        missing: missingAssets(
          referencedFiles([...base, ...active]),
          inventory
        ),
      })
    }
  }
  return [...groups.values()]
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
  for (const key of blocks) {
    const preset = picks[key]
    if (!preset) continue
    for (const arg of blockDependencies(preset, key).base) {
      if (
        base.includes(arg) ||
        (arg.startsWith(luaRoot) && base.includes(arg + ".gz"))
      )
        continue
      const alias = blobAlias.exec(arg)?.[1]
      if (alias) {
        if (base.some((b) => b.startsWith("--blob=" + alias + ":")))
          throw Error("--blob=" + alias)
      } else if (
        arg === "--ipcache-hostname" ||
        arg === "--ipcache-hostname=1" ||
        arg === "--ipcache-lifetime=86400"
      ) {
        // alt5 carries cache settings; do not override the local policy.
        const flag = arg.split("=")[0]
        if (base.some((b) => b === flag || b.startsWith(flag + "="))) continue
      } else if (
        arg !== writable &&
        arg !== reporter &&
        arg !== quicUpgrade &&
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
    // Keep the original declarations and comments intact. The backend
    // recognizes its reporter by the first token followed by a space.
    const extra = additions.filter((arg) => arg !== writable)
    const body = [form.NFQWS_BASE_ARGS.trimEnd(), ...extra]
      .filter(Boolean)
      .join("\n")
    next.NFQWS_BASE_ARGS = additions.includes(writable)
      ? writable + " " + body
      : body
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
