/**
 * A display-only view of the shell-style nfqws strategy file.
 *
 * This parser deliberately accepts a small, auditable subset of shell syntax.
 * It never evaluates input, and an unsupported construct degrades the summary
 * instead of guessing what the shell would do.
 */

export type NfqwsParseStatus = "complete" | "partial" | "incomplete"

export interface NfqwsRotation {
  readonly slots: number
  readonly fails?: number
  readonly timeSec?: number
  readonly retrans?: number
  readonly inseq?: number
  readonly stateKey?: string
}

export interface NfqwsPool {
  readonly id: string
  readonly name?: string
  readonly varName: string
  readonly transport: "tcp" | "udp" | "unknown"
  readonly tcpPorts?: string
  readonly udpPorts?: string
  readonly protocols: readonly string[]
  readonly domains: readonly string[]
  readonly rotation?: NfqwsRotation
  readonly techniques: readonly string[]
  /** The one shipped filter-only pool that is intentionally shown. */
  readonly filterOnly: boolean
}

export interface NfqwsStrategySummary {
  readonly pools: readonly NfqwsPool[]
  readonly blobCount: number
  readonly parseable: boolean
  readonly status: NfqwsParseStatus
}

const CANONICAL_VARS = new Set([
  "NFQWS_BASE_ARGS",
  "NFQWS_ARGS",
  "NFQWS_ARGS_QUIC",
  "NFQWS_ARGS_UDP",
  "NFQWS_ARGS_CUSTOM",
  "NFQWS_ARGS_IPSET",
])

const POOL_VARS = [
  "NFQWS_ARGS",
  "NFQWS_ARGS_QUIC",
  "NFQWS_ARGS_UDP",
  "NFQWS_ARGS_CUSTOM",
] as const

interface AssignmentScan {
  readonly values: ReadonlyMap<string, string>
  readonly unsupported: boolean
}

interface ParsedValue {
  readonly value: string
  readonly next: number
  readonly safe: boolean
}

function isHorizontalSpace(char: string | undefined): boolean {
  return char === " " || char === "\t"
}

function afterPhysicalLine(source: string, index: number): number {
  const newline = source.indexOf("\n", index)
  return newline === -1 ? source.length : newline + 1
}

function appendExpansion(
  source: string,
  index: number,
  environment: ReadonlyMap<string, string>
): { value: string; next: number; safe: boolean } {
  const first = source[index + 1]
  if (first && /[A-Za-z_]/.test(first)) {
    let end = index + 2
    while (end < source.length && /[A-Za-z0-9_]/.test(source[end] ?? "")) {
      end += 1
    }
    const name = source.slice(index + 1, end)
    const value = environment.get(name)
    return { value: value ?? "", next: end, safe: value !== undefined }
  }

  // Shell special parameters and all braced/arithmetic/command expansions are
  // outside the supported grammar. A plain dollar before punctuation is just
  // a literal dollar and is safe to display.
  if (
    first &&
    (/[0-9?#!@$*({"']/.test(first) || first === "-" || first === "[")
  ) {
    return { value: "", next: index + 2, safe: false }
  }
  return { value: "$", next: index + 1, safe: true }
}

function parseAssignmentValue(
  source: string,
  start: number,
  environment: ReadonlyMap<string, string>
): ParsedValue {
  let index = start
  let quote: "single" | "double" | undefined
  let value = ""
  let safe = true

  while (index < source.length) {
    const char = source[index]

    if (quote === "single") {
      if (char === "'") {
        quote = undefined
      } else {
        value += char
      }
      index += 1
      continue
    }

    if (quote === "double") {
      if (char === '"') {
        quote = undefined
        index += 1
        continue
      }
      if (char === "`") {
        safe = false
        index += 1
        continue
      }
      if (char === "$") {
        if (source[index + 1] === "'" || source[index + 1] === '"') {
          value += "$"
          index += 1
          continue
        }
        const expansion = appendExpansion(source, index, environment)
        value += expansion.value
        safe &&= expansion.safe
        index = expansion.next
        continue
      }
      if (char === "\\") {
        const escaped = source[index + 1]
        if (escaped === undefined) {
          safe = false
          index += 1
          continue
        }
        if (escaped === "\n") {
          index += 2
          continue
        }
        if (escaped === "\r" && source[index + 2] === "\n") {
          index += 3
          continue
        }
        if (
          escaped === '"' ||
          escaped === "\\" ||
          escaped === "$" ||
          escaped === "`"
        ) {
          value += escaped
        } else {
          // In double quotes, shell preserves a backslash before other bytes.
          value += `\\${escaped}`
        }
        index += 2
        continue
      }
      value += char
      index += 1
      continue
    }

    if (char === "\n" || (char === "\r" && source[index + 1] === "\n")) {
      return {
        value,
        next: index + (char === "\r" ? 2 : 1),
        safe,
      }
    }
    if (char === "'" || char === '"') {
      quote = char === "'" ? "single" : "double"
      index += 1
      continue
    }
    if (char === "`") {
      safe = false
      index += 1
      continue
    }
    if (char === "$") {
      const expansion = appendExpansion(source, index, environment)
      value += expansion.value
      safe &&= expansion.safe
      index = expansion.next
      continue
    }
    if (char === "\\") {
      const escaped = source[index + 1]
      if (escaped === undefined) {
        safe = false
        index += 1
        continue
      }
      if (escaped === "\n") {
        index += 2
        continue
      }
      if (escaped === "\r" && source[index + 2] === "\n") {
        index += 3
        continue
      }
      value += escaped
      index += 2
      continue
    }
    if (isHorizontalSpace(char)) {
      let tail = index
      while (isHorizontalSpace(source[tail])) tail += 1
      const tailChar = source[tail]
      if (
        tailChar === "#" ||
        tailChar === "\n" ||
        tailChar === "\r" ||
        tailChar === undefined
      ) {
        return {
          value,
          next: afterPhysicalLine(source, tail),
          safe,
        }
      }
      safe = false
      index = afterPhysicalLine(source, tail)
      return { value, next: index, safe }
    }
    if (/[;&|<>()]/.test(char)) {
      safe = false
    }
    if (char === "~") safe = false
    value += char
    index += 1
  }

  if (quote !== undefined) safe = false
  return { value, next: source.length, safe }
}

function scanShellAssignments(source: string): AssignmentScan {
  const environment = new Map<string, string>()
  const canonical = new Map<string, string>()
  let unsupported = false
  let index = 0

  while (index < source.length) {
    while (isHorizontalSpace(source[index])) index += 1
    const char = source[index]
    if (char === "\n") {
      index += 1
      continue
    }
    if (char === "\r" && source[index + 1] === "\n") {
      index += 2
      continue
    }
    if (char === "#") {
      index = afterPhysicalLine(source, index)
      continue
    }

    const nameMatch = /^[A-Za-z_][A-Za-z0-9_]*/.exec(source.slice(index))
    if (!nameMatch) {
      unsupported = true
      index = afterPhysicalLine(source, index)
      continue
    }
    const name = nameMatch[0]
    let cursor = index + name.length
    if (source[cursor] !== "=") {
      unsupported = true
      index = afterPhysicalLine(source, cursor)
      continue
    }
    cursor += 1

    const parsed = parseAssignmentValue(source, cursor, environment)
    index = parsed.next
    if (!parsed.safe) {
      unsupported = true
      environment.delete(name)
      canonical.delete(name)
      continue
    }

    environment.set(name, parsed.value)
    if (CANONICAL_VARS.has(name)) canonical.set(name, parsed.value)
  }

  return { values: canonical, unsupported }
}

/** Returns only safe assignments from the canonical nfqws strategy variables. */
export function parseShellAssignments(
  source: string
): ReadonlyMap<string, string> {
  return scanShellAssignments(source).values
}

interface Tokenization {
  readonly tokens: readonly string[]
  readonly complete: boolean
}

function tokenizeArgs(value: string): Tokenization {
  const tokens: string[] = []
  let token = ""
  let quote: "single" | "double" | undefined
  let index = 0

  const push = () => {
    if (token.length > 0) tokens.push(token)
    token = ""
  }

  while (index < value.length) {
    const char = value[index]
    if (quote) {
      if (
        (quote === "single" && char === "'") ||
        (quote === "double" && char === '"')
      ) {
        quote = undefined
        index += 1
        continue
      }
      if (char === "\\" && quote === "double") {
        const escaped = value[index + 1]
        if (escaped === undefined) return { tokens, complete: false }
        token += escaped
        index += 2
        continue
      }
      token += char
      index += 1
      continue
    }
    if (/\s/.test(char)) {
      push()
      index += 1
      continue
    }
    if (char === "'" || char === '"') {
      quote = char === "'" ? "single" : "double"
      index += 1
      continue
    }
    if (char === "\\") {
      const escaped = value[index + 1]
      if (escaped === undefined) return { tokens, complete: false }
      token += escaped
      index += 2
      continue
    }
    token += char
    index += 1
  }
  if (quote) return { tokens, complete: false }
  push()
  return { tokens, complete: true }
}

function extractOptionValue(
  tokens: readonly string[],
  option: string
): string | undefined {
  const prefix = `--${option}=`
  return tokens.find((token) => token.startsWith(prefix))?.slice(prefix.length)
}

function parseCircular(token: string): Omit<NfqwsRotation, "slots"> {
  const fields = new Map<string, string>()
  for (const part of token.split(":").slice(1)) {
    const equals = part.indexOf("=")
    if (equals > 0) fields.set(part.slice(0, equals), part.slice(equals + 1))
  }
  const number = (key: string) => {
    const raw = fields.get(key)
    if (raw === undefined) return undefined
    const parsed = Number(raw)
    return Number.isFinite(parsed) ? parsed : undefined
  }
  return {
    fails: number("fails"),
    timeSec: number("time"),
    retrans: number("retrans"),
    inseq: number("inseq"),
    stateKey: fields.get("key"),
  }
}

function splitCommaList(value: string | undefined): readonly string[] {
  return value
    ? value
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean)
    : []
}

function parsePool(
  varName: string,
  profileIndex: number,
  tokens: readonly string[],
  profileName: string | undefined,
  filterOnly: boolean
): NfqwsPool {
  const tcpPorts = extractOptionValue(tokens, "filter-tcp")
  const udpPorts = extractOptionValue(tokens, "filter-udp")
  const transport: NfqwsPool["transport"] =
    tcpPorts && !udpPorts ? "tcp" : udpPorts && !tcpPorts ? "udp" : "unknown"
  const strategyIds = new Set<string>()
  const techniques: string[] = []
  let actionCount = 0
  let rotationBase: Omit<NfqwsRotation, "slots"> | undefined

  for (const token of tokens) {
    if (!token.startsWith("--lua-desync=")) continue
    const body = token.slice("--lua-desync=".length)
    const method = body.split(":", 1)[0] ?? ""
    if (method === "circular") {
      rotationBase ??= parseCircular(body)
      continue
    }
    if (!method) continue
    actionCount += 1
    if (!techniques.includes(method)) techniques.push(method)
    const strategy = /(?:^|:)strategy=([^:]+)/.exec(body)?.[1]
    if (strategy) strategyIds.add(strategy)
  }

  const rotation = rotationBase
    ? {
        ...rotationBase,
        // Multiple techniques can belong to one strategy. If strategies are
        // not numbered at all, the only defensible display fallback is one.
        slots:
          strategyIds.size > 0 ? strategyIds.size : actionCount > 0 ? 1 : 0,
      }
    : undefined

  return {
    id: `${varName}#${profileIndex}`,
    name: profileName ?? rotation?.stateKey,
    varName,
    transport,
    tcpPorts,
    udpPorts,
    protocols: splitCommaList(extractOptionValue(tokens, "filter-l7")),
    domains: splitCommaList(extractOptionValue(tokens, "hostlist-domains")),
    rotation,
    techniques,
    filterOnly,
  }
}

interface Profile {
  readonly name?: string
  readonly tokens: readonly string[]
}

function customProfiles(tokens: readonly string[]): {
  profiles: readonly Profile[]
  complete: boolean
} {
  const profiles: Profile[] = []
  let current: string[] = []
  let currentName: string | undefined
  let complete = true

  const push = () => {
    if (current.length > 0)
      profiles.push({ name: currentName, tokens: current })
    current = []
  }

  for (const token of tokens) {
    if (token === "--new") {
      push()
      currentName = undefined
      continue
    }
    if (token.startsWith("--new=")) {
      push()
      const name = token.slice("--new=".length)
      if (/^[A-Za-z0-9_.-]+$/.test(name)) {
        currentName = name
      } else {
        currentName = undefined
        complete = false
      }
      continue
    }
    current.push(token)
  }
  push()
  return { profiles, complete }
}

function isApprovedWebrtcPassthrough(profile: Profile): boolean {
  if (profile.name !== "webrtc_passthrough" || profile.tokens.length !== 2) {
    return false
  }
  const exact = new Set(profile.tokens)
  return exact.has("--filter-udp=49152-65535") && exact.has("--filter-l7=stun")
}

export function parseNfqwsStrategy(content: string): NfqwsStrategySummary {
  const assignments = scanShellAssignments(content)
  const pools: NfqwsPool[] = []
  let unsupported = assignments.unsupported

  for (const varName of POOL_VARS) {
    const raw = assignments.values.get(varName)
    if (raw === undefined) continue
    const tokenization = tokenizeArgs(raw)
    unsupported ||= !tokenization.complete
    const split =
      varName === "NFQWS_ARGS_CUSTOM"
        ? customProfiles(tokenization.tokens)
        : { profiles: [{ tokens: tokenization.tokens }], complete: true }
    unsupported ||= !split.complete

    split.profiles.forEach((profile, profileIndex) => {
      const hasDesync = profile.tokens.some((token) =>
        token.startsWith("--lua-desync=")
      )
      const approvedPassthrough =
        varName === "NFQWS_ARGS_CUSTOM" && isApprovedWebrtcPassthrough(profile)
      if (!hasDesync && !approvedPassthrough) {
        if (profile.tokens.length > 0) unsupported = true
        return
      }
      pools.push(
        parsePool(
          varName,
          profileIndex,
          profile.tokens,
          profile.name,
          approvedPassthrough
        )
      )
    })
  }

  const base = tokenizeArgs(assignments.values.get("NFQWS_BASE_ARGS") ?? "")
  unsupported ||= !base.complete
  const blobCount = base.tokens.filter((token) =>
    token.startsWith("--blob=")
  ).length
  const parseable = pools.length > 0
  return {
    pools,
    blobCount,
    parseable,
    status: !parseable ? "incomplete" : unsupported ? "partial" : "complete",
  }
}

/** The three canonical profiles bundled by keen-pbr-sb. */
export type NfqwsProfileTier = "safe" | "balanced" | "max"

const PROFILE_MARKER = /^# keen-pbr-sb · профиль «([^»\r\n]+)»(?:\r?\n|$)/
const TIER_BY_ROLE: Readonly<Record<string, NfqwsProfileTier>> = {
  БЕЗОПАСНЫЙ: "safe",
  ОБЫЧНЫЙ: "balanced",
  МАКСИМАЛЬНЫЙ: "max",
}

export interface NfqwsProfileMarker {
  /** Undefined means the file has a profile marker with an unknown role. */
  readonly tier?: NfqwsProfileTier
  readonly role: string
}

/**
 * Reads only the generated first-line marker. Looking later in arbitrary shell
 * content would let a comment or string accidentally masquerade as a profile.
 */
export function parseNfqwsProfileMarker(
  content: string
): NfqwsProfileMarker | undefined {
  const match = PROFILE_MARKER.exec(content)
  if (!match) return undefined
  const role = match[1]!.trim()
  return { tier: TIER_BY_ROLE[role.toUpperCase()], role }
}

export interface NfqwsProfileCandidate {
  readonly name?: string
  readonly builtin: boolean
  readonly overridden: boolean
  /** Absent on backends that predate the bit — see below. */
  readonly canonical?: boolean
  readonly content: string
}

// The bundle is independent of the installed engine. Only exact, built-in
// identifiers own a role. A user copy, ver8 max or a comment in its text cannot.
const PROFILE_IDS = new Map<string, NfqwsProfileTier>([
  ["01 safe", "safe"],
  ["02 balanced", "balanced"],
  ["03 max", "max"],
])

// The package directories are compatibility aliases, not engine requirements.
// Unversioned built-ins also work when a later package drops those aliases.
export function nfqwsBundle(name: string) {
  const match = /^(\d+\.\d+\.\d+) (.+)$/.exec(name)
  if (match) return { edition: match[1]!, id: match[2]! }
  // Bare "01 safe" etc. are the pre-bundle rollback set. Do not let them
  // replace a partial current edition or a retained override.
  const current = { Safe: "01 safe", Balanced: "02 balanced", Max: "03 max" }
  return Object.hasOwn(current, name)
    ? { edition: "current", id: current[name as keyof typeof current] }
    : null
}

export function nfqwsBuiltinTitle(name: string) {
  const id = nfqwsBundle(name)?.id ?? name
  switch (PROFILE_IDS.get(id)) {
    case "safe":
      return "Safe"
    case "balanced":
      return "Balanced"
    case "max":
      return "Max"
    default:
      return id
  }
}

export function canonicalNfqwsProfileTier(
  strategy: NfqwsProfileCandidate
): NfqwsProfileTier | undefined {
  if (!strategy.builtin) return undefined
  const bundle = nfqwsBundle(strategy.name ?? "")
  if (bundle) return PROFILE_IDS.get(bundle.id)
  return (
    PROFILE_IDS.get(strategy.name ?? "") ??
    parseNfqwsProfileMarker(strategy.content)?.tier
  )
}

// Pick a complete edition before a partial upgrade. Decide before filtering
// drafts so editing Safe never substitutes the old Safe as an Apply target.
export function primaryEdition(strategies: readonly NfqwsProfileCandidate[]) {
  const editions = new Map<string, Set<NfqwsProfileTier>>()
  for (const item of strategies) {
    const tier = canonicalNfqwsProfileTier(item)
    const bundle = nfqwsBundle(item.name ?? "")
    if (!tier || !bundle) continue
    const roles = editions.get(bundle.edition) ?? new Set<NfqwsProfileTier>()
    roles.add(tier)
    editions.set(bundle.edition, roles)
  }
  return [...editions].sort(
    ([a, x], [b, y]) =>
      y.size - x.size ||
      Number(b === "current") - Number(a === "current") ||
      b.localeCompare(a, "en", { numeric: true })
  )[0]?.[0]
}

/**
 * Совпадает ли показанная стратегия с профилем из поставки.
 *
 * Сведения, ради которых заводился бит `canonical`, никуда не деваются:
 * наоборот, их наконец видно и по ним можно действовать — у изменённой
 * карточки появляется подпись и «Вернуть встроенную».
 *
 * Пока пользовательской копии нет, расхождению взяться неоткуда: правка
 * встроенной стратегии идёт через `save_strategy`, который эту копию и
 * создаёт, а применение пишет только `nfqws2.conf`. Для копии совпадение
 * подтверждает только явный `canonical: true`: старый backend без этого поля
 * не может доказать, что профиль не менялся.
 */
export function nfqwsProfileMatchesPackage(
  strategy: NfqwsProfileCandidate
): boolean {
  if (!strategy.overridden) return true
  return strategy.canonical === true
}

/** A changed draft can be applied; reverting it restores the applied state. */
export function nfqwsStrategyIsApplied(params: {
  readonly name: string
  readonly activeStrategy: string
  readonly savedContent: string | undefined
  readonly draftContent?: string
}): boolean {
  return (
    params.savedContent !== undefined &&
    params.name === params.activeStrategy &&
    (params.draftContent === undefined ||
      params.draftContent === params.savedContent)
  )
}

/**
 * The active file needs a snapshot only when it matches no saved strategy.
 * Loading the file is a separate prerequisite: an empty file is still a
 * loaded, valid snapshot source, while `undefined` means there is no content
 * to save yet.
 */
export function canSnapshotActiveNfqwsConfig(params: {
  readonly activeStrategy: string
  readonly activeConfigContent: string | undefined
}): boolean {
  return (
    params.activeStrategy.length === 0 &&
    params.activeConfigContent !== undefined
  )
}

export type NfqwsBuiltinStrategyDisplayKey =
  | "ver1"
  | "ver1Alt"
  | "ver2"
  | "ver2Alt"
  | "ver3Safe"
  | "ver4"
  | "ver6Hybrid"
  | "ver9Plus"
  | "ver10Plus"
  | "ver5Aggressive"
  | "ver7MoreAggressive"
  | "ver8MostAggressive"

const BUILTIN_STRATEGY_DISPLAY_KEYS: Readonly<
  Record<string, NfqwsBuiltinStrategyDisplayKey>
> = {
  "ver1": "ver1",
  "ver1 (alt)": "ver1Alt",
  "ver2": "ver2",
  "ver2 (alt)": "ver2Alt",
  "ver3 safe": "ver3Safe",
  "ver4": "ver4",
  "ver6 hybrid": "ver6Hybrid",
  "ver9 E max plus": "ver9Plus",
  "ver10 H2 hybrid plus": "ver10Plus",
  "ver5 aggressive": "ver5Aggressive",
  "ver7 more aggressive": "ver7MoreAggressive",
  "ver8 max aggressive": "ver8MostAggressive",
  "ver5 aggresive": "ver5Aggressive",
  "ver7 more aggresive": "ver7MoreAggressive",
  "ver8 max aggresive": "ver8MostAggressive",
}

/**
 * Corrects legacy spelling only for bundled entries. Their raw names remain
 * stable API identifiers; a custom strategy with the same name stays verbatim.
 */
export function nfqwsBuiltinStrategyDisplayKey(strategy: {
  readonly name: string
  readonly builtin: boolean
}): NfqwsBuiltinStrategyDisplayKey | undefined {
  if (!strategy.builtin) return undefined
  const id = nfqwsBundle(strategy.name)?.id ?? strategy.name
  return Object.hasOwn(BUILTIN_STRATEGY_DISPLAY_KEYS, id)
    ? BUILTIN_STRATEGY_DISPLAY_KEYS[id]
    : undefined
}

export const NFQWS_PROFILE_ORDER: readonly NfqwsProfileTier[] = [
  "safe",
  "balanced",
  "max",
]

export function groupNfqwsStrategies(
  strategies: readonly (NfqwsProfileCandidate & { readonly name: string })[],
  drafts: Readonly<Record<string, string>>,
  activeName: string
) {
  const edition = primaryEdition(strategies)
  const profiles = []
  const customNames: string[] = []
  const modernNames: string[] = []
  const legacyNames: string[] = []
  const saved = new Set(strategies.map((s) => s.name))
  for (const item of strategies) {
    const { name, content } = item
    if (
      !item.builtin ||
      (Object.hasOwn(drafts, name) && drafts[name] !== content)
    ) {
      customNames.push(name)
      continue
    }
    const bundle = nfqwsBundle(name)
    const tier = canonicalNfqwsProfileTier(item)
    const modified = !nfqwsProfileMatchesPackage(item)
    if (tier && bundle?.edition === edition) {
      profiles.push({
        name,
        tier,
        content,
        active: name === activeName,
        modified,
      })
    } else if (
      modified ||
      (!bundle && !tier && parseNfqwsProfileMarker(content))
    ) {
      customNames.push(name)
    } else if (bundle && (!edition || bundle.edition === edition)) {
      modernNames.push(name)
    } else {
      legacyNames.push(name)
    }
  }
  for (const name of Object.keys(drafts)) {
    if (!saved.has(name)) customNames.push(name)
  }
  profiles.sort(
    (a, b) =>
      NFQWS_PROFILE_ORDER.indexOf(a.tier) - NFQWS_PROFILE_ORDER.indexOf(b.tier)
  )
  return { profiles, customNames, modernNames, legacyNames }
}

export function nfqwsProtocolLabel(protocol: string): string {
  const labels: Record<string, string> = {
    tls: "TLS",
    http: "HTTP",
    quic: "QUIC",
    wireguard: "WireGuard",
    stun: "STUN",
    discord: "Discord",
    mtproto: "MTProto",
  }
  return labels[protocol.toLowerCase()] ?? protocol
}

// Classify by origin, not by a user-controlled filename. Older servers
// have no snapshot flag: keep their files visible as editable strategies.
export function strategySections(
  strategies: readonly (NfqwsProfileCandidate & {
    name: string
    rollback_snapshot?: boolean
  })[],
  drafts: Readonly<Record<string, string>>,
  activeName: string
) {
  const { profiles, modernNames, legacyNames, customNames } =
    groupNfqwsStrategies(strategies, drafts, activeName)
  const snapshots = new Set(
    strategies
      .filter(
        (s) =>
          !s.builtin && s.rollback_snapshot && !Object.hasOwn(drafts, s.name)
      )
      .map((s) => s.name)
  )
  const revisionTime = (name: string) => Number(/^rev-(\d+)-/.exec(name)?.[1] ?? 0)
  const stockNames = legacyNames.filter((name) =>
    /^default \(nfqws2 [\d.]+\)$/.test(name)
  )
  return {
    profiles,
    modernNames,
    customNames: customNames.filter((name) => !snapshots.has(name)),
    stockNames,
    historyNames: [
      ...[...snapshots].sort((a, b) => revisionTime(b) - revisionTime(a)),
      ...legacyNames.filter((name) => !stockNames.includes(name)),
    ],
  }
}

// Предмет разбора — то, что применено, или то, что оператор открыл сам.
// Пустое имя здесь законный ответ: разбирать нечего, и раздела нет.
//
// Раньше на этом месте стояло `|| strategies[0]?.name`. При пустом
// active_strategy панель назначала предметом первую строку списка, а порядок
// задаёт бэкенд (natural_less по имени) — то есть порядок каталога
// превращался в утверждение о системе: оператор видел «Разбор: 01 safe» у
// стратегии, которую не выбирал и которая не применена, и на неё же были
// нацелены кнопки «Сохранить» и «Применить». Пустой active_strategy — это
// утверждение бэкенда о том, что работающий nfqws2.conf не совпал ни с одной
// стратегией, а не приглашение выбрать вместо него.
export function nfqwsBreakdownSubject(params: {
  activeStrategy: string
  draftNames: readonly string[]
  selected: string
  strategyNames: readonly string[]
}): string {
  const { activeStrategy, draftNames, selected, strategyNames } = params
  const stillExists =
    strategyNames.includes(selected) || draftNames.includes(selected)
  return stillExists ? selected : activeStrategy
}
