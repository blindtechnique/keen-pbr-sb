import { describe, expect, test } from "bun:test"

import {
  canSnapshotActiveNfqwsConfig,
  canonicalNfqwsProfileTier,
  groupNfqwsStrategies,
  strategySections,
  nfqwsProfileMatchesPackage,
  nfqwsStrategyIsApplied,
  nfqwsBreakdownSubject,
  nfqwsBuiltinStrategyDisplayKey,
  nfqwsBuiltinTitle,
  parseNfqwsProfileMarker,
  parseNfqwsStrategy,
  parseShellAssignments,
} from "../src/pages/nfqws-strategy-model"

describe("applied nfqws strategy content", () => {
  const saved = {
    name: "default (nfqws2 1.2.8)",
    activeStrategy: "default (nfqws2 1.2.8)",
    savedContent: "NFQWS_ARGS='--filter-tcp=443'",
  }

  test("unchanged active content cannot be reapplied", () => {
    expect(nfqwsStrategyIsApplied(saved)).toBe(true)
  })

  test("real draft changes allow applying, including an empty draft", () => {
    for (const draftContent of ["NFQWS_ARGS='--filter-tcp=80'", ""]) {
      expect(nfqwsStrategyIsApplied({ ...saved, draftContent })).toBe(false)
    }
  })

  test("reverting a draft restores the applied state", () => {
    expect(
      nfqwsStrategyIsApplied({ ...saved, draftContent: saved.savedContent })
    ).toBe(true)
  })

  test("other saved strategies are still available to apply", () => {
    expect(nfqwsStrategyIsApplied({ ...saved, name: "My strategy" })).toBe(
      false
    )
  })

  test("an unmatched active config or missing strategy is not applied", () => {
    expect(nfqwsStrategyIsApplied({ ...saved, activeStrategy: "" })).toBe(false)
    expect(nfqwsStrategyIsApplied({ ...saved, savedContent: undefined })).toBe(
      false
    )
  })
})

describe("active nfqws config snapshot", () => {
  test("is offered only for a loaded custom configuration", () => {
    expect(
      canSnapshotActiveNfqwsConfig({
        activeStrategy: "",
        activeConfigContent: "NFQWS_ARGS=''",
      })
    ).toBe(true)
    expect(
      canSnapshotActiveNfqwsConfig({
        activeStrategy: "",
        activeConfigContent: "",
      })
    ).toBe(true)
    expect(
      canSnapshotActiveNfqwsConfig({
        activeStrategy: "02 balanced",
        activeConfigContent: "NFQWS_ARGS=''",
      })
    ).toBe(false)
    expect(
      canSnapshotActiveNfqwsConfig({
        activeStrategy: "",
        activeConfigContent: undefined,
      })
    ).toBe(false)
  })
})

const SAMPLE = `# a real strategy-shaped subset
NFQWS_BASE_ARGS="--lua-init=@/x.lua --blob=quic:@/q.bin --blob=tls:@/t.bin"
NFQWS_ARGS="--filter-tcp=443,80 --filter-l7=http,tls
  --lua-desync=circular:fails=2:time=300:retrans=3:inseq=26000:key=tcp_general
  --lua-desync=fake:blob=tls:strategy=1
  --lua-desync=multisplit:pos=1:strategy=2
  --lua-desync=multidisorder:pos=1:strategy=3"
NFQWS_ARGS_QUIC="--filter-udp=443 --filter-l7=quic
  --lua-desync=circular:fails=2:key=quic_general
  --lua-desync=fake:blob=quic:strategy=1
  --lua-desync=send:ipfrag:strategy=2
  --lua-desync=drop:strategy=2"
NFQWS_ARGS_CUSTOM="--filter-tcp=443 --filter-l7=tls
  --hostlist-domains=youtube.com,youtu.be
  --lua-desync=circular:fails=2:inseq=18000:key=yt_tcp
  --lua-desync=fake:blob=tls:strategy=1
  --new=yt_quic --filter-udp=443 --filter-l7=quic
  --hostlist-domains=youtube.com
  --lua-desync=circular:fails=2:key=yt_quic
  --lua-desync=fake:blob=quic:strategy=1
  --new=webrtc_passthrough --filter-udp=49152-65535 --filter-l7=stun"
NFQWS_ARGS_IPSET="--ipset=/opt/etc/nfqws2/lists/ipset.list"`

describe("safe shell assignment subset", () => {
  test("reads multiline canonical values and expands prior simple variables", () => {
    const parsed = parseShellAssignments(`
COMMON='--filter-tcp=443 --filter-l7=tls'
NFQWS_ARGS="$COMMON --lua-desync=fake:strategy=1"
NFQWS_ARGS_QUIC='--filter-udp=443 --lua-desync=fake:strategy=1'
`)

    expect(parsed.has("COMMON")).toBe(false)
    expect(parsed.get("NFQWS_ARGS")).toContain("--filter-tcp=443")
    expect(parsed.get("NFQWS_ARGS_QUIC")).toContain("--filter-udp=443")
  })

  test("is line anchored and exposes canonical variable names only", () => {
    const parsed = parseShellAssignments(`
echo NFQWS_ARGS="--lua-desync=fake:strategy=9"
NFQWS_ARGS_EXTRA="--filter-tcp=80 --lua-desync=fake:strategy=8"
NFQWS_ARGS="--filter-tcp=443 --lua-desync=fake:strategy=1"
`)

    expect(parsed.has("NFQWS_ARGS_EXTRA")).toBe(false)
    expect(parsed.get("NFQWS_ARGS")).not.toContain("strategy=9")
    expect(parsed.get("NFQWS_ARGS")).toContain("strategy=1")
  })

  test("honours safe quote and escape rules without expanding escaped dollars", () => {
    const parsed = parseShellAssignments(`
LITERAL='not expanded'
NFQWS_ARGS="--filter-tcp=443 --filter-l7=\\"tls\\" \\$LITERAL --lua-desync=fake:strategy=1"
`)

    expect(parsed.get("NFQWS_ARGS")).toContain('--filter-l7="tls"')
    expect(parsed.get("NFQWS_ARGS")).toContain("$LITERAL")
    expect(
      parseNfqwsStrategy(
        `NFQWS_ARGS='--filter-tcp=443 --lua-desync=fake:strategy=1'`
      ).status
    ).toBe("complete")
  })

  test("does not use forward references or command substitutions", () => {
    const forward = parseNfqwsStrategy(`
NFQWS_ARGS="$LATER"
LATER='--filter-tcp=443 --lua-desync=fake:strategy=1'
`)
    const command = parseNfqwsStrategy(
      'NFQWS_ARGS="$(touch /tmp/never) --filter-tcp=443 --lua-desync=fake:strategy=1"'
    )
    const backticks = parseNfqwsStrategy(
      'NFQWS_ARGS="`touch /tmp/never` --filter-tcp=443 --lua-desync=fake:strategy=1"'
    )

    expect(forward.status).toBe("incomplete")
    expect(command.status).toBe("incomplete")
    expect(backticks.status).toBe("incomplete")
    expect(command.pools).toHaveLength(0)
  })

  test("rejects every shell expansion outside the simple prior $VAR subset", () => {
    const unsupported = [
      'NFQWS_ARGS="${LATER} --filter-tcp=443 --lua-desync=fake:strategy=1"',
      "NFQWS_ARGS=$'--filter-tcp=443 --lua-desync=fake:strategy=1'",
      'NFQWS_ARGS="$[1+1] --filter-tcp=443 --lua-desync=fake:strategy=1"',
    ]

    for (const source of unsupported) {
      expect(parseNfqwsStrategy(source).status).toBe("incomplete")
    }
  })

  test("does not reinterpret shell-invalid spacing as an assignment", () => {
    const beforeEquals = parseNfqwsStrategy(
      'NFQWS_ARGS ="--filter-tcp=443 --lua-desync=fake:strategy=1"'
    )
    const afterEquals = parseNfqwsStrategy(
      'NFQWS_ARGS= "--filter-tcp=443 --lua-desync=fake:strategy=1"'
    )

    expect(beforeEquals.status).toBe("incomplete")
    expect(afterEquals.status).toBe("incomplete")
  })

  test("rejects a trailing shell command but accepts literal text in single quotes", () => {
    const trailing = parseNfqwsStrategy(
      'NFQWS_ARGS="--filter-tcp=443 --lua-desync=fake:strategy=1" ; touch /tmp/never'
    )
    const literal = parseNfqwsStrategy(
      "NFQWS_ARGS='--filter-tcp=443 --lua-desync=fake:note=$(literal):strategy=1'"
    )

    expect(trailing.status).toBe("incomplete")
    expect(literal.status).toBe("complete")
    expect(literal.pools).toHaveLength(1)
  })
})

describe("nfqws strategy breakdown", () => {
  const summary = parseNfqwsStrategy(SAMPLE)

  test("parses the complete sample and counts canonical blobs", () => {
    expect(summary.status).toBe("complete")
    expect(summary.blobCount).toBe(2)
    expect(summary.pools).toHaveLength(5)
    expect(summary.pools.map((pool) => pool.varName)).not.toContain(
      "NFQWS_ARGS_IPSET"
    )
  })

  test("counts distinct strategy ids rather than techniques", () => {
    const tcp = summary.pools.find((pool) => pool.varName === "NFQWS_ARGS")
    const quic = summary.pools.find(
      (pool) => pool.varName === "NFQWS_ARGS_QUIC"
    )

    expect(tcp?.rotation?.slots).toBe(3)
    expect(quic?.techniques).toEqual(["fake", "send", "drop"])
    expect(quic?.rotation?.slots).toBe(2)
  })

  test("falls back to one rotation slot when actions have no id", () => {
    const parsed = parseNfqwsStrategy(`
NFQWS_ARGS="--filter-tcp=443
  --lua-desync=circular:fails=2
  --lua-desync=fake:blob=tls
  --lua-desync=multisplit:pos=1"
`)

    expect(parsed.pools[0]?.techniques).toEqual(["fake", "multisplit"])
    expect(parsed.pools[0]?.rotation?.slots).toBe(1)
  })

  test("splits named and unnamed profiles only inside CUSTOM", () => {
    const parsed = parseNfqwsStrategy(`
NFQWS_ARGS="--filter-tcp=443 --lua-desync=fake:strategy=1 --new=not_a_split --lua-desync=multisplit:strategy=2"
NFQWS_ARGS_CUSTOM="--new=first --filter-tcp=80 --lua-desync=fake:strategy=1 --new --filter-udp=443 --lua-desync=fake:strategy=1"
`)

    expect(
      parsed.pools.filter((pool) => pool.varName === "NFQWS_ARGS")
    ).toHaveLength(1)
    expect(
      parsed.pools.filter((pool) => pool.varName === "NFQWS_ARGS_CUSTOM")
    ).toHaveLength(2)
    expect(parsed.pools.find((pool) => pool.name === "first")).toBeDefined()
  })

  test("shows only the exact approved WebRTC filter-only segment", () => {
    const approved = summary.pools.find(
      (pool) => pool.name === "webrtc_passthrough"
    )
    const altered = parseNfqwsStrategy(`
NFQWS_ARGS_CUSTOM="--filter-tcp=443 --lua-desync=fake:strategy=1
  --new=webrtc_passthrough --filter-udp=49152-65535 --filter-l7=stun --payload=stun"
`)

    expect(approved).toMatchObject({
      filterOnly: true,
      transport: "udp",
      udpPorts: "49152-65535",
      protocols: ["stun"],
    })
    expect(
      altered.pools.some((pool) => pool.name === "webrtc_passthrough")
    ).toBe(false)
    expect(altered.status).toBe("partial")
  })

  test("does not guess one transport when both filters are present", () => {
    const parsed = parseNfqwsStrategy(
      'NFQWS_ARGS="--filter-tcp=443 --filter-udp=443 --lua-desync=fake:strategy=1"'
    )

    expect(parsed.pools[0]).toMatchObject({
      transport: "unknown",
      tcpPorts: "443",
      udpPorts: "443",
    })
  })

  test("reports partial and incomplete input without inventing pools", () => {
    const partial = parseNfqwsStrategy(`
NFQWS_ARGS="--filter-tcp=443 --lua-desync=fake:strategy=1"
NFQWS_ARGS_QUIC="$(unsafe)"
`)
    const incomplete = parseNfqwsStrategy("just some shell text")

    expect(partial.status).toBe("partial")
    expect(partial.pools).toHaveLength(1)
    expect(incomplete.status).toBe("incomplete")
    expect(incomplete.parseable).toBe(false)
  })
})

describe("nfqws profile marker", () => {
  test("maps the three generated first-line markers to ordered tiers", () => {
    expect(
      parseNfqwsProfileMarker("# keen-pbr-sb · профиль «БЕЗОПАСНЫЙ»\n#")
    ).toEqual({ tier: "safe", role: "БЕЗОПАСНЫЙ" })
    expect(
      parseNfqwsProfileMarker("# keen-pbr-sb · профиль «ОБЫЧНЫЙ»\n#")
    ).toEqual({ tier: "balanced", role: "ОБЫЧНЫЙ" })
    expect(
      parseNfqwsProfileMarker("# keen-pbr-sb · профиль «МАКСИМАЛЬНЫЙ»\r\n#")
    ).toEqual({ tier: "max", role: "МАКСИМАЛЬНЫЙ" })
  })

  test("does not promote a marker found later or an unknown role", () => {
    expect(
      parseNfqwsProfileMarker(
        "# custom\n# keen-pbr-sb · профиль «ОБЫЧНЫЙ»\nNFQWS_ARGS=''"
      )
    ).toBeUndefined()
    expect(
      parseNfqwsProfileMarker("# keen-pbr-sb · профиль «ЭКСТРА»\n")
    ).toEqual({ tier: undefined, role: "ЭКСТРА" })
  })

  test("promotes only built-in entries carrying a known marker", () => {
    const content = "# keen-pbr-sb · профиль «ОБЫЧНЫЙ»\n"
    expect(
      canonicalNfqwsProfileTier({
        builtin: true,
        overridden: false,
        canonical: true,
        content,
      })
    ).toBe("balanced")
    expect(
      canonicalNfqwsProfileTier({
        builtin: false,
        overridden: false,
        canonical: false,
        content,
      })
    ).toBeUndefined()
    expect(
      canonicalNfqwsProfileTier({
        builtin: true,
        overridden: false,
        canonical: true,
        content: "# keen-pbr-sb · профиль «ЭКСТРА»\n",
      })
    ).toBeUndefined()
  })

  /**
   * Состояние роутера после «Применить»: backend записывает пользовательскую
   * копию, и профиль возвращается с `overridden: true`, хотя его никто не
   * правил. Пока флаг участвовал в раскладке, только что выбранная карточка
   * исчезала из трёх профилей — то есть выбор сам себя и отменял.
   */
  test("keeps an applied profile on the cards even though it became overridden", () => {
    expect(
      canonicalNfqwsProfileTier({
        builtin: true,
        overridden: true,
        canonical: true,
        content: "# keen-pbr-sb · профиль «ОБЫЧНЫЙ»\n",
      })
    ).toBe("balanced")
  })

  /**
   * Изменённая копия остаётся ступенью — иначе выбор из трёх молча
   * превращался бы в выбор из двух, а применённая ступень переставала быть
   * видна. Но выдавать её за профиль из поставки нельзя, и это говорит
   * `nfqwsProfileMatchesPackage`: карточка получает подпись «изменена» и
   * кнопку «Вернуть встроенную».
   */
  test("marks an edited override instead of hiding the tier", () => {
    const edited = {
      builtin: true,
      overridden: true,
      canonical: false,
      content: "# keen-pbr-sb · профиль «ОБЫЧНЫЙ»\nNFQWS_ARGS='edited'\n",
    }
    expect(canonicalNfqwsProfileTier(edited)).toBe("balanced")
    expect(nfqwsProfileMatchesPackage(edited)).toBe(false)
  })

  test("a strategy without a user copy always matches the package", () => {
    // На роутере `canonical` ложный и без копии — расхождению взяться неоткуда.
    expect(
      nfqwsProfileMatchesPackage({
        builtin: true,
        overridden: false,
        canonical: false,
        content: "# keen-pbr-sb · профиль «БЕЗОПАСНЫЙ»\n",
      })
    ).toBe(true)
  })

  test("an untouched copy still matches the package", () => {
    expect(
      nfqwsProfileMatchesPackage({
        builtin: true,
        overridden: true,
        canonical: true,
        content: "# keen-pbr-sb · профиль «ОБЫЧНЫЙ»\n",
      })
    ).toBe(true)
  })

  test("marks an override modified when an older backend omits proof", () => {
    // Демон постарше бита не присылает — совпадение доказать нельзя.
    expect(
      nfqwsProfileMatchesPackage({
        builtin: true,
        overridden: true,
        content: "# keen-pbr-sb · профиль «ОБЫЧНЫЙ»\n",
      })
    ).toBe(false)
  })

  /**
   * Состояние живого роутера: `canonical` приходит ложным у каждой встроенной
   * стратегии, у которой нет пользовательской копии, — backend сравнивает
   * пакетный текст с текстом, где `ISP_INTERFACE` уже подставлен.
   */
  test("trusts the package when there is no user copy to disagree with", () => {
    expect(
      canonicalNfqwsProfileTier({
        builtin: true,
        overridden: false,
        canonical: false,
        content: "# keen-pbr-sb · профиль «БЕЗОПАСНЫЙ»\n",
      })
    ).toBe("safe")
  })

  /** Старый демон поля не присылает — это не повод терять карточки. */
  test("falls back to the marker when the backend omits the bit", () => {
    expect(
      canonicalNfqwsProfileTier({
        builtin: true,
        overridden: true,
        content: "# keen-pbr-sb · профиль «МАКСИМАЛЬНЫЙ»\n",
      })
    ).toBe("max")
  })
})

describe("nfqws strategy generations", () => {
  const old = {
    name: "01 safe",
    builtin: true,
    overridden: false,
    content: "# keen-pbr-sb · профиль «БЕЗОПАСНЫЙ»\n",
  }
  const modern = ["03 max", "01 safe", "02 balanced"].map((name) => ({
    ...old,
    name: "1.5.2 " + name,
    content: "# keen-pbr / nfqws2 1.5.2; rollback: " + name + "\n",
  }))
  test("separates genuine backups from user choices, including on an older API", () => {
    const mine = { ...old, builtin:false, name:"before-edit-0123456789abcdef" }
    const automatic = { ...mine, name:"before-edit-abcdef0123456789", rollback_snapshot:true }
    const stock = { ...old, name:"default (nfqws2 1.3.1)" }
    const current = { ...old, name:"1.5.2 ver8 max aggressive", content:"current" }
    const previous = { ...old, name:"ver8 max aggresive", content:"legacy" }
    const rows = [...modern, current, previous, stock, old, mine, automatic]
    for (const active of [mine.name, previous.name, current.name, automatic.name]) {
      const result = strategySections(rows, {}, active)
      expect(result.profiles).toHaveLength(3)
      expect(result.profiles.some(p => p.active)).toBe(false)
      expect(result.customNames).toEqual([mine.name])
      expect(result.stockNames).toEqual([stock.name])
      expect(result.historyNames).toEqual([automatic.name, previous.name, old.name])
      expect(result.modernNames).toEqual([current.name])
    }
    const revisions = [1730000000, 1740000000].map((time) => ({
      ...automatic,
      name: "rev-" + time + "-Mine-0000000000000000",
    }))
    expect(strategySections([...rows, ...revisions], {}, mine.name).historyNames.slice(0, 3))
      .toEqual([revisions[1].name, revisions[0].name, automatic.name])
    const edits = strategySections(rows, {[automatic.name]:"new"}, mine.name)
    expect(edits.customNames).toContain(automatic.name)
    expect(edits.historyNames).not.toContain(automatic.name)
    const olderApi = strategySections([{...automatic, rollback_snapshot:undefined}],{},automatic.name)
    expect(olderApi.customNames).toEqual([automatic.name])
  })
  test("stable display names preserve the original keys for apply and rollback", () => {
    expect(modern.map(({ name }) => nfqwsBuiltinTitle(name))).toEqual(["Max", "Safe", "Balanced"])
    expect(nfqwsBuiltinTitle("1.5.2 ver8 max aggressive")).toBe("ver8 max aggressive")
    const plain = ["Max", "Safe", "Balanced"].map(name => ({...old, name}))
    expect(groupNfqwsStrategies([...plain, old, ...modern], {}, "Safe").profiles.map(p => p.name))
      .toEqual(["Safe", "Balanced", "Max"])
  })
  test("only the exact current built-ins own the three ordered buttons", () => {
    const extra = { ...old, name: "1.5.2 ver9 E max plus" }
    const copy = { ...old, name: "my max", builtin: false }
    const items = [old, ...modern, extra, copy]
    for (const order of [items, [...items].reverse()]) {
      const groups = groupNfqwsStrategies(order, {}, old.name)
      expect(groups.profiles.map((p) => p.name)).toEqual([
        "1.5.2 01 safe",
        "1.5.2 02 balanced",
        "1.5.2 03 max",
      ])
      expect(groups.profiles.every((p) => !p.active)).toBe(true)
      expect(groups.legacyNames).toEqual([old.name])
      expect(groups.modernNames).toEqual([extra.name])
      expect(groups.customNames).toEqual([copy.name])
    }
  })
  test("roles follow the newest complete bundle, not a particular engine version", () => {
    const edition = (version: string) =>
      modern.map((item) => ({
        ...item,
        name: item.name.replace("1.5.2", version),
      }))
    const next = edition("2.0.0")
    const spoof = { ...old, name: "3.0.0 03 max", builtin: false }
    const extra = { ...old, name: "2.0.0 ver8 max aggressive" }
    for (const list of [[...modern, ...next], [...next, ...modern], next]) {
      const groups = groupNfqwsStrategies(
        [...list, extra, spoof],
        {},
        extra.name
      )
      expect(groups.profiles.map((item) => item.name)).toEqual([
        "2.0.0 01 safe",
        "2.0.0 02 balanced",
        "2.0.0 03 max",
      ])
      expect(groups.profiles.some((item) => item.active)).toBe(false)
      expect(groups.customNames).toEqual([spoof.name])
      expect(groups.modernNames).toEqual([extra.name])
    }
    const mixed = groupNfqwsStrategies(
      [...edition("1.9.9"), ...edition("1.10.0"), next[0]!],
      {},
      next[0]!.name
    )
    expect(mixed.profiles.map((item) => item.name)).toEqual([
      "1.10.0 01 safe",
      "1.10.0 02 balanced",
      "1.10.0 03 max",
    ])
    expect(mixed.legacyNames).toContain(next[0]!.name)
  })
  test("a saved override stays labelled, a draft never substitutes the old Apply target", () => {
    const edited = {
      ...modern[1]!,
      overridden: true,
      canonical: false,
      content: "edited",
    }
    expect(
      groupNfqwsStrategies([old, edited], {}, edited.name).profiles
    ).toEqual([
      {
        name: edited.name,
        content: "edited",
        tier: "safe",
        active: true,
        modified: true,
      },
    ])
    const draft = groupNfqwsStrategies(
      [old, edited],
      { [edited.name]: "draft", fresh: "" },
      edited.name
    )
    expect(draft.profiles).toEqual([])
    expect(draft.customNames).toEqual([edited.name, "fresh"])
    expect(draft.legacyNames).toEqual([old.name])
  })
  test("a user copy cannot displace the fallback profile on older packages", () => {
    const copy = { ...modern[1]!, builtin: false }
    const groups = groupNfqwsStrategies([copy, old], {}, old.name)
    expect(groups.profiles.map((p) => p.name)).toEqual([old.name])
    expect(groups.customNames).toEqual([copy.name])
  })
})

describe("nfqws legacy strategy display names", () => {
  test("corrects spelling only for the three bundled legacy identifiers", () => {
    expect(
      nfqwsBuiltinStrategyDisplayKey({
        name: "ver5 aggresive",
        builtin: true,
      })
    ).toBe("ver5Aggressive")
    expect(
      nfqwsBuiltinStrategyDisplayKey({
        name: "ver7 more aggresive",
        builtin: true,
      })
    ).toBe("ver7MoreAggressive")
    expect(
      nfqwsBuiltinStrategyDisplayKey({
        name: "ver8 max aggresive",
        builtin: true,
      })
    ).toBe("ver8MostAggressive")
  })

  test("maps both bundle generations without renaming custom copies", () => {
    for (const prefix of ["", "1.5.2 "]) {
      for (const id of ["ver1", "ver2 (alt)", "ver3 safe", "ver4", "ver6 hybrid", "ver9 E max plus", "ver10 H2 hybrid plus"]) {
        const name = prefix + id
        expect(nfqwsBuiltinStrategyDisplayKey({ name, builtin: true })).toBeDefined()
        expect(nfqwsBuiltinStrategyDisplayKey({ name, builtin: false })).toBeUndefined()
      }
    }
  })

  test("keeps custom and unknown identifiers verbatim", () => {
    expect(
      nfqwsBuiltinStrategyDisplayKey({
        name: "ver5 aggresive",
        builtin: false,
      })
    ).toBeUndefined()
    expect(
      nfqwsBuiltinStrategyDisplayKey({ name: "ver11 unknown", builtin: true })
    ).toBeUndefined()
  })
})

describe("nfqwsBreakdownSubject", () => {
  // Список приходит отсортированным бэкендом (natural_less по имени), поэтому
  // «01 safe» всегда нулевой. Ни один случай ниже не смеет его вернуть.
  const LIST = ["01 safe", "02 balanced", "03 max"]
  const subject = (over: {
    activeStrategy?: string
    draftNames?: string[]
    selected?: string
    strategyNames?: string[]
  }) =>
    nfqwsBreakdownSubject({
      activeStrategy: "",
      draftNames: [],
      selected: "",
      strategyNames: LIST,
      ...over,
    })

  test("nothing applied and nothing chosen has no subject", () => {
    // Роутер владельца: nfqws2.conf правлен руками, бэкенд отвечает пустым
    // active_strategy. Панель показывала «Разбор: 01 safe» - стратегию, которую
    // он не выбирал и которая не применена. Ответ - пусто, раздела нет.
    expect(subject({})).toBe("")
  })

  test("the applied strategy is the subject until the operator picks another", () => {
    expect(subject({ activeStrategy: "02 balanced" })).toBe("02 balanced")
  })

  test("what the operator opened wins over what is applied", () => {
    expect(subject({ activeStrategy: "02 balanced", selected: "03 max" })).toBe(
      "03 max"
    )
  })

  test("a name that left the list falls back to the applied one, never to the first", () => {
    // Сразу после удаления список ещё содержит остальные, и раздел не должен
    // молча переименоваться в «01 safe» вместе со своими кнопками.
    expect(
      subject({
        activeStrategy: "03 max",
        selected: "02 balanced",
        strategyNames: ["01 safe", "03 max"],
      })
    ).toBe("03 max")
  })

  test("a name that left the list with nothing applied leaves no subject", () => {
    expect(
      subject({ selected: "02 balanced", strategyNames: ["01 safe", "03 max"] })
    ).toBe("")
  })

  test("an unsaved draft stays the subject", () => {
    // Черновика нет в strategies[] - без этой ветки он исчезал бы из-под
    // редактора при первом же обновлении статуса.
    expect(
      subject({ draftNames: ["my-strategy"], selected: "my-strategy" })
    ).toBe("my-strategy")
  })

  test("an empty catalogue has no subject to offer", () => {
    expect(subject({ selected: "01 safe", strategyNames: [] })).toBe("")
  })
})
