import { expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { dnsPatchStatus, toggleDnsPatch } from "@/lib/nfqws-dns-patch"
import catalog from "@/data/nfqws/catalog.json"
import {
  appendEntries,
  blocks,
  blockOptions,
  fileInventory,
  missingAssets,
  unlistedDependencies,
  compose,
  listDifference,
  mergePorts,
  neededLists,
  strategyFiles,
  listSources,
} from "@/lib/nfqws-studio"
import { parseNfqwsConfig, formatNfqwsConfig } from "@/lib/nfqws-config"

test("builder previews only explicit local dependencies without creating files", () => {
  const base = parseNfqwsConfig(
    [
      'NFQWS_BASE_ARGS="--lua-init=@/opt/etc/nfqws2/lua/zapret-lib.lua --blob=demo:@/opt/etc/nfqws2/blobs/test.bin"',
      'NFQWS_ARGS="--hostlist=/opt/etc/nfqws2/lists/user.list --hostlist=/opt/etc/nfqws2/lists/user.list"',
      'NFQWS_ARGS_CUSTOM="--hostlist=/elsewhere/unknown.list --ipset=/opt/etc/nfqws2/lists/ipset_do.list"',
    ].join("\n")
  )
  expect(strategyFiles(base)).toEqual([
    "lua/zapret-lib.lua",
    "blobs/test.bin",
    "lists/user.list",
    "lists/ipset_do.list",
  ])
  expect(neededLists(base)).toEqual(["ipset_do.list"])
  expect(
    strategyFiles({
      ...base,
      NFQWS_ARGS:
        "--lua-desync=fake:blob=+8@/opt/etc/nfqws2/blobs/inline.bin:repeats=5",
    })
  ).toContain("blobs/inline.bin")
})

const form = parseNfqwsConfig(
  'TCP_PORTS=443,853\nUDP_PORTS=443\nNFQWS_ARGS_CUSTOM="--filter-tcp=853 --new=discord_voice --filter-udp=50000"\n'
)
test("31 independent presets preserve both local profiles and port 853", () => {
  expect(catalog.presets).toHaveLength(31)
  for (const preset of [catalog.defaultPreset, ...catalog.presets]) {
    for (const block of blocks) {
      const next = compose(form, { [block]: preset })
      expect(next.NFQWS_ARGS_CUSTOM.startsWith(form.NFQWS_ARGS_CUSTOM)).toBe(
        true
      )
      expect(next.TCP_PORTS).toContain("853")
      for (const name of neededLists(next))
        expect(listSources[name]).toBeDefined()
      const rendered = formatNfqwsConfig("", next)
      expect(parseNfqwsConfig(rendered)[block].trim()).toEqual(
        next[block]
          .split("\n")
          .map((x) => x.trimStart())
          .join("\n")
          .trim()
      )
    }
  }
})
test("a block never changes the global fastpath setting", () => {
  const preset = {
    ...catalog.defaultPreset,
    base: "--fastpath-workaround=auto",
  }
  for (const base of ["", "--fastpath-workaround=off"]) {
    expect(
      compose({ ...form, NFQWS_BASE_ARGS: base }, { NFQWS_ARGS: preset })
        .NFQWS_BASE_ARGS
    ).toBe(base)
  }
})

test("keeping all blocks leaves even noncanonical local port order untouched", () => {
  const local = { ...form, TCP_PORTS: "853,443" }
  expect(compose(local, {})).toEqual(local)
})

test("multiport slots, ranges and config round trip", () => {
  expect(mergePorts(["10-20,21:25,11,443"])).toBe("10:25,443")
  expect(() => mergePorts(["0:443"])).toThrow()
  expect(() =>
    mergePorts(Array.from({ length: 16 }, (_, i) => String(i * 2 + 1)))
  ).toThrow()
  const source = 'NFQWS_ARGS="first\nsecond"\nISP_INTERFACE="wan0"\n'
  const next = formatNfqwsConfig(source, {
    ...parseNfqwsConfig(source),
    NFQWS_ARGS: "new",
  })
  expect(next).not.toContain("second")
  expect(next).toContain('ISP_INTERFACE="wan0"')
})
test("merging twice keeps one copy and refuses a conflicting named Discord profile", () => {
  const custom = (text: string) => ({
    ...catalog.defaultPreset,
    base: "",
    args: { ...catalog.defaultPreset.args, NFQWS_ARGS_CUSTOM: text },
  })
  const picks = { NFQWS_ARGS_CUSTOM: custom("--new=added --filter-udp=80") }
  const first = compose(form, picks)
  expect(first.NFQWS_ARGS_CUSTOM).toContain("--new=added --filter-udp=80")
  expect(compose(first, picks)).toEqual(first)
  expect(() =>
    compose(form, {
      NFQWS_ARGS_CUSTOM: custom("--new=discord_voice --filter-udp=9"),
    })
  ).toThrow("--new=discord_voice")
})
test("adding the managed reporter to a stock base keeps its package identity", () => {
  const writable = "--writable=/var/run/keen-pbr-nfqws"
  const reporter =
    "--lua-init=@/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua"
  const picked = {
    ...catalog.defaultPreset,
    base:
      writable + " --lua-init=@/opt/etc/nfqws2/lua/zapret-lib.lua " + reporter,
  }
  const raw = formatNfqwsConfig("", compose(form, { NFQWS_ARGS: picked }))
  expect(raw).toContain('NFQWS_BASE_ARGS="' + writable + " ")
  expect(raw).toContain("\n                 " + reporter)
})
test("selective list merge retains comments and local entries", () => {
  const old = "# my list\nKeep.example\nlocal.example"
  const diff = listDifference(
    old,
    "keep.example # old\nnew.example\nother.example"
  )
  expect(diff.local).toEqual(["local.example"])
  expect(diff.add).toEqual(["new.example", "other.example"])
  expect(appendEntries(old, diff.add.slice(0, 1))).toEqual(
    old + "\nnew.example\n"
  )
})

const all = [catalog.defaultPreset, ...catalog.presets]
const presetById = (id: string) => all.find((p) => p.id === id)!
const files = fileInventory([
  "lua/zapret-lib.lua.gz",
  "lua/zapret-antidpi.lua",
  "lua/zapret-auto.lua",
  "blobs/quic_initial.bin",
])
test("quic_upgrade depends on the selected block, not the package version or preset", () => {
  const requiring = []
  for (const preset of all)
    for (const key of blocks) {
      const next = compose(form, { [key]: preset })
      const upgrade = strategyFiles(next).includes("lua/quic-upgrade.lua")
      if (upgrade) {
        expect(key).toBe("NFQWS_ARGS_QUIC")
        requiring.push(preset.id)
      }
    }
  expect(requiring.sort()).toEqual([
    "alt13",
    "alt7",
    "fake_tls_auto_alt3",
    "fake_tls_auto_alt4",
  ])
  const alt7 = presetById("alt7")
  const [unavailable] = blockOptions([alt7], "NFQWS_ARGS_QUIC", files)
  expect(unavailable.missing).toEqual(["lua/quic-upgrade.lua"])
  for (const suffix of ["", ".gz"]) {
    const upgraded = fileInventory([
      ...files.available,
      "lua/quic-upgrade.lua" + suffix,
    ])
    expect(
      blockOptions([alt7], "NFQWS_ARGS_QUIC", upgraded)[0].missing
    ).toEqual([])
    const next = compose(form, { NFQWS_ARGS_QUIC: alt7 })
    expect(missingAssets(strategyFiles(next), upgraded)).toEqual([])
    expect(next.NFQWS_BASE_ARGS).not.toContain("tls_clienthello")
    expect(next.NFQWS_BASE_ARGS).not.toContain("lua.gz")
  }
})
test("preflight distinguishes user lists from available and installable lists", () => {
  expect(unlistedDependencies(
    ["lists/my.list", "lists/known.list", "lists/ipset_do.list", "lua/extra.lua"],
    fileInventory(["lists/known.list"])
  )).toEqual(["lists/my.list"])
})

test("unknown blob inventory is not evidence that blobs are missing", () => {
  const paths = ["lua/test.lua", "blobs/one.bin", "lists/optional.list"]
  expect(
    missingAssets(paths, fileInventory(["lua/test.lua.gz", "blobs/one.bin.gz"]))
  ).toEqual(["blobs/one.bin"])
  expect(missingAssets(paths, fileInventory([], false))).toEqual([
    "lua/test.lua",
  ])
})

test("equivalent blocks collapse without losing selection or hiding a different file binding", () => {
  const alt7 = presetById("alt7")
  const same = {
    ...alt7,
    id: "same",
    args: {
      ...alt7.args,
      NFQWS_ARGS_QUIC: "# comment\n" + alt7.args.NFQWS_ARGS_QUIC,
    },
  }
  const other = {
    ...alt7,
    id: "other",
    base: alt7.base.replace("quic_initial.bin", "new.bin"),
  }
  const choices = [alt7, same, other]
  const grouped = blockOptions(choices, "NFQWS_ARGS_QUIC", files, "same")
  expect(grouped.map((row) => [row.preset.id, row.alternatives])).toEqual([
    ["same", 1],
    ["other", 0],
  ])
  expect(grouped[1].missing).toContain("blobs/new.bin")
  expect(
    blockOptions(choices, "NFQWS_ARGS_QUIC", files, "same", true)
  ).toHaveLength(3)
  const udp = blockOptions(all, "NFQWS_ARGS_UDP", files, "alt4_mod")
  expect(udp).toHaveLength(14)
  expect(udp.find((row) => row.preset.id === "alt4_mod")?.alternatives).toBe(17)
  const reversed = {
    ...alt7,
    id: "different Lua order",
    base: alt7.base.split("\n").reverse().join("\n"),
  }
  expect(blockOptions([alt7, reversed], "NFQWS_ARGS_QUIC", files)).toHaveLength(
    2
  )
})
test("unused bindings, comments and --skip cannot import or conflict with aliases from another block", () => {
  const tcp = {
    ...catalog.defaultPreset,
    base: "--blob=one:@/opt/etc/nfqws2/blobs/one.bin\n--blob=two:@/opt/etc/nfqws2/blobs/other.bin\n--lua-init=@/opt/etc/nfqws2/lua/quic-upgrade.lua",
    args: {
      ...catalog.defaultPreset.args,
      NFQWS_ARGS:
        "--filter-tcp=443 --lua-desync=fake:blob=one # --lua-desync=quic_upgrade\n--new=off --skip --lua-desync=fake:blob=two",
    },
  }
  const quic = {
    ...tcp,
    base: "--blob=two:@/opt/etc/nfqws2/blobs/two.bin",
    args: {
      ...tcp.args,
      NFQWS_ARGS_QUIC: "--filter-udp=443 --lua-desync=fake:blob=two",
    },
  }
  const next = compose(form, { NFQWS_ARGS: tcp, NFQWS_ARGS_QUIC: quic })
  expect(strategyFiles(next)).toEqual(["blobs/one.bin", "blobs/two.bin"])
  expect(() =>
    compose(form, {
      NFQWS_ARGS: {
        ...tcp,
        args: { ...tcp.args, NFQWS_ARGS: "--lua-desync=fake:blob=two" },
      },
      NFQWS_ARGS_QUIC: quic,
    })
  ).toThrow("--blob=two")
  expect(() =>
    compose(form, {
      NFQWS_ARGS: {
        ...tcp,
        base: "--lua-init=@/opt/etc/nfqws2/lua/unrecognized.lua",
      },
    })
  ).toThrow("unrecognized.lua")
})
test("alt5 preserves the local cache policy, comments and compressed declarations", () => {
  const local = {
    ...form,
    NFQWS_BASE_ARGS:
      "--ipcache-lifetime=600\n# keep me\n--lua-init=@/opt/etc/nfqws2/lua/zapret-lib.lua.gz",
  }
  const next = compose(local, { NFQWS_ARGS: presetById("alt5") })
  expect(next.NFQWS_BASE_ARGS.startsWith(local.NFQWS_BASE_ARGS)).toBe(true)
  expect(next.NFQWS_BASE_ARGS).not.toContain("--ipcache-lifetime=86400")
  expect(next.NFQWS_BASE_ARGS.match(/zapret-lib/g)).toHaveLength(1)
})

test("the new presets retain the real Discord and DNS rules, their order, and the DNS switch", () => {
  for (const name of [
    "1.5.2 01 safe",
    "1.5.2 02 balanced",
    "1.5.2 03 max",
    "1.5.2 ver8 max aggressive",
  ]) {
    const source = readFileSync(
      join(
        import.meta.dir,
        "../../packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies",
        name,
        "nfqws2.conf"
      ),
      "utf8"
    )
    const original = parseNfqwsConfig(source)
    if (name === "1.5.2 03 max")
      expect(original.NFQWS_ARGS_CUSTOM).toContain("--new=discord_udp_exp")
    for (const local of [original, toggleDnsPatch(original, false)]) {
      for (const preset of [
        catalog.defaultPreset,
        ...["alt14", "rtk_mmsk", "fake_tls_auto_alt4"].map(presetById),
      ]) {
        const picks = Object.fromEntries(blocks.map((key) => [key, preset]))
        const next = compose(local, picks)
        const rendered = parseNfqwsConfig(formatNfqwsConfig(source, next))
        expect(
          rendered.NFQWS_ARGS_CUSTOM.startsWith(
            local.NFQWS_ARGS_CUSTOM.trimEnd()
          )
        ).toBe(true)
        expect(
          rendered.NFQWS_BASE_ARGS.startsWith(local.NFQWS_BASE_ARGS.trimEnd())
        ).toBe(true)
        expect(rendered.TCP_PORTS.split(",")).toContain("853")
        expect(dnsPatchStatus(rendered)).toEqual(dnsPatchStatus(local))
        expect(compose(next, picks)).toEqual(next)
      }
    }
  }
})
