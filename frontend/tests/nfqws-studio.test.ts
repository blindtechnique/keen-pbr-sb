import { expect, test } from "bun:test"
import catalog from "@/data/nfqws/catalog.json"
import {
  appendEntries,
  blocks,
  compose,
  listDifference,
  mergePorts,
  neededLists,
  listSources,
} from "@/lib/nfqws-studio"
import { parseNfqwsConfig, formatNfqwsConfig } from "@/lib/nfqws-config"

const form = parseNfqwsConfig(
  'TCP_PORTS=443,853\nUDP_PORTS=443\nNFQWS_ARGS_CUSTOM="--filter-tcp=853 --new=discord_voice --filter-udp=50000"\n'
)
test("28 independent presets preserve both local profiles and port 853", () => {
  expect(catalog.presets).toHaveLength(28)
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
