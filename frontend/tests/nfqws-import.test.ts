import { expect, test } from "bun:test"
import { readdirSync, readFileSync } from "node:fs"
import {
  newStrategyNameAllowed,
  prepareNfqwsImport,
} from "../src/lib/nfqws-import"

test("import rewrites only old package references and keeps the private detector", () => {
  const old = "/opt/usr/share/keen-pbr/nfqws-"
  const privateLua = "/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua"
  const raw = `# --blob=b:@${old}blobs/note.bin\r\nNFQWS_BASE_ARGS="--lua-init=@${old}lua/zapret-lib.lua --blob=t:@${old}blobs/one.bin --lua-init=@${privateLua} --blob=t2:@/custom/file.bin"`
  const draft = prepareNfqwsImport(raw)!
  expect(draft.replacements).toHaveLength(2)
  expect(draft.content).toContain(
    "--lua-init=@/opt/etc/nfqws2/lua/zapret-lib.lua"
  )
  expect(draft.content).toContain("--blob=t:@/opt/etc/nfqws2/blobs/one.bin")
  expect(draft.content).toContain(privateLua)
  expect(draft.content).toContain("@/custom/file.bin")
  expect(draft.content).toContain(old + "blobs/note.bin")
  expect(prepareNfqwsImport(draft.content)?.replacements).toHaveLength(0)
  expect(prepareNfqwsImport("NFQWS_ARGS=\x00")).toBeNull()
  expect(prepareNfqwsImport("# NFQWS_ARGS=1")).toBeNull()
})

test("import and copy cannot overwrite an existing profile or draft", () => {
  for (const name of [
    "my8",
    "1.5.2 01 safe",
    "..",
    "a/b",
    "__proto__",
    "x".repeat(81),
  ]) {
    expect(newStrategyNameAllowed(name, ["my8", "1.5.2 01 safe"])).toBe(false)
  }
  expect(newStrategyNameAllowed("my8 (copy)", ["my8"])).toBe(true)
})

test("bundled strategies use the same directories as a stock nfqws2.conf", () => {
  const dir = new URL(
    "../../packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies/",
    import.meta.url
  )
  let total = 0
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue
    const config = readFileSync(
      new URL(entry.name + "/nfqws2.conf", dir),
      "utf8"
    )
    for (const [, path] of config.matchAll(/--blob=[\w.-]+:@([^\s"']+)/g)) {
      expect(path).toMatch(/^\/opt\/etc\/nfqws2\/blobs\/[\w.-]+$/)
    }
    for (const [, path] of config.matchAll(/--lua-init=@([^\s"']+)/g)) {
      if (path === "/opt/var/lib/keen-pbr/nfqws-rotator-telemetry-v1.lua")
        continue
      expect(path).toMatch(/^\/opt\/etc\/nfqws2\/lua\/[\w.-]+$/)
    }
    total++
  }
  expect(total).toBeGreaterThanOrEqual(34)
})
