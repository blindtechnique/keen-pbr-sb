import { expect, test } from "bun:test"
import { gzipSync } from "node:zlib"
import { checkPanelBudget, panelLimits } from "../scripts/panel-budget"

const html =
  '<script src="/assets/root.js"></script><link href="/assets/site.css"><link rel="modulepreload" href="/assets/r.js">'
const files = new Map(
  [
    "root.js",
    "r.js",
    "site.css",
    "ru-abc.js",
    "en-abc.js",
    "lazy.js",
    "other.png",
  ].map((n, i) => ["assets/" + n, n.repeat(i + 1)] as const)
)

test("entry plus one language; lazy modules count only in total", () => {
  const data = [...files.values()].slice(0, 6)
  const gz = data.map((x) => gzipSync(x, { level: 9 }).length)
  expect(checkPanelBudget(html, files)).toEqual({
    loginGzip: gz[0] + gz[1] + gz[2] + Math.max(gz[3], gz[4]),
    allGzip: gz.reduce((a, b) => a + b),
    allRaw: Buffer.byteLength(data.join("")),
  })
})
for (const key of Object.keys(panelLimits)) {
  test("reports overflow: " + key, () =>
    expect(() =>
      checkPanelBudget(html, files, { ...panelLimits, [key]: 1 })
    ).toThrow(key)
  )
}
test("a missing entry does not silently pass", () => {
  expect(() => checkPanelBudget(html, new Map())).toThrow("entry")
})
