// Run after bun run build. All requests are intercepted, including the read-only list queries.
// bun build tests/browser/probe-list.fixture.tsx --tsconfig-override tsconfig.app.json --outdir node_modules/.tmp
// node tests/browser/probe-list.browser.cjs
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const assert = require("node:assert/strict")
const path = require("node:path")
const fs = require("node:fs")
const assets = path.resolve(__dirname, "../../dist/assets")
const css = fs.readdirSync(assets).find((name) => name.endsWith(".css"))
const file = "/opt/etc/custom/hosts.lst"
const domains = ["one.test", "two.test", "192.0.2.3"]
const routed = ["a.test", "b.test", "c.test", "d.test", "e.test", "f.test"]
const list = { file, display_name: "Custom probe", domains }
const item = {
  id: "custom",
  file,
  display_name: list.display_name,
  domain_count: domains.length,
  ipv4_count: 0,
  ipv6_count: 0,
}

async function run() {
  const browser = await chromium.launch({
    channel: process.env.PLAYWRIGHT_CHANNEL || "msedge",
  })
  try {
    const page = await browser.newPage()
    page.setDefaultTimeout(5000)
    const errors = []
    let hosts = {
      available: true,
      list_name: item.id,
      list_file: file,
      routed,
      excluded: ["never.test"],
    }
    page.on("pageerror", (e) => errors.push(e.message))
    await page.route("**/*", (route) => {
      const req = route.request()
      const url = new URL(req.url())
      if (url.origin === "http://127.0.0.1") {
        switch (req.method() + " " + url.pathname) {
          case "GET /":
            return route.fulfill({
              contentType: "text/html",
              body: '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/app.css"><div id="root"></div><script type="module" src="/app.js"></script>',
            })
          case "GET /app.css":
            return route.fulfill({ path: path.join(assets, css) })
          case "GET /app.js":
            return route.fulfill({
              path: path.resolve(
                __dirname,
                "../../node_modules/.tmp/probe-list.fixture.js"
              ),
            })
          case "GET /api/config":
            return route.fulfill({
              json: {
                revision: "sample",
                is_draft: false,
                config: {
                  lists: { custom: list },
                  tunnel_probe: { list: item.id, enabled: true },
                  route: { rules: [] },
                  dns: { rules: [], servers: [] },
                  outbounds: [],
                },
              },
            })
          case "POST /api/config/dependencies":
            return route.fulfill({ json: { references: [] } })
          case "POST /api/lists/query":
            return route.fulfill({
              json: { total: 1, filtered_total: 1, items: [item] },
            })
          case "GET /api/tunnel-probe/hosts":
            return hosts
              ? route.fulfill({ json: hosts })
              : route.fulfill({ status: 503, json: {} })
        }
      }
      if (req.resourceType() !== "font")
        errors.push(req.method() + " " + url.pathname)
      return route.abort()
    })
    const open = async (view = "") => {
      await page.goto("http://127.0.0.1/" + view)
      await page.locator("#root > *").first().waitFor({ state: "attached" })
    }
    const visible = (text) =>
      page
        .getByText(text, { exact: true })
        .filter({ visible: true })
        .first()
        .waitFor()
    try {
      for (const width of [1440, 390]) {
        await page.setViewportSize({ width, height: 900 })
        await open()
        await visible("Доменов в файле: 6")
        await visible("В конфигурации: 3")
        assert.equal(await page.getByText("Не загружен").count(), 0)
      }
      await open("?settings")
      const summary = page.getByText("Уведённые адреса (6)", { exact: true })
      await summary.waitFor()
      assert.equal(
        await page.getByText("a.test", { exact: true }).isVisible(),
        false
      )
      await summary.focus()
      await page.keyboard.press("Enter")
      await visible("Доменов в файле: 6")
      await visible("a.test")
      await page.getByRole("button", { name: "Обновить данные" }).click()
      await visible("a.test")
      await open("?edit")
      await page.getByText("Доменов в файле: 6", { exact: true }).click()
      await page.getByText(routed.join(" "), { exact: true }).waitFor()
      assert.equal(
        await page.locator("#list-domains").inputValue(),
        domains.join("\n")
      )
      await page.locator("#list-file").fill("/opt/etc/changed.lst")
      await page.getByText("Доменов в файле: 6").waitFor({ state: "detached" })
      hosts = { ...hosts, routed: [] }
      await open()
      await visible("Доменов в файле: 0")
      hosts = null
      await open()
      await visible("Локальный файл")
      await visible("В конфигурации: 3")
      assert.equal(await page.getByText("Не загружен").count(), 0)
      assert.deepEqual(errors, [])
      console.log(
        "Probe file: desktop, mobile, settings, editor, draft, empty and unavailable OK"
      )
    } catch (error) {
      console.error(
        errors,
        (await page.locator("body").innerText()).slice(0, 1200)
      )
      throw error
    }
  } finally {
    await browser.close()
  }
}

run().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
