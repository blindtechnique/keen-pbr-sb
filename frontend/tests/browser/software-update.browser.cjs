// After bun run build in frontend:
// bun build tests/browser/software-update.fixture.tsx --tsconfig-override tsconfig.app.json --outfile node_modules/.tmp/software-update.js
// node tests/browser/software-update.browser.cjs (all requests are intercepted)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const assert = require("node:assert/strict")
const path = require("node:path")
const fs = require("node:fs")
const assets = path.resolve(__dirname, "../../dist/assets")
const css = fs.readdirSync(assets).find((name) => name.endsWith(".css"))
const version = "v3.5.0-20261213104530"
const idle = {
  running: false,
  phase: "completed",
  percent: 100,
  success: true,
  log: "old",
  updated_at: 100,
}
const busy = {
  running: true,
  phase: "installing",
  percent: 40,
  success: null,
  log: "fresh",
  updated_at: 101,
}
const storageKey = "keen-pbr-software-update-v1"

async function run() {
  const browser = await chromium.launch({
    channel: process.env.PLAYWRIGHT_CHANNEL || "msedge",
  })
  try {
    const page = await browser.newPage()
    page.setDefaultTimeout(7500)
    const errors = []
    let status = idle,
      snapshot = idle,
      checks = 0
    page.on("pageerror", (e) => errors.push(e.message))
    await page.addInitScript((version) => {
      window.__APP_VERSION__ = version
    }, version)
    await page.route("**/*", (route) => {
      const req = route.request()
      const url = new URL(req.url())
      if (url.origin === "http://127.0.0.1" && req.method() === "GET") {
        switch (url.pathname) {
          case "/":
            return route.fulfill({
              contentType: "text/html",
              body: '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/app.css"><div id="root"></div><script type="module" src="/app.js"></script>',
            })
          case "/app.css":
            return route.fulfill({ path: path.join(assets, css) })
          case "/app.js":
            return route.fulfill({
              path: path.resolve(
                __dirname,
                "../../node_modules/.tmp/software-update.js"
              ),
            })
          case "/api/system/update/transport":
            return route.fulfill({
              json: { outbound: "", options: [], options_available: true },
            })
          case "/api/system/update": {
            const body = { current: version, latest: version, ...snapshot }
            snapshot = status
            return route.fulfill({ json: body })
          }
          case "/api/system/update/status":
            checks++
            if (!status) return route.fulfill({ status: 503, json: {} })
            return route.fulfill({ json: status })
        }
      }
      if (req.resourceType() !== "font")
        errors.push(req.method() + " " + url.pathname)
      return route.abort()
    })
    const dialog = page.getByRole("dialog")
    const check = page.getByRole("button", { name: "Проверить обновления" })
    const ready = async () => {
      await page.getByText(version, { exact: true }).first().waitFor()
      await check.click({ trial: true })
      assert.equal(await dialog.count(), 0)
      assert.equal(
        await page.evaluate((k) => sessionStorage.getItem(k), storageKey),
        null
      )
    }
    await page.goto("http://127.0.0.1/")
    await ready()
    await page.evaluate(
      ([key, target]) =>
        sessionStorage.setItem(
          key,
          JSON.stringify({
            id: "legacy",
            kind: "update",
            target,
            startedAt: Date.now(),
            pollUntil: Date.now() + 60000,
            baselineUpdatedAt: 100,
            lastUpdatedAt: 100,
            accepted: true,
            observedRunning: false,
            phase: "preparing",
            percent: 0,
          })
        ),
      [storageKey, version]
    )
    await page.reload()
    await ready()
    // The full check began under a lock, but the installer finished before it returned.
    snapshot = { ...idle, running: true }
    await page.reload()
    await ready()
    assert.equal(checks, 1)
    // Even a nonterminal, busy snapshot must be verified by a local GET.
    // With no status, the dialog remains closed until the next successful poll.
    snapshot = busy
    status = null
    const unavailable = page.waitForResponse((r) => r.status() === 503)
    await page.reload()
    await unavailable
    await page.getByText(version, { exact: true }).first().waitFor()
    assert.equal(await dialog.count(), 0)
    status = busy
    await dialog.getByText("fresh").waitFor()
    await dialog.locator('[data-slot="dialog-close"]').click()
    await dialog.waitFor({ state: "hidden" })
    await page.waitForResponse((r) => r.url().endsWith("/update/status"))
    assert.equal(await dialog.count(), 0)
    status = snapshot = { ...idle, updated_at: 102 }
    await ready()
    assert.deepEqual(errors, [])
    console.log(
      "OK: idle, stale tab, SSH completion, 503, live update, dismissal and completion; only mocked GETs"
    )
  } finally {
    await browser.close()
  }
}
run().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
