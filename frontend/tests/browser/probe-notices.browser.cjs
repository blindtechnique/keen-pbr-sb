// Bundle probe-notices.fixture.tsx to <output>/probe-notices.js, then run
// node tests/browser/probe-notices.browser.cjs <output>. No live router.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const path = require("node:path"),
  fs = require("node:fs"),
  assert = require("node:assert/strict")
const assets =
  process.env.FIXTURE_ASSETS || path.join(__dirname, "../../dist/assets")
const css = fs.readdirSync(assets).find((n) => n.endsWith(".css"))
async function run() {
  const browser = await chromium.launch({
    channel: process.env.PLAYWRIGHT_CHANNEL || "msedge",
    headless: true,
  })
  try {
    for (const width of [320, 1280]) {
      const page = await browser.newPage({ viewport: { width, height: 800 } })
      page.setDefaultTimeout(5000)
      const errors = [],
        writes = []
      page.on("pageerror", (err) => errors.push(err.message))
      const [main, reserve] = ["probe-batch:2:2:1", "probe-batch:3:0:1"]
      const state = {
        revision: 3,
        log_ids: [],
        update_ids: [],
        probe_notices: [
          { id: main, outbound: "AWG bound", domains: 2, ips: 1 },
          { id: reserve, outbound: "Reserve", domains: 0, ips: 1 },
        ],
      }
      const subscription = {
        id: "subscription:4",
        subscription_id: "example",
        name: "Test",
        kind: "expired",
      }
      await page.route("**/*", (route) => {
        const req = route.request(),
          url = new URL(req.url())
        if (url.origin !== "http://127.0.0.1") return route.abort()
        if (url.pathname === "/")
          return route.fulfill({
            contentType: "text/html",
            body: '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/app.css"><div id="root"></div><script type="module" src="/app.js"></script>',
          })
        if (url.pathname === "/app.css")
          return route.fulfill({ path: path.join(assets, css) })
        if (url.pathname === "/app.js")
          return route.fulfill({
            path: path.resolve(process.argv[2], "probe-notices.js"),
          })
        if (url.pathname === "/api/notifications")
          return route.fulfill({
            json: {
              lines: [
                "2026-09-05 12:00:00.000 [W] Tunnel probe routed 2 host(s) through 'vpn': private.test",
              ],
              line_ids: ["log:1"],
              state,
              subscription_notices: [subscription],
            },
          })
        if (url.pathname === "/api/notifications/dismiss") {
          const ack = req.postDataJSON()
          writes.push(ack)
          if (writes.length === 2)
            return route.fulfill({
              status: 500,
              json: { error: "write failed" },
            })
          state.revision++
          state.probe_notices = state.probe_notices.filter(
            (row) => !ack.update_ids.includes(row.id)
          )
          state.update_ids = ack.update_ids.filter(
            (id) => !id.startsWith("probe-batch:")
          )
          return route.fulfill({ json: state })
        }
        if (req.method() !== "GET") return route.abort()
        return route.fulfill({ json: {} })
      })
      await page.goto("http://127.0.0.1/")
      const bell = page.getByRole("button", {
        name: "Уведомления",
        exact: true,
      })
      const open = async () => {
        await bell.click()
        await page.locator("ul li").first().waitFor()
      }
      await open()
      const first = page.locator("li").filter({ hasText: "AWG bound" })
      await first
        .getByText("Направлено через AWG bound: 2 домена и 1 IP-адрес.")
        .waitFor()
      assert.equal(
        await page.getByText("Найдено пробой", { exact: true }).count(),
        2
      )
      assert(await first.evaluate((el) => el.scrollWidth <= el.clientWidth + 1))
      await page.keyboard.press("Escape")
      assert.deepEqual(writes, [])
      await open()
      await page.locator("a[href*='subscriptions']").click()
      await page.waitForURL(/transports/)
      await first.waitFor({ state: "hidden" })
      assert.deepEqual(writes, [])
      await open()
      await first.getByRole("link", { name: "Подробнее" }).click()
      await page.waitForURL(/nfqws\?tab=probe/)
      await first.waitFor({ state: "hidden" })
      await open()
      const second = page.locator("li").filter({ hasText: "Reserve" })
      await second.waitFor()
      assert.deepEqual(writes, [{ log_ids: [], update_ids: [main] }])
      await second
        .getByRole("button", { name: "Отметить как прочитанное" })
        .click()
      await page
        .getByText(/Не удалось отметить уведомление/)
        .first()
        .waitFor()
      assert(await second.isVisible())
      await second
        .getByRole("button", { name: "Отметить как прочитанное" })
        .click()
      await second.waitFor({ state: "hidden" })
      assert.deepEqual(writes[1], { log_ids: [], update_ids: [reserve] })
      assert.deepEqual(writes[2], writes[1])
      assert.equal(await page.locator("a[href*='subscriptions']").count(), 1)
      await page.getByRole("button", { name: "Очистить", exact: true }).click()
      await page
        .locator("a[href*='subscriptions']")
        .waitFor({ state: "hidden" })
      assert.deepEqual(writes[3], {
        log_ids: ["log:1"],
        update_ids: [subscription.id],
      })
      assert.deepEqual(errors, [])
      console.log(
        "PASS",
        width,
        "probe notices: open, close, subscription, details, failure, retry and clear"
      )
      await page.close()
    }
  } finally {
    await browser.close()
  }
}
run().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
