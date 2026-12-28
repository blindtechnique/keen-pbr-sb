// After bun run build: bun build tests/browser/local-diagnostics.fixture.tsx --tsconfig-override tsconfig.app.json --outfile node_modules/.tmp/local-diagnostics.js
// Run with node tests/browser/local-diagnostics.browser.cjs. All requests are intercepted.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const assert = require("node:assert/strict")
const path = require("node:path")
const fs = require("node:fs")
const assets = path.resolve(__dirname, "../../dist/assets")
const css = fs.readdirSync(assets).find((name) => name.endsWith(".css"))
const origin = "http://127.0.0.1"
async function run() {
  const browser = await chromium.launch({
    channel: process.env.PLAYWRIGHT_CHANNEL || "msedge",
  })
  try {
    for (const width of [320, 1280]) {
      const page = await browser.newPage({
        viewport: { width, height: 800 },
        colorScheme: width === 320 ? "dark" : "light",
      })
      page.setDefaultTimeout(5000)
      const requests = [],
        errors = []
      page.on("pageerror", (e) => errors.push(e.message))
      await page.route("**/*", (route) => {
        const req = route.request(),
          url = new URL(req.url())
        if (url.origin !== origin) return route.abort()
        const pathname = url.pathname
        if (pathname === "/" || pathname === "/observer")
          return route.fulfill({
            contentType: "text/html",
            body: '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/app.css"><div id="root"></div><script type="module" src="/app.js"></script>',
          })
        if (pathname === "/app.css")
          return route.fulfill({ path: path.join(assets, css) })
        if (pathname === "/app.js")
          return route.fulfill({
            path: path.resolve(
              __dirname,
              "../../node_modules/.tmp/local-diagnostics.js"
            ),
          })
        if (req.resourceType() === "font")
          return route.fulfill({
            path: path.join(assets, path.basename(pathname)),
          })
        requests.push([req.method(), pathname, req.postDataJSON()])
        switch (pathname) {
          case "/api/observer":
            return route.fulfill({
              json: {
                service: "running",
                runtime: "running",
                draft: false,
                resolver: "healthy",
                version: "3.5.0-test",
                last_change: 1700000000,
                exits: { total: 9, healthy: 4, degraded: 1, unavailable: 2 },
              },
            })
          case "/api/config/history":
            return route.fulfill({
              json: [
                {
                  at: 1700000000,
                  sections: ["route"],
                  details: [
                    { section: "route", added: 2, modified: 3, removed: 1 },
                  ],
                },
              ],
            })
          case "/api/runtime/interfaces":
            return route.fulfill({
              json: {
                interfaces: [
                  {
                    name: "eth2",
                    admin_up: true,
                    ipv6_addresses: ["2001:4860::1/64"],
                  },
                ],
              },
            })
          case "/api/runtime/interfaces/ipv6-check":
            return route.fulfill({
              json: {
                interface_name: "eth2",
                attempts: [
                  {
                    address: "2606:4700:4700::1111",
                    protocol: "doh",
                    result: "connected",
                    tls: true,
                    dns: true,
                    elapsed_ms: 34,
                  },
                  {
                    address: "2001:4860:4860::8888",
                    protocol: "http3",
                    result: "unsupported",
                    elapsed_ms: 0,
                  },
                ],
              },
            })
          default:
            return route.abort()
        }
      })
      const fit = async () =>
        assert.ok(
          await page.evaluate(
            () => document.documentElement.scrollWidth <= innerWidth
          ),
          "overflow " + width
        )
      await page.goto(origin + "/observer")
      await page.getByText(/Нет данных: 2/).waitFor()
      await fit()
      assert.deepEqual(
        requests.map((r) => r[1]),
        ["/api/observer"]
      )
      await page.goto(origin)
      await page.locator("summary").click()
      await page.getByText(/Изменено: 3/).waitFor()
      await page.getByText("Проверить IPv6 на WAN").click()
      assert.equal(requests.filter((r) => r[0] === "POST").length, 0)
      await page.getByText("Проверить DoH и HTTP/3").click()
      await page.getByText(/В сборке нет поддержки/).waitFor()
      assert.deepEqual(
        requests.filter((r) => r[0] === "POST"),
        [
          [
            "POST",
            "/api/runtime/interfaces/ipv6-check",
            { interface_name: "eth2", extended: true },
          ],
        ]
      )
      await fit()
      assert.deepEqual(errors, [])
      console.log(
        "PASS",
        width,
        "observer privacy, history, explicit IPv6 and HTTP/3 fallback notice"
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
