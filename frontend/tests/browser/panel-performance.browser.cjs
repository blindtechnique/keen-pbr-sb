// Compare two Vite output directories with exactly the same offline session.
// node tests/browser/panel-performance.browser.cjs path/to/before [path/to/after]
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const origin = "http://127.0.0.1:18479"
const contentTypes = {
  ".css": "text/css",
  ".js": "text/javascript",
  ".html": "text/html",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
}

async function run(browser, dir) {
  const page = await browser.newPage({
    locale: "ru-RU",
    serviceWorkers: "block",
  })
  const errors = []
  const loaded = new Set()
  let login = false
  let ready = false
  let light = false
  page.on("pageerror", (e) => errors.push(e.message))
  page.setDefaultTimeout(7500)
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url())
    if (url.origin !== origin) return route.abort()
    const uri = url.pathname
    if (uri === "/api/auth/status") {
      ready = login
      return route.fulfill({
        json: { enabled: true, authenticated: login, provider: "local" },
      })
    }
    if (uri === "/api/auth/login") {
      login = true
      return route.fulfill({ json: { ok: true } })
    }
    if (uri.startsWith("/api/")) {
      if (!ready) errors.push("early API: " + uri)
      if (
        route.request().method() === "GET" &&
        ["/api/nfqws/service", "/api/nfqws"].includes(uri)
      ) {
        light = uri === "/api/nfqws/service"
        return route.fulfill({
          json: {
            installed: true,
            process_running: true,
            queue_active: true,
            running: true,
          },
        })
      }
      // Only shell readiness is timed. Never send real commands to a backend.
      return route.fulfill({ status: 503, json: { error: "offline fixture" } })
    }
    const filename = path.resolve(
      dir,
      uri === "/" ? "index.html" : uri.slice(1)
    )
    if (!filename.startsWith(dir + path.sep) || !fs.existsSync(filename)) {
      return route.fulfill({ status: 404 })
    }
    const ext = path.extname(filename)
    if (ext === ".js" || ext === ".css") loaded.add(filename)
    return route.fulfill({ path: filename, contentType: contentTypes[ext] })
  })
  const paint = () =>
    page.evaluate(
      () =>
        new Promise((resolve) => {
          requestAnimationFrame(() =>
            requestAnimationFrame(() => resolve(performance.now()))
          )
        })
    )
  const sizes = () =>
    Array.from(loaded).reduce(
      (totals, file) => {
        const data = fs.readFileSync(file)
        totals.raw += data.length
        totals.gzip += fs.statSync(file + ".gz").size
        return totals
      },
      { raw: 0, gzip: 0 }
    )
  try {
    const dashboard = page.waitForRequest(
      (request) =>
        request.method() === "GET" &&
        ["/api/nfqws", "/api/nfqws/service"].includes(
          new URL(request.url()).pathname
        )
    )
    await page.goto(origin)
    const password = page.locator("input[type=password]")
    await password.waitFor()
    const formMs = await paint()
    assert.equal(login, false)
    const initial = sizes()
    await password.fill("offline-fixture")
    const start = await page.evaluate(() => performance.now())
    await page.locator("button[type=submit]").click()
    await page.locator("#main-content").waitFor()
    await dashboard
    const shellMs = (await paint()) - start
    if (light) {
      const entries = await page.evaluate(() =>
        performance.getEntriesByType("measure").map((e) => e.name)
      )
      for (const name of ["keen-pbr:auth-status", "keen-pbr:login"]) {
        assert.equal(entries.filter((x) => x === name).length, 1)
      }
    }
    assert.ok(ready)
    assert.deepEqual(errors, [])
    return { formMs, shellMs, initial, shell: sizes(), light }
  } catch (error) {
    console.error(
      errors,
      (await page.locator("body").innerText()).slice(0, 160)
    )
    throw error
  } finally {
    await page.close()
  }
}

async function main() {
  const dirs = process.argv.slice(2).map((dir) => path.resolve(dir))
  assert.ok(dirs.length)
  const browser = await chromium.launch({
    channel: process.env.BROWSER_CHANNEL || "msedge",
  })
  try {
    const rows = dirs.map(() => [])
    for (let i = 0; i < 5; ++i) {
      for (const [j, dir] of dirs.entries())
        rows[j].push(await run(browser, dir))
    }
    rows.forEach((runs, i) => {
      const median = (key) =>
        Math.round(runs.map((run) => run[key]).sort((a, b) => a - b)[2])
      const assets = path.join(dirs[i], "assets")
      const files = fs
        .readdirSync(assets)
        .filter((name) => /\.(css|js)$/.test(name))
      const total = (suffix) =>
        files.reduce(
          (sum, file) =>
            sum + fs.statSync(path.join(assets, file + suffix)).size,
          0
        )
      console.log(path.basename(dirs[i]), {
        bundle: { files: files.length, raw: total(""), gzip: total(".gz") },
        ...runs[0],
        formMs: median("formMs"),
        shellMs: median("shellMs"),
      })
    })
  } finally {
    await browser.close()
  }
}
main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
