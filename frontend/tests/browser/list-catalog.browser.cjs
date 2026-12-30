// bun build tests/browser/list-catalog.fixture.tsx --target=browser --outdir=<output>
// node tests/browser/list-catalog.browser.cjs <output> [playwright module]
const { chromium } = require(process.argv[3] || "playwright")
const path = require("node:path"),
  fs = require("node:fs"),
  assert = require("node:assert/strict")
const assets =
  process.env.FIXTURE_ASSETS || path.join(__dirname, "../../dist/assets")
const css = fs.readdirSync(assets).find((n) => n.endsWith(".css"))
const preset = {
  id: "youtube",
  name: "YouTube",
  category: "media",
  engines: { dns: { domains: ["youtube.com"] } },
}
const config = {
  lists: {},
  route: { rules: [] },
  outbounds: [
    { tag: "wan", display_name: "WAN", type: "table", table: 254 },
    {
      tag: "awg",
      display_name: "AWG bound",
      type: "interface",
      interface: "wg0",
    },
  ],
  dns: {
    servers: [
      { tag: "router_dns", display_name: "Local DNS", address: "192.168.1.1" },
    ],
    rules: [],
  },
}
async function run() {
  const browser = await chromium.launch({
    channel: process.env.PLAYWRIGHT_CHANNEL || "msedge",
    headless: true,
  })
  const page = await browser.newPage()
  const writes = [],
    errors = [],
    previews = []
  let deferPreview, releasePreview
  const dialog = page.getByRole("dialog").last()
  const cancel = () =>
    dialog.getByRole("button", { name: "Отмена", exact: true }).click()
  const choose = async (id, name) => {
    await page.locator("#" + id).click()
    await page.getByRole("option", { name, exact: true }).click()
  }
  page.setDefaultTimeout(4000)
  page.on("pageerror", (error) => errors.push(String(error)))
  page.on("dialog", (dialog) => dialog.accept())
  try {
    await page.route("**/*", (route) => {
      const req = route.request(),
        url = new URL(req.url())
      if (url.hostname !== "127.0.0.1") return route.abort()
      const pathname = url.pathname
      if (req.isNavigationRequest())
        return route.fulfill({
          contentType: "text/html",
          body: '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/app.css"><div id="root"></div><script type="module" src="/app.js"></script>',
        })
      if (pathname === "/app.css")
        return route.fulfill({ path: path.join(assets, css) })
      if (pathname === "/app.js")
        return route.fulfill({
          path: path.resolve(process.argv[2], "list-catalog.fixture.js"),
        })
      if (pathname === "/api/setup/catalog/preview") {
        const { intent } = req.postDataJSON()
        previews.push(intent)
        if (deferPreview)
          return deferPreview.then(() =>
            route.fulfill({
              json: {
                summary: { mode: "none", lists: [] },
                warnings: [],
                base_revision: "a",
                candidate_revision: "old",
                preview_token: "old",
              },
            })
          )
        return route.fulfill({
          json: {
            summary: {
              mode: intent.mode,
              lists: [
                {
                  preset_id: "youtube",
                  technical_id: "youtube",
                  display_name: "YouTube",
                },
              ],
            },
            warnings: [],
            base_revision: "a",
            candidate_revision: "b",
            preview_token: "approved",
          },
        })
      }
      if (req.method() !== "GET") writes.push([pathname, req.postDataJSON()])
      if (pathname === "/api/config")
        return route.fulfill({
          json: { revision: "a", config, is_draft: false },
        })
      if (pathname.endsWith("/transports")) return route.fulfill({ json: [] })
      if (pathname.includes("/runtime/"))
        return route.fulfill({ json: { interfaces: [], outbounds: [] } })
      if (pathname === "/api/catalog")
        return route.fulfill({ json: { presets: [preset] } })
      return route.fulfill({ json: { ok: true } })
    })
    const button = (name) => page.getByRole("button", { name, exact: true })
    await page.goto("http://127.0.0.1/lists/create")
    await button("Выбрать из готовых").click()
    await page.getByText("YouTube", { exact: true }).click()
    await button("Добавить").click()
    const route = page.locator("#catalog-outbound")
    await route.waitFor()
    assert.match(await route.innerText(), /без маршрута/)
    await choose("catalog-outbound", "AWG bound")
    await choose("catalog-dns", "Local DNS")
    await choose("catalog-dns", "Не выбрано")
    await button("Проверить").click()
    await page.getByText("Настройка проверена").waitFor()
    assert.equal(previews.at(-1).outbound_tag, "awg")
    assert.equal(previews.at(-1).dns_mode, "none")
    await cancel()
    await route.waitFor({ state: "detached" })
    assert.deepEqual(writes, [])
    await button("Добавить").click()
    await route.waitFor()
    assert.match(await route.innerText(), /без маршрута/)
    await page.keyboard.press("Escape")
    await route.waitFor({ state: "detached" })
    assert.deepEqual(writes, [])
    deferPreview = new Promise((resolve) => {
      releasePreview = resolve
    })
    const pending = page.waitForRequest("**/api/setup/catalog/preview")
    await button("Добавить").click()
    await pending
    await cancel()
    await route.waitFor({ state: "detached" })
    releasePreview()
    deferPreview = null
    assert.deepEqual(writes, [])
    await button("Добавить").click()
    await choose("catalog-outbound", "AWG bound")
    await button("Проверить").click()
    await dialog.getByRole("button", { name: "Добавить", exact: true }).click()
    await dialog.waitFor({ state: "detached" })
    assert.equal(writes.length, 1)
    const [endpoint, body] = writes.pop()
    assert.equal(endpoint, "/api/setup/catalog/apply")
    assert.equal(body.preview_token, "approved")
    assert.deepEqual(body.intent, previews.at(-1))
    assert.equal(body.intent.outbound_tag, "awg")
    assert.equal(body.intent.dns_mode, "none")
    await page.goto("http://127.0.0.1/lists/create")
    await page.locator("#list-display-name").fill("Unsaved")
    await button("Отмена").click()
    await button("Не сохранять").click()
    await page.waitForURL("**/lists")
    assert.deepEqual(writes, [])
    await page.goto("http://127.0.0.1/lists/create")
    await page.locator("#list-display-name").fill("Test")
    await page.locator("#list-url").fill("https://example.com/domains.txt")
    assert.equal(
      await page.locator("#list-create-route-rule").isChecked(),
      false
    )
    assert.equal(await page.locator("#list-create-dns-rule").isChecked(), false)
    await button("Создать список").click()
    await page.waitForURL("**/lists")
    assert.equal(writes.length, 1)
    const [manualPath, manual] = writes.pop()
    assert.equal(manualPath, "/api/config")
    assert.deepEqual(manual.route.rules, [])
    assert.deepEqual(manual.dns.rules, [])
    await page.setViewportSize({ width: 360, height: 800 })
    await page.goto("http://127.0.0.1/lists/create")
    await page.locator("#list-display-name").fill("Videos")
    await page.locator("#list-url").fill("https://example.com/domains.txt")
    await page
      .getByText("Создать правило маршрутизации для этого списка", {
        exact: true,
      })
      .click()
    await page
      .getByRole("combobox")
      .filter({ hasText: "Выберите маршрут или группу" })
      .click()
    await page.getByRole("option", { name: /AWG bound/ }).click()
    await button("Создать список").click()
    await page.waitForURL("**/lists")
    assert.equal(writes.length, 1)
    const [, tunneled] = writes.pop()
    assert.equal(tunneled.route.rules.length, 1)
    assert.equal(tunneled.route.rules[0].outbound, "awg")
    assert.deepEqual(tunneled.route.rules[0].list, Object.keys(tunneled.lists))
    assert.deepEqual(tunneled.dns.rules, [])
    await page.goto("http://127.0.0.1/lists/create-advanced")
    await page.locator("#list-display-name").fill("Custom")
    await page.locator("#list-url").fill("https://example.com/domains.txt")
    await page
      .getByText("Назначить DNS-сервер для этого списка", { exact: true })
      .click()
    await page
      .getByRole("combobox")
      .filter({ hasText: "Выберите DNS-сервер" })
      .click()
    await page.getByRole("option", { name: "Local DNS", exact: true }).click()
    await button("Создать список").click()
    await page.waitForURL("**/lists")
    assert.equal(writes.length, 1)
    const [, advanced] = writes.pop()
    assert.equal(advanced.dns.rules.length, 1)
    assert.equal(advanced.dns.rules[0].server, "router_dns")
    assert.deepEqual(advanced.route.rules, [])
    config.lists.yt = { domains: ["youtube.com"] }
    config.route.rules = [
      {
        id: "former",
        outbound: "wan",
        list: ["yt"],
        enabled: false,
        display_name: "Old",
      },
      {
        id: "active",
        outbound: "awg",
        list: ["yt", "other"],
        enabled: true,
        display_name: "Active",
      },
    ]
    await page.goto("http://127.0.0.1/catalog")
    await page.getByText("YouTube", { exact: true }).click()
    await button("Настроить маршрут").click()
    await page.getByText(/Old.*выключено/).waitFor()
    await page.getByText(/Active.*общее правило/).click()
    await page.waitForURL("**/routing-rules/active/edit")
    assert.deepEqual(writes, [])
    assert.deepEqual(errors, [])
  } catch (error) {
    console.error(
      errors,
      writes,
      (await page.locator("body").innerText()).slice(0, 1200)
    )
    throw error
  } finally {
    await browser.close()
  }
}
run().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
