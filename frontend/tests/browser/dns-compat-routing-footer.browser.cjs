// After bun run build: node --test tests/browser/dns-compat-routing-footer.browser.cjs
// Like the nfqws browser smoke, PLAYWRIGHT_MODULE may point to a shared install.
const assert = require("node:assert/strict")
const path = require("node:path")
const { after, before, test } = require("node:test")
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")

const dist = process.env.KPBR_TEST_DIST
  ? path.resolve(process.env.KPBR_TEST_DIST)
  : path.resolve(__dirname, "../../dist")
const origin = "http://127.0.0.1:12129"
let browser
before(async () => {
  browser = await chromium.launch({
    channel: process.env.PLAYWRIGHT_CHANNEL || "msedge",
  })
})
after(() => browser?.close())

async function fixture(
  t,
  { legacy = false, loggedIn = true, mobile = false, assignedDns = false } = {}
) {
  const context = await browser.newContext({
    locale: "ru-RU",
    serviceWorkers: "block",
    isMobile: mobile,
    hasTouch: mobile,
  })
  t.after(() => context.close())
  const page = await context.newPage()
  page.setDefaultTimeout(6500)
  const errors = []
  const writes = []
  page.on("pageerror", (error) => errors.push(error.message))
  let isDraft = false
  let config = {
    lists: { sites: { domains: ["example.invalid"] } },
    outbounds: [{ tag: "vpn", type: "interface", interface: "nwg0" }],
    route: {
      rules: [
        {
          id: "local_rule",
          display_name: "Тестовое правило",
          list: ["sites"],
          outbound: "vpn",
        },
      ],
    },
    dns: {
      servers: [
        { tag: "primary", address: assignedDns ? "9.9.9.9" : "192.0.2.53" },
        ...(assignedDns
          ? [
              {
                tag: "secure",
                display_name: "Защищённый",
                type: "doh",
                address: "https://dns.example/query?account=demo",
                ips: ["9.9.9.9"],
              },
            ]
          : []),
      ],
      fallback: ["primary"],
      rules: Array.from({ length: 7 }, (_, i) => ({
        id: "dns_" + i,
        list: ["sites"],
        enabled: null,
        ...(legacy
          ? { server: "primary", servers: null }
          : { servers: ["primary"] }),
      })),
    },
  }
  // Every request is fulfilled locally; never forward a login, API call or asset request.
  await context.route("**/*", async (route) => {
    const req = route.request()
    const url = new URL(req.url())
    if (url.origin !== origin) return route.abort()
    const endpoint = url.pathname
    const json = (body, status = 200) => route.fulfill({ status, json: body })
    if (endpoint === "/api/auth/status")
      return json({ enabled: true, authenticated: loggedIn, provider: "local" })
    if (req.method() !== "GET") {
      // The shell checks nfqws updates with a read-only POST.
      if (
        endpoint === "/api/nfqws" &&
        req.postDataJSON()?.action === "check_update"
      )
        return json({ error: "No update source in fixture" }, 503)
      // The lists page reads its visible rows with POST, including when the editor closes.
      if (
        loggedIn &&
        endpoint === "/api/lists/query" &&
        req.method() === "POST"
      ) {
        const { limit = 50, offset = 0 } = req.postDataJSON()
        const rows = Object.entries(config.lists).map(([id, list]) => ({
          id,
          display_name: list.display_name,
          domain_count: list.domains?.length ?? 0,
          ipv4_count: 0,
          ipv6_count: 0,
        }))
        return json({
          items: rows.slice(offset, offset + limit),
          total: rows.length,
          filtered_total: rows.length,
          offset,
          limit,
          has_refreshable_lists: false,
          is_draft: isDraft,
          revision: (isDraft ? "2" : "1").repeat(64),
        })
      }
      if (
        loggedIn &&
        endpoint === "/api/config/dependencies" &&
        req.method() === "POST"
      )
        return json(
          { error: "Dependency preview not provided by fixture" },
          503
        )
      writes.push(endpoint)
      if (endpoint === "/api/auth/login" && req.method() === "POST") {
        loggedIn = true
        return json({ ok: true })
      }
      if (loggedIn && endpoint === "/api/config" && req.method() === "POST") {
        config = req.postDataJSON()
        isDraft = true
        return json({ status: "ok" })
      }
      return json({ error: "Unexpected write" }, 405)
    }
    if (endpoint.startsWith("/api/")) {
      if (!loggedIn) return json({ error: "unauthenticated" }, 401)
      if (endpoint === "/api/config")
        return json({
          config,
          is_draft: isDraft,
          revision: (isDraft ? "2" : "1").repeat(64),
          list_refresh_state: {},
        })
      if (endpoint === "/api/runtime/outbounds") return json({ outbounds: [] })
      if (endpoint === "/api/runtime/interfaces")
        return json({ interfaces: [] })
      if (req.resourceType() === "eventsource")
        return route.fulfill({ status: 204 })
      return json({ error: "Not provided by fixture" }, 503)
    }
    const relative = endpoint.replace(/^\/+/, "")
    const file = path.resolve(
      dist,
      path.extname(relative) ? relative : "index.html"
    )
    if (!file.startsWith(dist + path.sep)) return route.abort()
    return route.fulfill({ path: file })
  })
  return { page, writes, errors }
}

test("existing observer session: reduced access, no private dashboard reads", async (t) => {
  const { page, errors } = await fixture(t, { mobile: true })
  const unexpected = []
  page.on("request", (req) => {
    const uri = new URL(req.url()).pathname
    if (
      uri.startsWith("/api/") &&
      !["/api/observer", "/api/auth/status"].includes(uri)
    )
      unexpected.push(uri)
  })
  await page.route("**/api/auth/status*", (r) =>
    r.fulfill({
      json: {
        enabled: true,
        provider: "local",
        authenticated: true,
        observer_available: true,
        observer_session: true,
      },
    })
  )
  await page.route("**/api/observer", (r) =>
    r.fulfill({
      json: { service: "running", resolver: "degraded", draft: true },
    })
  )
  await page.setViewportSize({ width: 320, height: 780 })
  await page.goto(origin + "/general")
  await page.getByText("DNS: Работает с ограничениями").waitFor()
  assert.equal(await page.locator("#client-dns-enforcement").count(), 0)
  assert.deepEqual(unexpected, [])
  assert.deepEqual(errors, [])
})

for (const internal of [false, true]) {
  const name = internal ? "internal" : "Keenetic"
  test(`login: ${name} opens the ordinary panel even when observer is available`, async (t) => {
    const { page, errors, writes } = await fixture(t, {
      loggedIn: false,
      mobile: internal,
    })
    let loggedIn = false
    await page.route("**/api/auth/status*", (route) =>
      route.fulfill({
        json: {
          enabled: true,
          authenticated: loggedIn,
          provider: "keenetic",
          trusted_local_connection: true,
          trusted_local_connection_generation: "12",
          trusted_local_connection_valid_for_seconds: 5,
          observer_available: true,
          internal_login_available: true,
        },
      })
    )
    const bodies = []
    page.on("request", (req) => {
      if (new URL(req.url()).pathname === "/api/auth/login") {
        bodies.push(req.postDataJSON())
        loggedIn = true
      }
    })
    await page.setViewportSize({ width: internal ? 320 : 1280, height: 800 })
    await page.goto(origin + "/general")
    const form = page.getByRole("form")
    await form.waitFor()
    if (internal) {
      await form.getByRole("button", { name: "Пароль keen-pbr", exact: true }).click()
    } else {
      await form.locator("#auth-username").fill("admin")
    }
    assert.equal(await form.getByRole("checkbox").count(), 0)
    await form.locator('input[type="password"]').fill("fixture-only")
    await form.locator('button[type="submit"]').click()
    await page.locator("#client-dns-enforcement").waitFor({ state: "attached" })
    assert.deepEqual(bodies, [
      internal
        ? { internal_password: "fixture-only" }
        : { username: "admin", password: "fixture-only" },
    ])
    assert.deepEqual(writes, ["/api/auth/login"])
    assert.deepEqual(errors, [])
  })
}

test("Traffic overview: manual snapshot, no configuration changes", async (t) => {
  const { page, errors, writes } = await fixture(t)
  const calls = []
  await page.route("**/api/connections/traffic", (r) => {
    calls.push(r.request().method())
    return r.fulfill({
      json: {
        snapshot_at: 1700000000,
        truncated: false,
        sources: [
          {
            source: "192.168.1.10",
            flows: 2,
            counted: 1,
            rx_bytes: "930",
            tx_bytes: "102",
          },
          { source: "fd00::10", flows: 1, counted: 0 },
        ],
      },
    })
  })
  await page.route("**/api/routing/counters", (r) => {
    calls.push(r.request().method())
    const side = {
      scope: "prerouting",
      status: "not_applicable",
      snapshot_at: 1700000000,
      total: 0,
      truncated: false,
      rules: [],
    }
    const row = {
      family: "ipv4",
      table: "raw",
      chain: "KeenPbrRaw_B",
      action: "mark",
      packets: "2",
    }
    return r.fulfill({
      json: {
        captured_at: 1700000000,
        truncated: false,
        unapplied_draft: false,
        total: 1,
        rules: [
          {
            rule_index: 0,
            name: "Daily",
            outbound: "vpn",
            outbound_name: "VPN",
            enabled: true,
            list_names: ["sites", "media"],
            ipv6: side,
            ipv4: {
              ...side,
              status: "observed",
              total: 2,
              rules: [
                { ...row, position: 1, set_name: "kpbr4S_sites", bytes: "120" },
                { ...row, position: 2, set_name: "kpbr4d_media", bytes: "111" },
              ],
            },
          },
        ],
      },
    })
  })
  await page.goto(origin + "/")
  await page
    .locator("summary")
    .filter({ hasText: "Расширенная диагностика" })
    .click()
  assert.deepEqual(calls, [])
  await page.getByRole("button", { name: "Снять показания" }).click()
  await page.getByText("↓ 930 Б · ↑ 102 Б", { exact: true }).waitFor()
  await page.getByText("Нет данных о байтах", { exact: true }).waitFor()
  const tabs = page.getByRole("tablist", { name: "Статистика трафика" })
  await tabs.getByRole("tab", { name: "Списки", exact: true }).click()
  const row = page.locator('[role="tabpanel"] li')
  await row
    .filter({ hasText: "sites" })
    .getByText("120 Б · пакетов: 2", { exact: true })
    .waitFor()
  await row
    .filter({ hasText: "media" })
    .getByText("111 Б · пакетов: 2", { exact: true })
    .waitFor()
  await tabs.getByRole("tab", { name: "Правила", exact: true }).click()
  await row
    .filter({ hasText: "Daily" })
    .getByText("231 Б · пакетов: 4", { exact: true })
    .waitFor()
  assert.deepEqual(calls, ["GET", "GET"])
  await page.route("**/api/connections/traffic/day", (r) => {
    calls.push(r.request().method())
    return r.fulfill({
      json: {
        date: "2026-01-03",
        since: 1700000000,
        updated: 1700000020,
        rules_at: 1700000000,
        partial: true,
        rules_partial: false,
        devices: [{ source: "fd00::7", rx_bytes: "701", tx_bytes: "301" }],
        lists: [{ name: "sites", bytes: "23", packets: "2" }],
        rules: [{ name: "Daily", bytes: "43", packets: "4" }],
      },
    })
  })
  await page.setViewportSize({ width: 360, height: 800 })
  await page.getByRole("button", { name: "За сегодня", exact: true }).click()
  await page.getByText("↓ 701 Б · ↑ 301 Б", { exact: true }).waitFor()
  await page.getByText(/Учтена только часть данных/).waitFor()
  await tabs.getByRole("tab", { name: "Списки", exact: true }).click()
  await page.getByText("23 Б · пакетов: 2", { exact: true }).waitFor()
  const dailyRules = tabs.getByRole("tab", { name: "Правила", exact: true })
  if (await dailyRules.isVisible()) await dailyRules.click()
  else {
    await tabs.getByRole("button", { name: /^Статистика трафика:/ }).click()
    await page
      .locator('[data-slot="popover-content"]')
      .getByRole("tab", { name: "Правила", exact: true })
      .click()
  }
  await page.getByText("43 Б · пакетов: 4", { exact: true }).waitFor()
  assert.deepEqual(calls, ["GET", "GET", "GET"])
  assert.deepEqual(writes, [])
  assert.deepEqual(errors, [])
})

test("DNS scope and settings history: edit and reload a targeted policy, no unrelated writes", async (t) => {
  const { page, errors, writes } = await fixture(t, {
    mobile: true,
    assignedDns: true,
  })
  const history = []
  await page.route("**/api/config/history", (r) => {
    history.push(r.request().method())
    return r.fulfill({ json: [{ at: 1700000000, sections: ["route", "dns"] }] })
  })
  await page.setViewportSize({ width: 360, height: 780 })
  await page.goto(origin + "/general")
  await page
    .getByText("Принудительно направлять DNS клиентов через роутер")
    .click()
  await page.getByText("Только для указанных IP-адресов").click()
  await page.locator("#dns-client-addresses").fill("192.168.1.10, fd00::10")
  const device = page.getByLabel("DNS · 192.168.1.10", { exact: true })
  await device.click()
  await page.getByRole("option", { name: /9\.9\.9\.9/ }).click()
  await page.getByText(/получит запросы без шифрования/).waitFor()
  assert.match(
    await page.getByLabel("DNS · fd00::10", { exact: true }).innerText(),
    /DNS роутера/
  )
  const encrypted = page.getByLabel("DNS · fd00::10", { exact: true })
  await encrypted.click()
  await page
    .getByRole("option", { name: "Защищённый · DoH", exact: true })
    .click()
  await page.getByText(/от роутера до сервера — по HTTPS/).waitFor()
  assert.equal(await page.getByText(/account=demo/).count(), 0)
  const post = page.waitForRequest(
    (req) =>
      req.method() === "POST" && new URL(req.url()).pathname === "/api/config"
  )
  await page.getByRole("button", { name: "Сохранить", exact: true }).click()
  assert.deepEqual(
    (await post).postDataJSON().dns.client_dns_enforcement.only_clients,
    ["192.168.1.10", "fd00::10"]
  )
  assert.deepEqual(
    (await post).postDataJSON().dns.client_dns_enforcement.device_servers,
    [
      { client: "192.168.1.10", server: "primary" },
      { client: "fd00::10", server: "secure" },
    ]
  )
  await page.reload()
  const input = page.locator("#dns-client-addresses")
  await input.waitFor()
  assert.equal(await input.inputValue(), "192.168.1.10, fd00::10")
  assert.match(await device.innerText(), /9\.9\.9\.9/)
  assert.match(await encrypted.innerText(), /Защищённый · DoH/)
  const bounds = await device.boundingBox()
  assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 360)
  const more = page.getByRole("button", { name: /^Разделы настроек:/ })
  if (await more.isVisible()) await more.click()
  await page.getByRole("tab", { name: "Обслуживание" }).click()
  assert.deepEqual(history, [])
  await page.getByText("История изменений настроек", { exact: true }).click()
  await page.getByText("Маршрутизация, DNS", { exact: true }).waitFor()
  assert.deepEqual(history, ["GET"])
  assert.deepEqual(writes, ["/api/config"])
  assert.deepEqual(errors, [])
})

test("login methods clear secrets and post only the chosen local credential", async (t) => {
  const { page, errors } = await fixture(t, { mobile: true, loggedIn: false })
  await page.route("**/api/auth/status*", (route) =>
    route.fulfill({
      json: {
        enabled: true,
        authenticated: false,
        provider: "keenetic",
        trusted_local_connection: true,
        trusted_local_connection_generation: "12",
        trusted_local_connection_valid_for_seconds: 5,
        entware_login_available: true,
        internal_login_available: true,
      },
    })
  )
  const posts = []
  await page.route("**/api/auth/login", (route) => {
    posts.push(route.request().postDataJSON())
    return route.fulfill({ status: 401, json: { error: "rejected" } })
  })
  await page.setViewportSize({ width: 320, height: 780 })
  await page.goto(origin)
  const login = page.getByRole("form")
  const password = login.locator('input[type="password"]')
  await password.fill("unused")
  for (const [name, key] of [
    ["Пароль root Entware", "entware_password"],
    ["Пароль keen-pbr", "internal_password"],
  ]) {
    const method = login.getByRole("button", { name, exact: true })
    await method.click()
    assert.equal(await password.inputValue(), "")
    await password.fill("fixture-only")
    const sent = page.waitForResponse((resp) =>
      resp.url().endsWith("/api/auth/login")
    )
    await login.getByRole("button", { name: "Войти", exact: true }).click()
    await sent
    assert.deepEqual(posts.at(-1), { [key]: "fixture-only" })
  }
  assert.equal(posts.length, 2)
  assert.deepEqual(errors, [])
})

test("dashboard: comparison and DNS help expand without an inner border", async (t) => {
  const { page, errors } = await fixture(t)
  await page.goto(origin)
  for (const name of [
    "Сравнить несколько адресов и путей",
    "Если правила по доменам работают не везде",
  ]) {
    const summary = page.locator("summary").filter({ hasText: name }).first()
    await summary.waitFor()
    for (const width of [1280, 360]) {
      await page.setViewportSize({ width, height: 800 })
      const border = await summary.evaluate((s) => {
        const d = getComputedStyle(s.closest("details"))
        return [d.borderLeftWidth, d.borderRightWidth, d.borderBottomWidth]
      })
      assert.deepEqual(border, ["0px", "0px", "0px"])
      await summary.click()
    }
  }
  assert.deepEqual(errors, [])
})

async function nfqwsSettingsFixture(t, mobile = false) {
  const { page, errors, writes } = await fixture(t, { mobile })
  const source = require("node:fs")
    .readFileSync(
      path.resolve(
        __dirname,
        "../../../packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies/1.5.2 ver8 max aggressive/nfqws2.conf"
      ),
      "utf8"
    )
    .replaceAll("\r\n", "\n")
  const actions = []
  await page.route("**/api/nfqws", (route) => {
    const req = route.request()
    const json = (data) => route.fulfill({ json: data })
    if (req.method() === "GET")
      return json({
        installed: true,
        running: true,
        process_running: true,
        queue_active: true,
        version: "1.5.2",
        active_strategy: "",
        blob_files: ["tls_clienthello.bin", "tls_google.bin"],
        strategies: [],
        rotator_state: { events: [] },
        files: [
          { category: "config", name: "nfqws2.conf", size: source.length },
        ],
      })
    const data = req.postDataJSON()
    if (data.action === "read_file") return json({ content: source })
    if (data.action === "check_update") return json({})
    actions.push(data)
    return json({ success: true, output: "" })
  })
  await page.goto(origin + "/nfqws")
  const tabs = page.getByRole("tablist", { name: "Разделы nfqws2" })
  return { page, tabs, source, actions, errors, writes }
}

async function mobileWanSettings(t) {
  const ui = await nfqwsSettingsFixture(t, true)
  const { page, tabs } = ui
  await page.setViewportSize({ width: 360, height: 800 })
  await tabs.waitFor()
  const settings = tabs.getByRole("tab", { name: "Настройки", exact: true })
  if (await settings.isVisible()) await settings.click()
  else {
    await tabs.getByRole("button", { name: /^Разделы nfqws2:/ }).click()
    await page
      .locator('[data-slot="popover-content"]')
      .getByRole("tab", { name: "Настройки", exact: true })
      .click()
  }
  await page
    .locator("summary")
    .filter({ hasText: "Расширенные параметры" })
    .first()
    .click()
  return ui
}

test("nfqws settings: WAN check is read-only and bound to the selected interface", async (t) => {
  const { page, errors, writes, actions } = await mobileWanSettings(t)
  await page.route("**/api/runtime/interfaces", (route) =>
    route.fulfill({
      json: {
        interfaces: [
          { name: "eth2", status: "up", ipv6_addresses: ["fe80::1/64"] },
          { name: "eth3", status: "up", ipv6_addresses: ["2a01:1234::2/64"] },
        ],
      },
    })
  )
  const probes = []
  await page.route("**/api/runtime/interfaces/ipv6-check", (r) => {
    probes.push([r.request().method(), r.request().postDataJSON()])
    return r.fulfill({
      json: {
        interface_name: "eth3",
        attempts: [
          {
            address: "2606:4700:4700::1111",
            result: "connected",
            elapsed_ms: 17,
          },
          {
            address: "2001:4860:4860::8888",
            result: "timeout",
            elapsed_ms: 1500,
          },
        ],
      },
    })
  })
  await page.getByRole("button", { name: "Проверить IPv6 на WAN" }).click()
  await page
    .getByText("eth3: есть глобальный IPv6-адрес", { exact: true })
    .waitFor()
  assert.deepEqual(probes, [])
  assert.equal(
    await page
      .getByRole("button", { name: "Проверить связь через eth2" })
      .count(),
    0
  )
  await page.getByRole("button", { name: "Проверить связь через eth3" }).click()
  await page.getByText(/Соединение установлено · 17 мс/).waitFor()
  await page.getByText(/Время ожидания истекло · 1500 мс/).waitFor()
  assert.deepEqual(probes, [["POST", { interface_name: "eth3" }]])
  assert.deepEqual(actions, [])
  assert.deepEqual(writes, [])
  assert.deepEqual(errors, [])
})

test("nfqws settings: undo and save just one blob on mobile", async (t) => {
  const { page, errors, writes, actions, source } = await mobileWanSettings(t)
  await page.locator("summary").filter({ hasText: "Активные blob" }).click()
  const file = page.locator("#blob-tls_clienthello")
  assert.equal(await file.innerText(), "tls_clienthello.bin")
  for (const name of [
    "tls_google.bin",
    "tls_clienthello.bin",
    "tls_google.bin",
  ]) {
    await file.click()
    await page.getByRole("option", { name, exact: true }).click()
    assert.equal(await file.innerText(), name)
    if (name === "tls_clienthello.bin")
      assert.equal(
        await page
          .getByRole("button", { name: "Сохранить и применить", exact: true })
          .count(),
        0
      )
  }
  assert.equal(actions.length, 0)
  const bounds = await file.boundingBox()
  assert.ok(bounds.x >= 0 && bounds.x + bounds.width <= 360)
  const restarted = page.waitForResponse(
    (r) =>
      r.url().endsWith("/api/nfqws") &&
      r.request().method() === "POST" &&
      r.request().postDataJSON().command === "restart"
  )
  await page
    .getByRole("button", { name: "Сохранить и применить", exact: true })
    .click()
  const confirm = page
    .locator('[role="dialog"], [role="alertdialog"]')
    .filter({ hasText: "Применить настройки nfqws2?" })
  await confirm.waitFor()
  assert.deepEqual(actions, [])
  await confirm
    .getByRole("button", { name: "Сохранить и применить", exact: true })
    .click()
  await restarted
  assert.deepEqual(
    actions.map((a) => a.action),
    ["save_file", "service"]
  )
  assert.equal(actions[0].expected, source)
  assert.equal(
    actions[0].content,
    source.replace("/blobs/tls_clienthello.bin", "/blobs/tls_google.bin")
  )
  assert.deepEqual(writes, [])
  assert.deepEqual(errors, [])
})

test("nfqws settings: registry is the default and the DNS switch only edits the DNS pair", async (t) => {
  const { page, tabs, source, actions, errors, writes } =
    await nfqwsSettingsFixture(t)
  await tabs.getByText("Найдено пробой", { exact: true }).first().click()
  const mode = page.locator("#tunnel-probe-mode")
  await mode.waitFor()
  assert.match(await mode.innerText(), /Antifilter/)
  await mode.click()
  await page.getByRole("option", { name: "Без сверки с реестром" }).click()
  assert.match(await mode.innerText(), /Без сверки/)
  await tabs.getByText("Настройки", { exact: true }).first().click()
  const check = page.getByRole("checkbox", { name: /Патч DoT/ })
  await check.waitFor()
  assert.equal(await check.isChecked(), true)
  await check.click()
  assert.equal(actions.length, 0)
  const restart = page.waitForResponse((resp) => {
    const r = resp.request()
    return (
      r.method() === "POST" &&
      r.url().endsWith("/api/nfqws") &&
      r.postDataJSON().command === "restart"
    )
  })
  await page
    .getByRole("button", { name: "Сохранить и применить", exact: true })
    .click()
  const confirm = page
    .locator('[role="dialog"], [role="alertdialog"]')
    .filter({ hasText: "Применить настройки nfqws2?" })
  await confirm.waitFor()
  assert.deepEqual(actions, [])
  await confirm
    .getByRole("button", { name: "Сохранить и применить", exact: true })
    .click()
  await restart
  assert.deepEqual(
    actions.map((a) => a.action),
    ["save_file", "service"]
  )
  assert.equal(actions[0].expected, source)
  assert.equal(actions[0].content.match(/ --skip/g)?.length, 2)
  assert.equal(actions[0].content.replaceAll(" --skip", ""), source)
  assert.deepEqual(writes, [])
  assert.deepEqual(errors, [])
})

test("the authenticated app mounts with seven legacy DNS rules from GET /api/config", async (t) => {
  const { page, writes, errors } = await fixture(t, {
    legacy: true,
    loggedIn: false,
  })
  await page.goto(origin)
  const login = page.getByRole("form")
  await login.locator('input[type="password"]').fill("fixture-only")
  await login.getByRole("button", { name: "Войти", exact: true }).click()
  try {
    // The rule is data from the config, not just a shell rendered before /api/config returns.
    await page
      .getByRole("link", { name: "Правила маршрутизации", exact: true })
      .first()
      .click()
    await page
      .getByText("Тестовое правило", { exact: true })
      .filter({ visible: true })
      .first()
      .waitFor()
  } finally {
    assert.deepEqual(errors, [])
  }
  assert.deepEqual(writes, ["/api/auth/login"])
})

test("Interfaces reconciles a saved VPN after reload without an import or false error", async (t) => {
  const { page, writes, errors } = await fixture(t)
  const key = "keen-pbr.native-wireguard-import-completion.v1"
  const plan = {
    version: 1,
    tag: "vpn",
    displayName: "Test VPN",
    createOutbound: true,
    autoStart: false,
    identity: {
      firmwareInterface: "Wireguard0",
      kernelInterface: "nwg0",
      kind: "amnezia_wireguard",
    },
  }
  const tracker = {
    tag: plan.tag,
    type: "native",
    interface: plan.identity.kernelInterface,
    display_name: plan.displayName,
    auto_start: false,
  }
  let visible = true
  await page.route("**/api/transports/config", (route) =>
    route.request().method() === "GET"
      ? route.fulfill({ json: visible ? [tracker] : [] })
      : route.fallback()
  )
  // The fixture has a matching saved outbound but no live NDMS inventory.
  // Model an unavailable snapshot explicitly, without HTTP retry backoff.
  await page.route("**/api/system/ndms/interfaces", (route) =>
    route.request().method() === "GET"
      ? route.fulfill({
          json: {
            available: false,
            interfaces: [],
            retained_deletions: [],
            required_guards: [],
            native_mutation_status: {
              observed_import_journal_state: "clean",
              observed_delete_journal_state: "clean",
            },
          },
        })
      : route.fallback()
  )
  const reopen = async () => {
    await page.evaluate(
      ([key, value]) => sessionStorage.setItem(key, value),
      [key, JSON.stringify(plan)]
    )
    await page.goto(origin + "/transports")
  }
  const cleared = () =>
    page.waitForFunction((key) => !sessionStorage.getItem(key), key, {
      timeout: 18000,
    })
  const warning = page.getByText(/Панель пока не подтвердила привязку VPN/)
  await page.goto(origin)
  await reopen()
  await cleared()
  assert.equal(await warning.count(), 0)

  // Missing evidence is not failure. Keep the plan and retry in place.
  visible = false
  await page.goto(origin)
  await reopen()
  const retry = page
    .getByRole("status")
    .filter({ hasText: plan.displayName })
    .getByRole("button", { name: "Повторить" })
  await retry.waitFor({ timeout: 60000 })
  assert.equal(await warning.count(), 0)
  assert.ok(await page.evaluate((key) => sessionStorage.getItem(key), key))
  visible = true
  await retry.click()
  await cleared()
  await retry.waitFor({ state: "hidden" })
  assert.equal(await warning.count(), 0)
  assert.deepEqual(errors, [])
  assert.deepEqual(writes, [])
})

test("device VPN: routing action fills the spare phone row and stays inline on desktop", async (t) => {
  const { page, errors, writes } = await fixture(t, { mobile: true })
  await page.addInitScript(() => localStorage.setItem("theme", "dark"))
  await page.setViewportSize({ width: 360, height: 800 })
  await page.goto(origin + "/device-vpn")
  const bar = page.locator("[data-page-action-bar]")
  const rules = bar.getByRole("button", { name: "Все правила маршрутизации" })
  await rules.waitFor()
  await page.evaluate(() => document.fonts.ready)
  for (const width of [320, 360, 390, 412, 639, 640, 1280]) {
    await page.setViewportSize({ width, height: 800 })
    const [add, all] = await bar.getByRole("button").evaluateAll((buttons) =>
      buttons.map((button) => {
        const { left, right, top, bottom } = button.getBoundingClientRect()
        return {
          left,
          right,
          top,
          bottom,
          overflow: button.scrollWidth - button.clientWidth,
        }
      })
    )
    const label = width + "px: " + JSON.stringify({ add, all })
    assert.ok(
      all.left >= 0 && all.right <= width + 1 && all.overflow <= 1,
      label
    )
    if (width < 640) {
      assert.ok(all.top >= add.bottom, label)
      assert.ok(Math.abs(all.left - add.left) <= 1, label)
      assert.ok(Math.abs(all.right - add.right) <= 1, label)
    } else {
      assert.ok(add.right < all.left && Math.abs(add.top - all.top) <= 1, label)
    }
  }
  await page.setViewportSize({ width: 360, height: 800 })
  if (process.env.DEVICE_VPN_SCREENSHOT)
    await page.screenshot({ path: process.env.DEVICE_VPN_SCREENSHOT })
  await rules.tap()
  await page.waitForURL(origin + "/routing-rules")
  assert.deepEqual(errors, [])
  assert.deepEqual(writes, [])
})

async function verifyEditorActions(t, editor) {
  const phone = await fixture(t, { mobile: true })
  const desktop = await fixture(t)
  const edit = editor.base + "/" + editor.id + "/edit"
  for (const [width, route, count] of [
    [320, edit, 3],
    [360, edit, 3],
    [390, edit, 3],
    [320, edit + "?view=page", 3],
    [320, editor.base + "/create", 2],
    [1280, edit, 3],
  ]) {
    const { page, writes } = width < 640 ? phone : desktop
    await page.setViewportSize({ width, height: width === 320 ? 568 : 800 })
    await page.goto(origin + route)
    const footer = page.locator("[data-upsert-actions]")
    await footer.scrollIntoViewIfNeeded()
    await page.evaluate(() => document.fonts.ready.then(() => undefined))
    const boxes = await footer
      .locator(":scope > button")
      .evaluateAll((buttons) =>
        buttons.map((button) => {
          const r = button.getBoundingClientRect()
          return {
            label: button.textContent.trim(),
            left: r.left,
            right: r.right,
            top: r.top,
            bottom: r.bottom,
            height: r.height,
            clipped: button.scrollWidth > button.clientWidth + 1,
          }
        })
      )
    const label = width + "px " + route + ": " + JSON.stringify(boxes)
    assert.deepEqual(
      boxes.map((b) => b.label),
      count === 3
        ? ["Удалить", "Отмена", editor.save]
        : ["Отмена", editor.create],
      label
    )
    assert.ok(
      boxes.every((b) => b.left >= 0 && b.right <= width + 1 && !b.clipped),
      label
    )
    if (width < 640) {
      const overflow = await footer.evaluate((element) => {
        const body =
          element.closest(".upsert-dialog-body") ?? document.documentElement
        return Math.max(
          element.scrollWidth - element.clientWidth,
          body.scrollWidth - body.clientWidth,
          document.documentElement.scrollWidth -
            document.documentElement.clientWidth
        )
      })
      assert.ok(overflow <= 1, label + " overflow=" + overflow)
      assert.ok(
        boxes.every((b) => b.height >= 44),
        label
      )
      assert.ok(boxes.at(-1).top >= boxes.at(-2).bottom, label)
      assert.ok(Math.abs(boxes.at(-1).left - boxes[0].left) <= 1, label)
      assert.ok(Math.abs(boxes.at(-1).right - boxes.at(-2).right) <= 1, label)
      if (count === 3) assert.ok(boxes[0].right < boxes[1].left, label)
    } else {
      assert.ok(
        boxes.every((b) => Math.abs(b.top - boxes[0].top) <= 1),
        label
      )
    }
    assert.ok(await footer.locator('button[type="submit"]').isDisabled())
    if (width === 360) {
      if (process.env[editor.screenshot])
        await page.screenshot({ path: process.env[editor.screenshot] })
      await footer.getByRole("button", { name: "Удалить", exact: true }).tap()
      await page
        .getByRole("dialog")
        .filter({
          has: page.getByRole("button", { name: "Отмена", exact: true }),
        })
        .last()
        .getByRole("button", { name: "Отмена", exact: true })
        .tap()
      await footer.getByRole("button", { name: "Отмена", exact: true }).tap()
      await page.waitForURL(origin + editor.back)
      assert.deepEqual(writes, [])
    } else if (width === 390) {
      await page.locator(editor.nameField).fill("Новое имя")
      const submitted = page.waitForRequest(
        (req) =>
          req.method() === "POST" &&
          new URL(req.url()).pathname === "/api/config"
      )
      await footer.getByRole("button", { name: editor.save, exact: true }).tap()
      const staged = (await submitted).postDataJSON()
      assert.equal(editor.savedName(staged), "Новое имя")
      await page.waitForURL(origin + editor.back)
    }
  }
  assert.deepEqual([...phone.errors, ...desktop.errors], [])
  assert.deepEqual(phone.writes, ["/api/config"])
  assert.deepEqual(desktop.writes, [])
}

for (const editor of [
  {
    base: "/routing-rules",
    back: "/routing-rules",
    id: "local_rule",
    nameField: "#routing-rule-display-name",
    save: "Сохранить правило",
    create: "Создать правило",
    savedName: (c) =>
      c.route.rules.length === 1 && c.route.rules[0].display_name,
    screenshot: "ROUTING_FOOTER_SCREENSHOT",
  },
  {
    base: "/lists",
    back: "/lists",
    id: "sites",
    nameField: "#list-display-name",
    save: "Сохранить список",
    create: "Создать список",
    savedName: (c) => c.lists.sites.display_name,
    screenshot: "LIST_FOOTER_SCREENSHOT",
  },
  {
    base: "/dns-servers",
    back: "/dns-servers",
    id: "primary",
    nameField: "#dns-server-display-name",
    save: "Сохранить DNS-сервер",
    create: "Создать DNS-сервер",
    savedName: (c) =>
      c.dns.servers.find((s) => s.tag === "primary")?.display_name,
    screenshot: "DNS_SERVER_FOOTER_SCREENSHOT",
  },
]) {
  test(
    editor.base +
      ": responsive actions, safe cancel/delete and single draft save",
    (t) => verifyEditorActions(t, editor)
  )
}
