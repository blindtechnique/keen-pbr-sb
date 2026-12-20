// After bun run build: node --test tests/browser/dns-compat-routing-footer.browser.cjs
// Like the nfqws browser smoke, PLAYWRIGHT_MODULE may point to a shared install.
const assert = require("node:assert/strict")
const path = require("node:path")
const { after, before, test } = require("node:test")
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")

const dist = path.resolve(__dirname, "../../dist")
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
  { legacy = false, loggedIn = true, mobile = false } = {}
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
      servers: [{ tag: "primary", address: "192.0.2.53" }],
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
  const tabs = page.locator(".nfqws-tabs")
  return { page, tabs, source, actions, errors, writes }
}

test("nfqws settings: WAN check is read-only, undo and save just one blob on mobile", async (t) => {
  const { page, tabs, source, actions, errors, writes } =
    await nfqwsSettingsFixture(t, true)
  await page.setViewportSize({ width: 360, height: 800 })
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
  await tabs.getByText("Настройки", { exact: true }).first().click()
  await page
    .locator("summary")
    .filter({ hasText: "Расширенные параметры" })
    .first()
    .click()
  await page.getByRole("button", { name: "Проверить IPv6 на WAN" }).click()
  await page
    .getByText("eth3: есть глобальный IPv6-адрес", { exact: true })
    .waitFor()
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
