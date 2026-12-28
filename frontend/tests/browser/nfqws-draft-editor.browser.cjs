// Run from frontend after `bun run build` and bundling the sibling fixture to
// <output>/nfqws-draft-editor.js. Requires Playwright; PLAYWRIGHT_MODULE may
// point at an existing shared install. Uses only a loopback mock, never a router.
const http = require("node:http")
const fs = require("node:fs")
const path = require("node:path")
const assert = require("node:assert/strict")
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const output = path.resolve(process.argv[2])
const assets =
  process.env.FIXTURE_ASSETS || path.resolve(__dirname, "../../dist/assets")
const css = fs.readdirSync(assets).find((name) => name.endsWith(".css"))
// The fast CSS-only fixture omits the fonts imported by main.tsx. Use the
// same local faces as the app, even when dist/assets is not built.
const fontCss = fs.readFileSync(
  path.resolve(__dirname, "../../src/fonts.css"),
  "utf8"
)
const fixtureCss = fs.readFileSync(path.join(assets, css), "utf8")
const requests = []
const status = {
  installed: true,
  running: true,
  process_running: true,
  queue_active: true,
  version: "1.3.1",
  files: [],
  active_strategy: "saved",
  strategies: [
    "saved",
    ...Array.from({ length: 9 }, (_, i) => `custom-${i}`),
  ].map((name) => ({
    name,
    builtin: false,
    content: 'NFQWS_OPT="--filter-tcp=443"\n',
  })),
  rotator_state: {
    schema: 1,
    status: "warming",
    observed_at: null,
    truncated: false,
    pools: {},
  },
}
async function openTab(page, label) {
  const strip = page.getByRole("tablist", { name: "Разделы nfqws2" })
  const tab = strip.getByRole("tab", { name: label, exact: true })
  const popup = page.locator('[data-slot="popover-content"]')
  await popup.waitFor({ state: "hidden" })
  // After a reload, a not-yet-mounted tab is not an overflow tab.
  await strip.waitFor()
  if (await tab.isVisible()) await tab.click()
  else {
    await strip.getByRole("button", { name: "Разделы nfqws2: 3" }).click()
    await popup.getByRole("tab", { name: label, exact: true }).click()
    await popup.waitFor({ state: "hidden" })
  }
}
async function checkTabStrip(page, label) {
  const bar = page.getByRole("tablist", { name: "Разделы nfqws2" })
  const button = bar.getByRole("tab", {
    name: label,
    exact: true,
    selected: true,
  })
  const metrics = await button.evaluate(async (tab) => {
    const strip = tab.parentElement
    const indicator = strip.querySelector(".keen-tab-indicator")
    const buttons = Array.from(strip.querySelectorAll('[role="tab"]'))
    const rect = tab.getBoundingClientRect()
    const center = (el) => {
      const r = el.getBoundingClientRect()
      return r.left + r.width / 2
    }
    const mobile = matchMedia("(width < 640px)").matches
    await Promise.all(
      indicator.getAnimations().map((anim) => anim.finished.catch(() => {}))
    )
    return {
      width: innerWidth,
      visible: buttons.length,
      fits:
        strip.scrollWidth <= strip.clientWidth &&
        tab.scrollWidth <= tab.clientWidth &&
        buttons.every((b) => b.offsetTop === tab.offsetTop),
      underline:
        Math.abs(indicator.getBoundingClientRect().width - rect.width) <= 1,
      offset: Math.abs(center(indicator) - center(tab)),
      mobile,
    }
  })
  const detail = label + " " + JSON.stringify(metrics)
  assert.equal(metrics.visible, metrics.mobile ? 2 : 5, detail)
  assert.ok(metrics.fits && metrics.underline && metrics.offset <= 1, detail)

  // Hidden editors stay mounted to keep their drafts. Only the active
  // section should span the same page grid as the tab strip.
  const content = page
    .getByRole("tabpanel", { name: label, exact: true })
    .locator(":scope > div:visible")
  const [stripBox, contentBox] = await Promise.all([
    bar.boundingBox(),
    content.boundingBox(),
  ])
  assert.ok(stripBox && contentBox, detail)
  assert.ok(Math.abs(contentBox.x - stripBox.x) <= 1, detail)
  assert.ok(Math.abs(contentBox.width - stripBox.width) <= 1, detail)
}

async function checkMenu(browser, origin) {
  for (const width of [320, 390, 430]) {
    const page = await browser.newPage({ viewport: { width, height: 710 } })
    page.setDefaultTimeout(4500)
    await page.route("**/*", (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin || url.pathname.startsWith("/api/"))
        return route.abort()
      return route.continue()
    })
    page.on("pageerror", (e) => console.error("menu fixture", e.message))
    await page.goto(origin + "/?menu")
    await page.locator('[data-slot="sidebar-trigger"]').click()
    await page.getByText("Справка", { exact: true }).waitFor()
    if (width === 390)
      await page.evaluate(() => document.documentElement.classList.add("dark"))
    const main = page.locator('[data-slot="sidebar-content"]')
    const footer = page.locator('[data-slot="sidebar-footer"]')
    await page.waitForFunction(
      () =>
        getComputedStyle(document.querySelector('[data-slot="sidebar-footer"]'))
          .boxShadow !== "none"
    )
    assert.equal(
      await footer.evaluate((el) => getComputedStyle(el).borderTopWidth),
      "1px"
    )
    await page.screenshot({
      path: path.join(output, "menu-" + width + ".png"),
      animations: "disabled",
    })
    await main.evaluate((el) => (el.scrollTop = el.scrollHeight))
    await page.waitForFunction(
      () =>
        getComputedStyle(document.querySelector('[data-slot="sidebar-footer"]'))
          .boxShadow === "none"
    )
    assert.ok(await footer.evaluate((el) => el.scrollWidth <= el.clientWidth))
    await page.close()
  }
  console.log(
    "PASS sidebar: visible divider, scroll shadow and footer on narrow screens"
  )
}

async function checkSaveLabel(page, scope, name) {
  const button = scope.getByRole("button", {
    name: "Сохранить и применить",
    exact: true,
  })
  const original = page.viewportSize()
  await button.waitFor()
  for (const width of [320, 360, 390, 430]) {
    await page.setViewportSize({ width, height: original.height })
    await button.scrollIntoViewIfNeeded()
    const box = await button.evaluate((el) => {
      const r = el.getBoundingClientRect()
      const text = document.createRange()
      text.selectNodeContents(el)
      const bounds = text.getBoundingClientRect()
      const save = [...el.parentElement.querySelectorAll("button")].find(
        (other) => other !== el && other.textContent.trim().startsWith("Сохранить")
      )
      const peer = save?.getBoundingClientRect()
      return {
        aligned: !!peer && Math.abs(peer.left - r.left) < 1 &&
          Math.abs(peer.width - r.width) < 1 && Math.abs(peer.height - r.height) < 1 &&
          save.scrollWidth <= save.clientWidth + 1,
        full: r.left >= -1 && r.right <= innerWidth + 1,
        fits: bounds.left >= r.left - 1 && bounds.right <= r.right + 1 &&
          bounds.top >= r.top - 1 && bounds.bottom <= r.bottom + 1,
        width: r.width,
        height: r.height,
        overflow: el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1,
      }
    })
    assert.ok(box.full && box.fits && !box.overflow, name + " " + width + " " + JSON.stringify(box))
    if (name !== "confirmation")
      assert.ok(box.aligned, name + " " + width + " " + JSON.stringify(box))
    if (name === "settings" && (width === 320 || width === 390)) {
      await button.evaluate((el) => el.scrollIntoView({ block: "center" }))
      await page.screenshot({
        path: path.join(output, "nfqws-save-actions-" + width + ".png"),
        animations: "disabled",
      })
    }
  }
  await page.setViewportSize(original)
}

// Real page + in-memory files. The mock records every operation that might
// change the router, including writes that precede a failed restart.
async function checkNamedBuilder(browser, origin) {
  const page = await browser.newPage({ viewport: { width: 390, height: 900 } })
  page.setDefaultTimeout(5000)
  const errors = []
  page.on("pageerror", (e) => errors.push(e.message))
  const original =
    'TCP_PORTS=443,853\nUDP_PORTS=443\nNFQWS_ARGS="--filter-tcp=443"\nNFQWS_ARGS_CUSTOM="--filter-tcp=853 --new=discord_voice --filter-udp=50000"\n# my note\n'
  const saved = new Map([["current", original]])
  const writes = []
  let active = original
  let pending = false
  let failSave = true
  let failRestart = true
  const base = "1.5.2 ver1"
  await page.route("**/*", (route) => {
    const req = route.request()
    const url = new URL(req.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith("/api/")) return route.continue()
    const ok = (json) => route.fulfill({ json })
    if (url.pathname !== "/api/nfqws") {
      if (req.method() !== "GET") errors.push(url.pathname)
      return ok({})
    }
    if (req.method() === "GET")
      return ok({
        ...status,
        config_pending: pending,
        version: "1.6.2",
        files: [
          { category: "config", name: "nfqws2.conf", size: active.length },
        ],
        active_strategy:
          [...saved].find(([, content]) => content === active)?.[0] ?? "",
        strategies: [
          {
            name: base,
            builtin: true,
            overridden: false,
            content:
              'NFQWS_ARGS="--filter-tcp=80,443"\nNFQWS_ARGS_UDP="--filter-udp=444"\n',
          },
          ...[...saved].map(([name, content]) => ({
            name,
            content,
            builtin: false,
            overridden: false,
          })),
        ],
      })
    const body = req.postDataJSON()
    if (body.action === "read_file") return ok({ content: active })
    if (body.action === "check_update") return ok({ available: false })
    writes.push(body)
    if (body.action === "save_strategy") {
      if (failSave) {
        failSave = false
        return ok({ ok: false, error: "Unable to write" })
      }
      saved.set(body.name, body.content)
    } else if (
      body.action === "apply_strategy" ||
      body.action === "save_file"
    ) {
      active = body.content
      pending = body.action === "save_file"
    } else if (body.action === "service" && body.command === "restart") {
      if (failRestart) {
        failRestart = false
        return ok({ ok: false, error: "Restart failed" })
      }
      pending = false
    } else errors.push(body.action)
    return ok({ ok: true })
  })
  const button = (name, scope = page) =>
    scope.getByRole("button", { name, exact: true })
  const dialog = page.getByRole("dialog")
  const builder = page.locator("details").filter({
    has: page.locator("summary").filter({ hasText: "Конструктор стратегии" }),
  })
  const block = (key) =>
    builder
      .locator("label")
      .filter({ hasText: new RegExp("^" + key) })
      .locator("select")
  const name = dialog.getByRole("textbox")
  const named = button("Mine")
  await page.goto(origin + "/?profiles")
  await button("Конструктор стратегии").click()
  await block("TCP").selectOption(base)
  await openTab(page, "Настройки")
  await openTab(page, "Стратегии")
  assert.equal(await block("TCP").inputValue(), base)
  await button("Сохранить как стратегию").click()
  await name.fill("current")
  assert.ok(await button("Сохранить", dialog).isDisabled())
  await name.fill("Mine")
  await button("Отмена", dialog).click()
  assert.equal(writes.length, 0)
  for (const attempt of [1, 2]) {
    assert.equal(await block("TCP").inputValue(), base)
    await button("Сохранить как стратегию").click()
    await name.fill("Mine")
    await button("Сохранить", dialog).click()
    await dialog.waitFor({ state: "hidden" })
    await button("Сохранить как стратегию").waitFor({
      state: attempt === 1 ? "visible" : "hidden",
    })
  }
  await named.waitFor()
  assert.equal(active, original)
  assert.deepEqual(
    writes.map((r) => r.action),
    ["save_strategy", "save_strategy"]
  )
  assert.ok(writes.every((r) => r.create_only && r.name === "Mine"))
  assert.match(saved.get("Mine"), /filter-tcp=80,443/)
  assert.match(saved.get("Mine"), /853 --new=discord_voice/)
  assert.match(saved.get("Mine"), /# my note/)
  await page.reload()
  await named.click()
  await button("Конструктор стратегии").last().click()
  await block("UDP").selectOption(base)
  await checkSaveLabel(page, builder, "builder")
  await button("Сохранить и применить", builder).click()
  await dialog.getByText("Изменённые параметры").waitFor()
  await button("Отмена", dialog).click()
  assert.equal(writes.length, 2)
  assert.equal(await block("UDP").inputValue(), base)
  await button("Сохранить и применить", builder).click()
  await button("Сохранить и применить", dialog).click()
  await page
    .getByText(/Стратегия применена, служба nfqws2 перезапущена/)
    .waitFor()
  assert.deepEqual(
    writes.slice(2).map((r) => r.action),
    ["save_strategy", "apply_strategy"]
  )
  assert.equal(writes[2].expected, writes[1].content)
  assert.equal(writes[3].content, saved.get("Mine"))
  assert.match(active, /filter-udp=444/)
  await page.reload()
  await openTab(page, "Настройки")
  // A pre-existing custom port 853 entry must not be overwritten by the patch.
  const dns = page.getByRole("checkbox", { name: /Патч DoT/ })
  await dns.waitFor()
  assert.ok(await dns.isDisabled())
  await page
    .locator("summary")
    .filter({ hasText: "Расширенные параметры" })
    .click()
  const tcp = page
    .getByText("NFQWS_ARGS", { exact: true })
    .locator("../../..")
    .locator("textarea")
  await tcp.fill("--filter-tcp=443,8443")
  await checkSaveLabel(page, page, "settings")
  await button("Сохранить и применить").click()
  await dialog.getByText("Изменённые параметры").waitFor()
  await checkSaveLabel(page, dialog, "confirmation")
  await button("Отмена", dialog).click()
  assert.equal(writes.length, 4)
  assert.equal(await tcp.inputValue(), "--filter-tcp=443,8443")
  await button("Сохранить").click()
  await page
    .getByRole("status")
    .filter({ hasText: "Сохранено без применения" })
    .waitFor()
  assert.deepEqual(
    writes.slice(4).map((r) => r.action),
    ["save_file"]
  )
  await page.reload()
  await page.getByText("Сохранено в конфигурации").waitFor()
  await openTab(page, "Настройки")
  await button("Применить").click()
  await button("Применить", dialog).click()
  await button("Повторить применение").waitFor()
  await button("Повторить применение").click()
  await button("Применить", dialog).click()
  await page
    .getByRole("status")
    .filter({ hasText: "Сохранено без применения" })
    .waitFor({ state: "hidden" })
  assert.deepEqual(
    writes.slice(4).map((r) => r.action),
    ["save_file", "service", "service"]
  )
  assert.deepEqual(errors, [])
  await page.close()
  console.log(
    "PASS builder: name collision, cancelled/failed save, reload, edit, confirm, restart retry"
  )
}

async function checkProfiles(browser, origin) {
  const root = path.resolve(
    __dirname,
    "../../../packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies"
  )
  const profiles = fs
    .readdirSync(root)
    .filter((name) => fs.existsSync(path.join(root, name, "nfqws2.conf")))
    .map((name) => ({
      name,
      builtin: true,
      overridden: false,
      content: fs.readFileSync(path.join(root, name, "nfqws2.conf"), "utf8"),
    }))
  const active = profiles.find((p) => p.name === "1.5.2 02 balanced")
  assert.ok(active)
  for (const width of [320, 360, 1280]) {
    const page = await browser.newPage({ viewport: { width, height: 940 } })
    page.setDefaultTimeout(6000)
    const errors = []
    page.on("pageerror", (error) => {
      errors.push(error.message)
      console.error(error.stack || error.message)
    })
    await page.route("**/*", (route) => {
      const req = route.request()
      const url = new URL(req.url())
      if (url.origin !== origin) return route.abort()
      if (url.pathname === "/api/config" && req.method() === "GET")
        return route.fulfill({
          json: {
            revision: "sample",
            is_draft: false,
            config: {
              daemon: { ttl_bypass_enabled: true },
              outbounds: [],
              lists: {},
              tunnel_probe: { enabled: true, list: "found" },
            },
          },
        })
      if (url.pathname === "/api/tunnel-probe" && req.method() === "GET")
        return route.fulfill({
          json: {
            ever_ran: true,
            probed: 4,
            registry_status: "current",
            routed: ["found.example"],
            ip_observations: [
              {
                host: "example.test",
                address: "203.0.113.2",
                status: "unconfirmed",
                samples: 2,
                differences: 2,
                outbound: "vpn",
                observed_at_ms: 1797110670000,
              },
            ],
          },
        })
      if (url.pathname === "/api/tunnel-probe/hosts")
        return route.fulfill({
          json: {
            available: true,
            routed: ["found.example", "192.0.2.1"],
            excluded: [],
          },
        })
      if (url.pathname.startsWith("/api/") && url.pathname !== "/api/nfqws") {
        if (req.method() !== "GET")
          errors.push("unexpected write: " + url.pathname)
        if (url.pathname === "/api/runtime/outbounds")
          return route.fulfill({ json: { outbounds: [] } })
        if (url.pathname === "/api/transports")
          return route.fulfill({ json: [] })
        return route.fulfill({ status: 503, json: {} })
      }
      if (url.pathname !== "/api/nfqws") return route.continue()
      if (req.method() === "GET")
        return route.fulfill({
          json: {
            ...status,
            version: width < 640 ? "1.5.2" : "1.6.2",
            files: [
              {
                category: "config",
                name: "nfqws2.conf",
                size: active.content.length,
              },
              { category: "list", name: "user.list", size: 12 },
              { category: "lua", name: "example.lua", size: 15 },
            ],
            active_strategy: active.name,
            strategies: profiles,
          },
        })
      const { action, category } = req.postDataJSON()
      if (action === "read_file")
        return route.fulfill({
          json: {
            content:
              category === "list"
                ? "example.org\n"
                : category === "lua"
                  ? "-- demo script\n"
                  : active.content,
          },
        })
      if (action === "check_update")
        return route.fulfill({ json: { available: false } })
      errors.push("unexpected action: " + action)
      return route.abort()
    })
    await page.goto(origin + "/?profiles")
    if (width === 360)
      await page.evaluate(() => document.documentElement.classList.add("dark"))
    if (width === 1280) {
      // AppShell uses the white page canvas, not the dashboard background.
      assert.equal(
        await page.evaluate(
          () => getComputedStyle(document.body).backgroundColor
        ),
        "rgb(255, 255, 255)"
      )
    }
    const main = page.getByRole("button", { name: "Обслуживание", exact: true })
    await main.waitFor().catch(async (err) => {
      console.error(
        errors,
        (await page.locator("body").innerText()).slice(0, 320)
      )
      throw err
    })
    const version = page.getByText("Выбрать версию nfqws2", { exact: true })
    assert.equal(await version.isVisible(), false)
    const primary = ["1.5.2 01 safe", "1.5.2 02 balanced", "1.5.2 03 max"]
    const choices = page.locator("button[aria-pressed]").filter({
      hasText: /^(Осторожная|Сбалансированная|Максимальная)/,
    })
    const checkMark = async (index, expanded) => {
      const states = await choices.evaluateAll((items) =>
        items.map((button) => [
          button.getAttribute("aria-pressed"),
          button.getAttribute("aria-expanded"),
          button
            .querySelector("[aria-hidden]")
            ?.classList.contains("bg-primary"),
          button.textContent.includes("Применена"),
        ])
      )
      assert.deepEqual(
        states,
        primary.map((_, i) => [
          String(i === index),
          String(i === index && expanded),
          i === index,
          i === 1,
        ])
      )
    }
    await choices.nth(2).waitFor()
    await checkMark(1, false)
    await choices.nth(2).press("Enter")
    await checkMark(2, true)
    await choices.nth(2).press("Space")
    await checkMark(1, false)
    for (const [i, title] of [
      "Осторожная",
      "Сбалансированная",
      "Максимальная",
    ].entries()) {
      const pick = page.locator("button[aria-pressed]").filter({
        hasText: new RegExp("^" + title),
      })
      await pick.click()
      await checkMark(i, true)
      const review = page.getByRole("button", { name: "Сравнить", exact: true })
      if (i === 1) {
        assert.equal(await review.count(), 0)
      } else {
        if (i === 2) {
          await page.getByText(/работа звонков не гарантируется/).waitFor()
        }
        await review.click()
        const dialog = page.getByRole("dialog")
        await dialog.waitFor()
        assert.ok((await dialog.innerText()).includes("«" + title + "»"))
        await dialog.getByText("Изменённые параметры").waitFor()
        await page.keyboard.press("Escape")
        await dialog.waitFor({ state: "hidden" })
      }
      await page.getByRole("button", { name: "Подробнее", exact: true }).click()
      const breakdown = page.getByRole("radio", { name: "Разбор", exact: true })
      await breakdown.waitFor()
      await page.getByRole("radio", { name: "Текст", exact: true }).click()
      const raw = page.locator("textarea")
      await raw.waitFor()
      assert.equal(
        await raw.inputValue(),
        profiles
          .find((p) => p.name === primary[i])
          .content.replace(/\r\n/g, "\n")
      )
      if (i === 2) {
        await raw.scrollIntoViewIfNeeded()
        await page.screenshot({
          path: path.join(output, "nfqws-text-" + width + ".png"),
          animations: "disabled",
        })
      }
      await breakdown.click()
      await raw.waitFor({ state: "hidden" })
      await page.getByRole("button", { name: "Закрыть редактор" }).click()
      await page.getByRole("button", { name: "Сбросить выбор" }).click()
      await checkMark(1, false)
    }
    await main.click()
    await version.waitFor()
    await main.click()
    await version.waitFor({ state: "hidden" })
    const more = page
      .locator("details")
      .filter({ hasText: "Дополнительные стратегии (13)" })
    const rollback = page
      .locator("details")
      .filter({ hasText: "История и резервные копии (16)" })
    for (const [group, name] of [
      [more, "Версия 1"],
      [rollback, "Осторожная"],
    ]) {
      await group.waitFor()
      const row = group.getByRole("button", { name, exact: true })
      assert.equal(await row.isVisible(), false)
      await group.locator("summary").click()
      await row.waitFor()
      assert.equal(
        await group
          .getByRole("button", { name: primary[0], exact: true })
          .count(),
        0
      )
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth
        )
      )
      await group.locator("summary").click()
      assert.equal(await row.isVisible(), false)
    }
    await page.evaluate(() => window.scrollTo(0, 0))
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth
      )
    )
    assert.deepEqual(errors, [])
    if (width === 1280) {
      await page.mouse.move(0, 0)
      const loaded = await page.evaluate(async () => {
        await document.fonts.ready
        return (await document.fonts.load("400 14px Roboto", "Стратегии"))
          .length
      })
      assert.ok(
        loaded > 0,
        "desktop screenshot needs the panel's Cyrillic Roboto"
      )
    }
    await page.screenshot({
      path: path.join(output, "nfqws-profiles-" + width + ".png"),
      animations: "disabled",
    })
    const tabs = page.getByRole("tab")
    assert.equal(await tabs.count(), width < 640 ? 2 : 5)
    assert.ok(
      await tabs.evaluateAll((items) =>
        items.every((t) => t.scrollWidth <= t.clientWidth)
      )
    )
    await page.getByRole("tab", { name: "Стратегии", exact: true }).focus()
    await page.keyboard.press("End")
    await checkTabStrip(page, "Диагностика")
    await page.keyboard.press("Home")
    await checkTabStrip(page, "Стратегии")
    await page
      .getByRole("button", { name: "Конструктор стратегии", exact: true })
      .click()
    await page
      .locator("summary")
      .filter({ hasText: "Конструктор стратегии" })
      .waitFor()
    await page.screenshot({
      path: path.join(output, "nfqws-builder-" + width + ".png"),
      animations: "disabled",
    })
    await page.getByRole("button", { name: "Отмена", exact: true }).click()
    await page.locator("input[accept='.conf']").setInputFiles({
      name: "local.conf",
      mimeType: "text/plain",
      buffer: Buffer.from(
        'NFQWS_BASE_ARGS="--blob=test:@/opt/usr/share/keen-pbr/nfqws-blobs/demo.bin"\n'
      ),
    })
    const importDialog = page.getByRole("dialog")
    await importDialog.getByText("Замена путей в черновике").waitFor()
    await importDialog.getByRole("textbox").fill(primary[0])
    const openDraft = importDialog.getByRole("button", {
      name: "Открыть черновик",
    })
    assert.ok(await openDraft.isDisabled())
    await importDialog.getByRole("textbox").fill("import-check")
    await openDraft.click()
    const editor = page.locator("textarea")
    await editor.waitFor()
    assert.ok(
      (await editor.inputValue()).includes("@/opt/etc/nfqws2/blobs/demo.bin")
    )
    if (width === 320) await checkSaveLabel(page, page, "editor")
    await openTab(page, "Файлы и списки")
    await checkTabStrip(page, "Файлы и списки")
    await page.getByRole("radio", { name: "Списки", exact: true }).waitFor()
    await page
      .getByText("user.list", { exact: true })
      .filter({ visible: true })
      .first()
      .waitFor()
    if (width === 320) await checkSaveLabel(page, page, "files")
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({
      path: path.join(output, "nfqws-tabs-" + width + ".png"),
      clip: {
        x: 0,
        y: 0,
        width: Math.min(width, 565),
        height: width < 640 ? 250 : 196,
      },
    })
    await page.screenshot({
      path: path.join(output, "nfqws-files-" + width + ".png"),
    })
    if (width === 360) {
      for (const w of [390, 430, 640, 844, 360]) {
        await page.setViewportSize({ width: w, height: w >= 640 ? 390 : 940 })
        await page.evaluate(
          () =>
            new Promise((resolve) =>
              requestAnimationFrame(() => requestAnimationFrame(resolve))
            )
        )
        await checkTabStrip(page, "Файлы и списки")
        if (w === 390)
          await page.screenshot({
            path: path.join(output, "nfqws-files-390.png"),
          })
      }
    }
    await page.getByRole("radio", { name: "Lua-скрипты", exact: true }).click()
    await page
      .getByText("example.lua", { exact: true })
      .filter({ visible: true })
      .first()
      .waitFor()
    await openTab(page, "Настройки")
    await checkTabStrip(page, "Настройки")
    assert.equal(
      (await page
        .getByRole("button", { name: "Конструктор стратегии", exact: true })
        .count()) > 0,
      false
    )
    const ttl = page.getByRole("checkbox", { name: /Не менять TTL/ })
    await page
      .locator("details")
      .filter({ has: page.locator("#ttl-bypass-enabled") })
      .locator(":scope > summary")
      .click()
    assert.equal(await ttl.isChecked(), true)
    await ttl.click()
    await openTab(page, "Найдено пробой")
    const routed = page.getByText("Уведённые адреса (2)", { exact: true })
    await routed.waitFor()
    const observations = page.getByText("Наблюдения по IP (1)", { exact: true })
    await observations.waitFor()
    await checkTabStrip(page, "Найдено пробой")
    await page.screenshot({
      path: path.join(output, "nfqws-probe-" + width + ".png"),
      fullPage: true,
      animations: "disabled",
    })
    assert.equal(
      await page.getByText("found.example", { exact: true }).isVisible(),
      false
    )
    await routed.click()
    await page
      .getByText("В файле: доменов — 1, IP-адресов — 1.", { exact: true })
      .waitFor()
    await page.getByText("found.example", { exact: true }).waitFor()
    const ip = page.getByRole("checkbox", { name: /Проверять IP-адреса/ })
    assert.equal(await ip.isChecked(), false)
    await ip.click()
    const observe = page.getByRole("checkbox", { name: /Только наблюдение/ })
    assert.equal(await observe.isChecked(), false)
    await observations.click()
    await page
      .getByText("Нет подтверждения по самому IP, не добавлен", { exact: true })
      .waitFor()
    await page.screenshot({
      path: path.join(output, "nfqws-probe-strict-" + width + ".png"),
      fullPage: true,
      animations: "disabled",
    })
    await observe.click()
    await openTab(page, "Настройки")
    assert.equal(await ttl.isChecked(), false)
    await ttl.click()
    await openTab(page, "Найдено пробой")
    assert.equal(await observe.isChecked(), true)
    await observe.click()
    await ip.click()
    assert.equal(
      await page.getByRole("button", { name: "Отмена", exact: true }).count(),
      0
    )
    await openTab(page, "Диагностика")
    await checkTabStrip(page, "Диагностика")
    await page.getByText("История переключения стратегий").waitFor()
    await openTab(page, "Стратегии")
    await checkTabStrip(page, "Стратегии")
    await editor.waitFor()
    assert.ok((await editor.inputValue()).includes("demo.bin"))
    assert.deepEqual(errors, [])
    await page.close()
  }
}

const server = http.createServer(async (req, res) => {
  if (req.url === "/api/nfqws") {
    res.setHeader("Content-Type", "application/json")
    if (req.method === "GET") return res.end(JSON.stringify(status))
    let raw = ""
    for await (const chunk of req) raw += chunk
    const body = JSON.parse(raw)
    requests.push(body)
    if (body.action === "read_file")
      return res.end(JSON.stringify({ content: status.strategies[0].content }))
    if (body.action === "save_strategy") {
      status.strategies = [
        ...status.strategies.filter((s) => s.name !== body.name),
        { name: body.name, builtin: false, content: body.content },
      ]
      return res.end(JSON.stringify({ ok: true }))
    }
    res.statusCode = 400
    return res.end(JSON.stringify({ error: "Unexpected mutation" }))
  }
  if (req.url === "/fixture.js") {
    res.setHeader("Content-Type", "text/javascript")
    return res.end(fs.readFileSync(path.join(output, "nfqws-draft-editor.js")))
  }
  if (req.url === "/fixture.css") {
    res.setHeader("Content-Type", "text/css")
    return res.end(
      fixtureCss.includes("@font-face") ? fixtureCss : fontCss + fixtureCss
    )
  }
  if (
    /^\/(?:assets|node_modules\/@fontsource\/roboto\/files)\/roboto-[\w-]+\.woff2$/.test(
      req.url
    )
  ) {
    const dir = req.url.startsWith("/assets/")
      ? assets
      : path.resolve(__dirname, "../../node_modules/@fontsource/roboto/files")
    res.setHeader("Content-Type", "font/woff2")
    return res.end(fs.readFileSync(path.join(dir, path.basename(req.url))))
  }
  res.setHeader("Content-Type", "text/html")
  res.end(
    '<!doctype html><html lang="ru"><meta charset="utf-8"><link rel="stylesheet" href="/fixture.css"><body class="keen-canvas-page" style="padding:24px"><div id="root"></div><script type="module" src="/fixture.js"></script></body></html>'
  )
})

;(async () => {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
  let browser
  let page
  try {
    browser = await chromium.launch({
      channel: process.env.PLAYWRIGHT_CHANNEL || "msedge",
      headless: true,
    })
    page = await browser.newPage({ viewport: { width: 1200, height: 800 } })
    page.setDefaultTimeout(10000)
    const errors = []
    page.on("pageerror", (error) => errors.push(error.message))
    await page.addInitScript(() => {
      window.editorScrollRequests = 0
      const scroll = Element.prototype.scrollIntoView
      Element.prototype.scrollIntoView = function (options) {
        window.editorScrollRequests += 1
        return scroll.call(this, options)
      }
    })
    await page.goto(`http://127.0.0.1:${server.address().port}`)
    await checkMenu(browser, new URL(page.url()).origin)
    await checkNamedBuilder(browser, new URL(page.url()).origin)
    await checkProfiles(browser, new URL(page.url()).origin)
    await page
      .getByRole("button", { name: "Новая стратегия", exact: true })
      .click()
    const dialog = page.getByRole("dialog")
    await dialog.getByRole("textbox").fill("test")
    await dialog
      .getByRole("button", { name: "Новая стратегия", exact: true })
      .click()
    const editor = page.locator("textarea")
    await editor.waitFor()
    assert.equal(
      await page
        .getByRole("radio", { name: "Текст", exact: true })
        .getAttribute("aria-checked"),
      "true"
    )
    const content = 'NFQWS_OPT="--filter-tcp=80,443"\n# unsaved draft\n'
    await editor.fill(content)
    const draftRow = page
      .getByRole("row")
      .filter({ has: page.getByRole("button", { name: "test", exact: true }) })
    assert.equal(
      await draftRow
        .getByRole("button", { name: "Применить", exact: true })
        .isDisabled(),
      true
    )
    await page.getByRole("radio", { name: "Разбор", exact: true }).click()
    assert.equal(await page.locator("textarea").count(), 0)
    const before = await page.evaluate(() => window.editorScrollRequests)
    await draftRow.hover()
    await draftRow
      .getByRole("button", { name: "Открыть для правки", exact: true })
      .click()
    await editor.waitFor()
    assert.equal(await editor.inputValue(), content)
    await page.waitForFunction(
      (previous) => window.editorScrollRequests > previous,
      before
    )
    await page.waitForFunction(() => {
      const box = document.querySelector("textarea")?.getBoundingClientRect()
      return box && box.top >= 0 && box.top < innerHeight
    })
    const repeated = await page.evaluate(() => window.editorScrollRequests)
    await draftRow.hover()
    await draftRow
      .getByRole("button", { name: "Открыть для правки", exact: true })
      .focus()
    await page.keyboard.press("Enter")
    await page.waitForFunction(
      (previous) => window.editorScrollRequests > previous,
      repeated
    )
    assert.equal(await editor.inputValue(), content)
    assert.equal(
      await editor.evaluate((element) => element === document.activeElement),
      true
    )
    await page.getByRole("button", { name: "Сохранить", exact: true }).click()
    await page.waitForFunction(
      () => !document.body.textContent.includes("Черновик, не сохранена")
    )
    assert.equal(requests.filter((r) => r.action === "save_strategy").length, 1)
    assert.equal(
      status.strategies.find((s) => s.name === "test").content,
      content
    )
    await page.getByRole("radio", { name: "Разбор", exact: true }).click()
    await draftRow.hover()
    await draftRow
      .getByRole("button", { name: "Открыть для правки", exact: true })
      .click()
    await editor.waitFor()
    assert.equal(await editor.inputValue(), content)
    assert.equal(status.active_strategy, "saved")
    assert.equal(
      requests.some((r) => !["read_file", "save_strategy"].includes(r.action)),
      false
    )
    assert.deepEqual(errors, [])
    await page.screenshot({
      path: path.join(output, "nfqws-draft-editor.png"),
      fullPage: true,
    })
    console.log(
      "PASS create draft -> text; pencil -> text + scroll; repeated/keyboard open; save/reopen; no apply/restart"
    )
  } catch (error) {
    if (page) {
      await page.screenshot({
        path: path.join(output, "nfqws-draft-editor-failure.png"),
        fullPage: true,
      })
      console.error((await page.locator("body").innerText()).slice(-6000))
    }
    throw error
  } finally {
    if (browser) await browser.close()
    await new Promise((resolve) => server.close(resolve))
  }
})().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
