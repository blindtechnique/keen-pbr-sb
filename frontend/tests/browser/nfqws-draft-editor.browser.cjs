// Run from frontend after `bun run build` and bundling the sibling fixture to
// <output>/nfqws-draft-editor.js. Requires Playwright; PLAYWRIGHT_MODULE may
// point at an existing shared install. Uses only a loopback mock, never a router.
const http = require("node:http")
const fs = require("node:fs")
const path = require("node:path")
const assert = require("node:assert/strict")
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const output = path.resolve(process.argv[2])
const assets = path.resolve(__dirname, "../../dist/assets")
const css = fs.readdirSync(assets).find((name) => name.endsWith(".css"))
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
    // Sample the mobile border immediately: an animation or a screenshot
    // that fast-forwards it must not mask a stale underline.
    if (!mobile) {
      await Promise.all(indicator.getAnimations().map((anim) => anim.finished))
    }
    const style = getComputedStyle(tab)
    const line = mobile ? tab : indicator
    return {
      width: innerWidth,
      visible: buttons.filter(
        (b) =>
          b.offsetWidth > 0 &&
          b.scrollWidth <= b.clientWidth &&
          b.scrollHeight <= b.clientHeight
      ).length,
      fits: strip.scrollWidth <= strip.clientWidth,
      underline: mobile
        ? indicator.offsetWidth === 0 &&
          style.borderBottomWidth === "2px" &&
          style.borderBottomColor ===
            getComputedStyle(indicator).backgroundColor &&
          buttons.every(
            (b) =>
              b === tab ||
              getComputedStyle(b).borderBottomColor !== style.borderBottomColor
          )
        : Math.abs(indicator.getBoundingClientRect().width - rect.width) <= 1,
      offset: Math.abs(center(line) - center(tab.querySelector("span"))),
    }
  })
  const detail = label + " " + JSON.stringify(metrics)
  assert.equal(metrics.visible, 5, detail)
  assert.ok(metrics.fits && metrics.underline && metrics.offset <= 1, detail)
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
    for (const [i, title] of ["Safe", "Balanced", "Max"].entries()) {
      const pick = page.locator("button[aria-pressed]").filter({
        hasText: new RegExp("^" + title + "\\b"),
      })
      await pick.click()
      assert.equal(await pick.getAttribute("aria-pressed"), "true")
      const review = page.getByRole("button", { name: "Сравнить", exact: true })
      if (title === "Balanced") {
        assert.equal(await review.count(), 0)
      } else {
        if (title === "Max") {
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
      if (title === "Max") {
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
    }
    await main.click()
    await version.waitFor()
    await main.click()
    await version.waitFor({ state: "hidden" })
    const more = page
      .locator("details")
      .filter({ hasText: "Другие встроенные стратегии (13)" })
    const rollback = page
      .locator("details")
      .filter({ hasText: "Показать старые пресеты" })
    for (const [group, name] of [
      [more, "ver1"],
      [rollback, "01 safe"],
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
    await page.screenshot({
      path: path.join(output, "nfqws-profiles-" + width + ".png"),
      animations: "disabled",
    })
    const tabs = page.getByRole("tab")
    assert.equal(await tabs.count(), 5)
    assert.ok(
      await tabs.evaluateAll((items) =>
        items.every((t) => t.scrollWidth <= t.clientWidth)
      )
    )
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
    await page.getByRole("tab", { name: "Файлы и списки", exact: true }).click()
    await checkTabStrip(page, "Файлы и списки")
    await page.getByRole("radio", { name: "Списки", exact: true }).waitFor()
    await page
      .getByText("user.list", { exact: true })
      .filter({ visible: true })
      .first()
      .waitFor()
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
    await tabs.filter({ hasText: "Настройки" }).click()
    await checkTabStrip(page, "Настройки")
    const builder = page
      .locator("summary")
      .filter({ hasText: "Конструктор стратегии" })
    await builder.waitFor()
    assert.ok(await builder.evaluate((el) => el.parentElement.open))
    await page.screenshot({
      path: path.join(output, "nfqws-builder-" + width + ".png"),
      animations: "disabled",
    })
    const ttl = page.getByRole("checkbox", { name: /Не менять TTL/ })
    await page
      .locator("details")
      .filter({ has: page.locator("#ttl-bypass-enabled") })
      .locator(":scope > summary")
      .click()
    assert.equal(await ttl.isChecked(), true)
    await ttl.click()
    await tabs.filter({ hasText: "Найдено пробой" }).click()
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
    await tabs.filter({ hasText: "Настройки" }).click()
    assert.equal(await ttl.isChecked(), false)
    await ttl.click()
    await tabs.filter({ hasText: "Найдено пробой" }).click()
    assert.equal(await observe.isChecked(), true)
    await observe.click()
    await ip.click()
    assert.equal(
      await page.getByRole("button", { name: "Отмена", exact: true }).count(),
      0
    )
    await tabs.filter({ hasText: "Диагностика" }).click()
    await checkTabStrip(page, "Диагностика")
    await page.getByText("История переключения стратегий").waitFor()
    await tabs.filter({ hasText: "Стратегии" }).click()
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
    return res.end(fs.readFileSync(path.join(assets, css)))
  }
  res.setHeader("Content-Type", "text/html")
  res.end(
    '<!doctype html><html lang="ru"><meta charset="utf-8"><link rel="stylesheet" href="/fixture.css"><body style="padding:24px"><div id="root"></div><script type="module" src="/fixture.js"></script></body></html>'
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
