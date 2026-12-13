// After bun run build, bundle nfqws-studio.fixture.tsx to <output>/nfqws-studio.js.
// node tests/browser/nfqws-studio.browser.cjs <output>. No real network or device.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const path = require("node:path"),
  fs = require("node:fs"),
  assert = require("node:assert/strict")
const assets = path.join(__dirname, "../../dist/assets")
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
      const writes = [],
        errors = []
      const endpoint = {
        client: "192.168.1.44",
        server: "84.47.178.12",
        protocol: "tcp",
        pool: "gv_tcp",
        variant: 1,
        count: 5,
        bytes: 9874,
        elapsed: 14,
        reason: "small_replies",
        failures: 2,
        ttl: 900,
        seen: 1800000000,
      }
      const cdn = {
        generation: "123-789",
        ack: 0,
        time: 1800000000,
        endpoints: [endpoint],
        trial: null,
      }
      const commands = []
      page.on("pageerror", (e) => errors.push(e.message))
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
            path: path.resolve(process.argv[2], "nfqws-studio.js"),
          })
        if (url.pathname !== "/api/nfqws") return route.abort()
        const body = req.postDataJSON()
        if (body.action === "cdn_status")
          return route.fulfill({ json: { ok: true, cdn } })
        if (body.action === "cdn_trial") {
          commands.push(body)
          assert.equal(body.ack, cdn.ack)
          assert.equal(body.generation, cdn.generation)
          if (body.op !== "start") {
            assert.equal(body.session, cdn.trial.session)
            assert.equal(body.round, cdn.trial.round)
          }
          cdn.ack++
          if (body.op === "start")
            cdn.trial = {
              ...endpoint,
              session: cdn.ack,
              round: 1,
              mode: body.mode,
              stage: "ready",
              remaining: 300,
              delay: -1,
              growth: 0,
              winner: -1,
              scores: [],
            }
          if (body.op === "play") cdn.trial.stage = "starting"
          if (body.op === "frame")
            Object.assign(cdn.trial, {
              stage: "frame",
              proof: "observed",
              delay: 1250,
              growth: 1,
              ready: false,
            })
          if (body.op === "stable") {
            assert.equal(cdn.trial.ready, true)
            Object.assign(cdn.trial, {
              stage: "ready",
              round: 2,
              scores: [
                { variant: 1, good: 1, bad: 0, skipped: 0, delay: 1250 },
              ],
            })
          }
          if (body.op === "stop")
            Object.assign(cdn.trial, { stage: "stopped", remaining: 0 })
          return route.fulfill({ json: { ok: true, sequence: cdn.ack } })
        }
        if (body.action === "list_versions")
          return route.fulfill({
            json: {
              versions: [
                {
                  version: "1.5.1",
                  filename: "nfqws2-keenetic_1.5.1_aarch64-3.10.ipk",
                  sha256: "a".repeat(64),
                },
              ],
            },
          })
        if (body.action === "compare_defaults")
          return route.fulfill({
            json: {
              changes: [
                {
                  category: "list",
                  name: "user.list",
                  current: "local",
                  incoming: "add.one\nadd.two",
                },
              ],
            },
          })
        writes.push(body)
        return route.fulfill({ json: { ok: true } })
      })
      await page.goto("http://127.0.0.1/")
      for (const name of [
        "Выбрать версию nfqws2",
        "История переключения стратегий",
        "Конструктор стратегии",
        "Что изменилось после обновления",
      ]) {
        const summary = page
          .locator("summary")
          .filter({ hasText: name })
          .first()
        const alreadyOpen = await summary.evaluate(
          (el) => el.parentElement.open
        )
        assert.equal(alreadyOpen, name === "Конструктор стратегии")
        if (!alreadyOpen) await summary.click()
        assert.ok(
          await summary.evaluate((el) => {
            const box = getComputedStyle(el.parentElement)
            return (
              box.borderWidth === "0px" &&
              box.boxShadow === "none" &&
              getComputedStyle(el.querySelector("svg")).rotate === "90deg"
            )
          }),
          name + " should expand without a frame"
        )
      }
      await page.getByText("Выбрать для установки").click()
      assert.equal(await page.locator("#choice").textContent(), "1.5.1")
      assert.match(await page.locator("ol").first().innerText(), /#1 → #2/)
      const tcp = page.locator("label select").first()
      await tcp.locator("option").nth(29).waitFor({ state: "attached" })
      const before = await page.locator("#draft").innerText()
      await tcp.selectOption({ index: 1 })
      await page.getByText("Перенести в черновик").click()
      const after = await page.locator("#draft").innerText()
      assert.notEqual(before, after)
      assert.match(after, /853 --new=discord_udp/)
      await page.getByText("Отменить подбор").click()
      assert.equal(await page.locator("#draft").innerText(), before)
      await page.locator("summary").filter({ hasText: "user.list" }).click()
      await page.getByText("add.two", { exact: true }).click()
      assert.deepEqual(writes, [])
      await page.getByText(/Добавить в файл/).click()
      await page.waitForFunction(() => !document.querySelector("input:checked"))
      assert.deepEqual(writes, [
        {
          action: "save_file",
          category: "list",
          name: "user.list",
          expected: "local",
          content: "local\nadd.two\n",
        },
      ])
      await page.getByText("Открыть форму").click()
      const dialog = page.getByRole("dialog", { name: /Изменение параметров/ })
      const close = dialog.getByRole("button", { name: "Закрыть диалог" })
      await close.waitFor()
      const bounds = await close.evaluate((el) => ({
        width: el.offsetWidth,
        titleRight: el.parentElement.querySelector("h2").getBoundingClientRect()
          .right,
        left: el.getBoundingClientRect().left,
      }))
      assert.ok(
        bounds.width >= 40 && bounds.titleRight <= bounds.left,
        "dialog title and close control: " + JSON.stringify(bounds)
      )
      await close.click()
      await dialog.waitFor({ state: "hidden" })
      await page.getByText("Открыть форму").click()
      await dialog.getByRole("textbox").fill("draft")
      await close.click()
      const discard = page.getByRole("dialog", { name: "Отменить изменения?" })
      await discard.getByRole("button", { name: "Закрыть диалог" }).click()
      assert.equal(await dialog.getByRole("textbox").inputValue(), "draft")
      await close.click()
      await discard.getByRole("button", { name: "Не сохранять" }).click()
      await dialog.waitFor({ state: "hidden" })
      for (const label of ["Показать ошибку", "Показать успех"]) {
        await page.getByText(label).click()
        const notification = page.locator("[data-sonner-toast]")
        const dismiss = notification.getByRole("button", { name: "Закрыть" })
        await dismiss.waitFor()
        assert.ok(
          await dismiss.evaluate((el) => {
            const button = el.getBoundingClientRect()
            const bounds = el.parentElement.getBoundingClientRect()
            return (
              el.offsetWidth >= 40 &&
              button.right <= bounds.right &&
              button.top >= bounds.top &&
              button.bottom <= bounds.bottom &&
              [
                ...el.parentElement.querySelectorAll(
                  "[data-content], [data-button]"
                ),
              ].every(
                (item) => item.getBoundingClientRect().right <= button.left
              )
            )
          }),
          "notification must leave room for dismissal"
        )
        await dismiss.click()
        await notification.waitFor({ state: "detached" })
      }
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth
        ),
        "horizontal overflow at " + width
      )
      const lab = page
        .locator("details")
        .filter({
          has: page.locator("summary").filter({ hasText: "YouTube:" }),
        })
        .last()
      await lab.locator("summary").click()
      await lab.getByText(/Повторные сбои/).waitFor()
      await lab.getByRole("button", { name: /192\.168\.1\.44/ }).click()
      if (process.env.KPBR_CDN_PREVIEW) {
        await lab.screenshot({
          path: path.resolve(process.argv[2], `cdn-${width}.png`),
          animations: "disabled",
        })
      }
      await lab.getByText("Начать подбор на 5 минут").click()
      await lab.getByText("Запускаю", { exact: true }).click()
      await lab.getByText("Вижу первый кадр").click()
      await lab.getByText(/До кадра: 1.3 с/).waitFor()
      const stable = lab.getByText("Идёт без пауз", { exact: true })
      assert.ok(
        await stable.isDisabled(),
        "a frame alone is not stable playback"
      )
      Object.assign(cdn.trial, { growth: 2, bytes: 84000, ready: true })
      await stable.click()
      await lab.getByText(/без пауз: 1, сбоев: 0/).waitFor()
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth
        )
      )
      await lab.getByText("Завершить пробу").click()
      await lab.getByText(/Проба остановлена/).waitFor()
      assert.deepEqual(
        commands.map((c) => c.op),
        ["start", "play", "frame", "stable", "stop"]
      )
      assert.equal(commands[0].client, endpoint.client)
      assert.equal(commands[0].server, endpoint.server)
      assert.deepEqual(errors, [])
      await page.close()
      console.log(
        "PASS",
        width,
        "flat tools, versions, activity, draft, save, dismissals, CDN playback and stop"
      )
    }
  } finally {
    await browser.close()
  }
}
run().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
