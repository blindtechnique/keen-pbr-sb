// After bun run build, bundle nfqws-studio.fixture.tsx to <output>/nfqws-studio.js.
// node tests/browser/nfqws-studio.browser.cjs <output>. No real network or device.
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
      const observed = {
        ...endpoint,
        id: 1,
        started: cdn.time - 14,
        sample: cdn.time,
        hostname: "r1.googlevideo.com",
        base: 900,
        packets: 4,
        retries: 0,
        first32: -1,
      }
      const passive = {
        ...cdn,
        observations: [
          observed,
          { ...observed, id: 2 },
          {
            ...observed,
            id: 3,
            protocol: "udp",
            pool: "yt_quic",
            reason: "growth",
            first32: 6,
            bytes: 1084331,
          },
          {
            ...observed,
            id: 4,
            client: "fd00::152",
            server: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            reason: "waiting",
            sample: 0,
            base: 0,
            bytes: 0,
          },
        ],
        tcp_context: { time: cdn.time, partial: false, pending: [endpoint] },
      }
      const commands = []
      page.on("pageerror", (e) => {
        errors.push(e.message)
        console.error(e.message)
      })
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
          return route.fulfill({
            json: { ok: true, cdn: body.passive ? passive : cdn },
          })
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
      const observer = page
        .locator("summary")
        .filter({ hasText: "YouTube и Shorts:" })
      await observer.click()
      const panel = observer.locator("..")
      await panel
        .getByText("Повторные сбои", { exact: false })
        .first()
        .waitFor()
      const metrics = panel.locator("dl")
      assert.deepEqual(await metrics.locator("dt").allTextContents(), [
        "Соединений:",
        "Со сбоем:",
        "С ростом данных:",
        "Без оценки:",
      ])
      const counts = () => metrics.locator("dd").allTextContents()
      assert.deepEqual(await counts(), ["4", "2", "1", "1"])
      const verdict = (text) =>
        panel.locator("summary").filter({ hasText: text })
      await verdict("Данные поступали").waitFor()
      await verdict("Ждём счётчики соединения").waitFor()
      await panel.getByText(/TCP без ответа на SYN/).waitFor()
      await verdict("84.47.178.12 · TCP").press("Enter")
      await panel.getByText(/были данные по QUIC/).waitFor()
      assert(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth + 1))
      await panel.getByText("Только со сбоями").click()
      assert.deepEqual(await counts(), ["4", "2", "1", "1"])
      assert.equal(await verdict("Данные поступали").count(), 0)
      assert.equal(await verdict("Повторные сбои").count(), 1)
      assert.equal(
        await panel.locator("summary").filter({ hasText: "2001:db8" }).count(),
        0
      )
      await panel.getByRole("combobox").click()
      await page.getByRole("option", { name: "fd00::152" }).click()
      await panel.getByText("По этим данным сбоев не видно.").waitFor()
      assert.deepEqual(await counts(), ["1", "0", "0", "1"])
      assert.equal(await panel.getByText(/TCP без ответа на SYN/).count(), 0)
      // The selected device ages out, then the whole history expires.
      // No one-option popup should remain over the empty state.
      passive.observations = [{ ...observed, reason: "slow_start" }]
      await verdict("Медленный старт").waitFor({ timeout: 9000 })
      assert.equal(await panel.getByRole("combobox").count(), 0)
      await panel.getByText("Устройство: 192.168.1.44", { exact: true }).first().waitFor()
      passive.observations = []
      passive.tcp_context.pending = []
      await panel.getByText(/Видеосоединений пока нет/).waitFor({ timeout: 9000 })
      assert.equal(await panel.getByRole("combobox").count(), 0)
      assert.equal(await panel.getByRole("checkbox").count(), 0)
      assert.deepEqual(commands, [])
      assert.deepEqual(writes, [])
      await observer.click()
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
              getComputedStyle(el, "::before").transform !== "none"
            )
          }),
          name + " should expand without a frame"
        )
      }
      await page.getByText("Выбрать для установки").click()
      assert.equal(await page.locator("#choice").textContent(), "1.5.1")
      const history = await page.locator("ol").first().innerText()
      assert.match(history, /Сбой. Смена варианта: #1 → #2/)
      assert.match(history, /Загрузка восстановилась на новом соединении/)
      assert.deepEqual(commands, [])
      const tcp = page
        .locator("label")
        .filter({ hasText: /^TCP/ })
        .locator("select")
      const quic = page
        .locator("label")
        .filter({ hasText: /^QUIC/ })
        .locator("select")
      const udp = page
        .locator("label")
        .filter({ hasText: /^UDP/ })
        .locator("select")
      const toggle = page.getByText("Показать все названия блоков")
      await toggle.waitFor()
      const compact = await udp.locator("option").count()
      await toggle.click()
      assert.ok((await udp.locator("option").count()) > compact)
      await udp.selectOption("alt7")
      await page.getByText("Объединить одинаковые блоки").click()
      assert.equal(await udp.inputValue(), "alt7")
      await udp.selectOption("")
      await toggle.click()
      const upgrade = quic.locator('option[value="alt7"]')
      assert.equal(
        await tcp.locator('option[value="alt7"]').evaluate((o) => o.disabled),
        false
      )
      assert.equal(
        await upgrade.evaluate((o) => o.disabled),
        true,
        await upgrade.textContent()
      )
      assert.match(await upgrade.textContent(), /quic-upgrade\.lua/)
      await page.locator("#simulate-upgrade").click()
      assert.equal(await upgrade.evaluate((o) => o.disabled), false)
      await quic.selectOption("alt7")
      const apply = page.getByRole("button", {
        name: "Сохранить и применить",
        exact: true,
      })
      assert.equal(await apply.isEnabled(), true)
      await page.locator("#simulate-upgrade").click()
      assert.equal(await apply.isDisabled(), true)
      assert.equal(
        await page.getByText("Сохранить как стратегию").isEnabled(),
        true
      )
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth
        )
      )
      await quic.selectOption("")
      const before = await page.locator("#draft").innerText()
      await tcp.selectOption({ index: 1 })
      await page.getByText("Сохранить как стратегию").click()
      const after = await page.locator("#draft").innerText()
      assert.notEqual(before, after)
      assert.match(after, /853 --new=discord_udp/)
      await page.getByRole("button", { name: "Отмена", exact: true }).click()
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
          has: page.locator("summary").filter({ hasText: "ручная проверка YouTube" }),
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
      await lab.getByText("Сравнить вручную за 5 минут").click()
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
