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
        await summary.click()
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
      assert.match(await page.locator("ol").innerText(), /#1 → #2/)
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
      assert.deepEqual(errors, [])
      await page.close()
      console.log(
        "PASS",
        width,
        "flat tools, versions, activity, draft, save, dialog and toast dismissal"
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
