const assert = require("node:assert/strict")
const path = require("node:path")
const fs = require("node:fs")
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const assets = path.resolve(__dirname, "../../../site")

async function test() {
  const browser = await chromium.launch({ channel: "msedge", headless: true })
  try {
    const page = await browser.newPage({ serviceWorkers: "block" })
    const errors = []
    page.on("pageerror", e => errors.push(e.message))
    await page.route("**/*", route => {
      const url = new URL(route.request().url())
      if (url.origin !== "http://127.0.0.1" || !/^\/demo\.(html|css|js)$/.test(url.pathname)) {
        errors.push(url.pathname)
        return route.abort()
      }
      return route.fulfill({ path: path.join(assets, url.pathname.slice(1)) })
    })
    for (const width of [320, 390, 1280]) {
      await page.setViewportSize({ width, height: 900 })
      await page.goto("http://127.0.0.1/demo.html")
      const route = () => page.textContent("#route")
      assert.match(await route(), /Основной/)
      await page.selectOption("#tv", "wan")
      assert.match(await route(), /Основной/)
      await page.click("#apply")
      assert.match(await route(), /WAN/)
      await page.selectOption("#device", "mobile")
      await page.check("#down")
      assert.match(await route(), /Резервный/)
      await page.selectOption("#time", "12:00")
      await page.check("#evening")
      assert.match(await route(), /Резервный/)
      assert.match(await page.textContent("#draft"), /до применения/)
      await page.click("#apply")
      for (const [time, expected] of [["12:00", /WAN/], ["19:00", /Резервный/],
        ["00:30", /Резервный/], ["01:00", /WAN/]]) {
        await page.selectOption("#time", time)
        assert.match(await route(), expected)
        assert.equal(await page.isDisabled("#apply"), true)
      }
      assert.match(await page.textContent("#reason"), /сейчас не действует/)
      await page.selectOption("#device", "tv")
      assert.match(await page.textContent("#reason"), /Правило 1/)
      await page.click("#theme")
      await page.click("#reset")
      assert.match(await route(), /Основной/)
      assert.equal(await page.isChecked("#evening"), false)
      assert.equal(await page.inputValue("#time"), "20:00")
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
      if (process.argv[2] && fs.existsSync(process.argv[2]))
        await page.screenshot({path: path.join(process.argv[2], "demo-" + width + ".png"), fullPage: true})
    }
    assert.deepEqual(errors, [])
    console.log("3 widths, draft/apply, priority, overnight schedule, failover, reset, no extra requests")
  } finally { await browser.close() }
}
test().catch(error => { console.error(error); process.exitCode = 1 })
