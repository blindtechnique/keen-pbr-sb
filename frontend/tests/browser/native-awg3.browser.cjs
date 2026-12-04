// Bundle native-awg3.fixture.tsx to <output>/native-awg3.js, then pass <output>.
// Synthetic keys only. No router, import submission, or real network requests.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright")
const path = require("node:path")
const assert = require("node:assert/strict")
const key = (n) => Buffer.alloc(32, n).toString("base64")
const config = `[Interface]
PrivateKey = ${key(1)}
Address = 192.0.2.1/32
Jc = 3
Jmin = 42
Jmax = 80
S1 = 2
S2 = 3
S3 = 4
S4 = 5
H1 = 11
H2 = 12
H3 = 13
H4 = 14
RekeyAfterTime = 100-120
RekeyTimeout = 3-5
RejectAfterTime = 170-190
KeepaliveTimeout = 8-12
HeaderProtectionKey = ${key(2)}
MaxHandshakeAttempts = 16-20
ContentPaddingAddition = 10-100

[Peer]
PublicKey = ${key(3)}
AllowedIPs = 0.0.0.0/0
Endpoint = example.org:51820
PersistentKeepalive = 22-30
`
async function run() {
  assert.match(config.split("\n")[18], /^HeaderProtectionKey = /)
  const browser = await chromium.launch({
    channel: process.env.PLAYWRIGHT_CHANNEL || "msedge",
    headless: true,
  })
  try {
    const page = await browser.newPage()
    page.setDefaultTimeout(5000)
    const errors = []
    const writes = []
    page.on("pageerror", (e) => errors.push(e.name))
    await page.route("**/*", (route) => {
      const req = route.request()
      if (req.method() !== "GET") writes.push(req.method())
      if (req.url() === "https://127.0.0.1/") {
        return route.fulfill({
          contentType: "text/html",
          body: '<div id="root"></div><script type="module" src="/app.js"></script>',
        })
      }
      if (req.url() === "https://127.0.0.1/app.js") {
        return route.fulfill({
          path: path.join(process.argv[2], "native-awg3.js"),
        })
      }
      return route.abort()
    })
    await page.goto("https://127.0.0.1/")
    await page.locator('input[type="file"]').setInputFiles({
      name: "test.conf",
      mimeType: "text/plain",
      buffer: Buffer.from(config),
    })
    await page
      .getByText(/HeaderProtectionKey/)
      .first()
      .waitFor()
    const text = await page.locator("body").innerText()
    assert.ok(text.includes("MaxHandshakeAttempts") && text.includes("22-30"))
    assert.ok(!text.includes(key(1)) && !text.includes(key(2)))
    await page.getByText("Проверить привязку").click()
    // The import form owns completion until the operator closes or reloads it.
    // Resume only the persisted link plan, without the uploaded file.
    await page.reload()
    const notice = page.locator("[data-sonner-toast]")
    await notice
      .getByText("Тест: сохранение маршрута не подтверждено")
      .waitFor({
        timeout: 15000,
      })
    assert.match(await notice.innerText(), /Заново импортировать VPN не нужно/)
    await notice.getByRole("button", { name: "Повторить" }).click()
    await page.getByText("2:test-link:nwg4").waitFor({ timeout: 15000 })
    assert.deepEqual(errors, [])
    assert.deepEqual(writes, [])
    console.log(
      "PASS AWG3 line 19, ranges, hidden keys, link error and retry with the same identity, no submission"
    )
  } finally {
    await browser.close()
  }
}
run().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
