import { expect, test } from "bun:test"
import { createInstance } from "i18next"
import { renderToStaticMarkup } from "react-dom/server"
import { I18nextProvider } from "react-i18next"

import { ActivityPanel } from "../src/components/nfqws/studio"
import { enTranslation } from "../src/i18n/en"
import { ruTranslation } from "../src/i18n/ru"

test.each(["ru", "en"] as const)("QUIC request and firewall evidence are distinct in %s", async lng => {
  const instance = createInstance()
  await instance.init({
    lng,
    resources: { en: { translation: enTranslation }, ru: { translation: ruTranslation } },
  })
  const render = (reason: string, tcp = false) => renderToStaticMarkup(
    <I18nextProvider i18n={instance}>
      <ActivityPanel events={[{
        reason, server: "198.51.100.8", time: 1800000000, bytes: 0,
        pool: tcp ? "gv_tcp" : "yt_quic", protocol: tcp ? "tcp" : "udp", slot: 1, next: 1,
      }]} />
    </I18nextProvider>
  )
  const request = render("priority_requested")
  expect(render("priority_requested", true)).toContain("TCP")
  expect(render("priority_unavailable", true)).not.toMatch(/QUIC|priority_unavailable|nfqws\.studio/)
  expect(request).toEqual(render("priority_applied"))
  expect(request).toContain(lng === "ru" ? "Запрошен приоритет" : "Requested higher priority")
  const results = ["idle", "unmarked", "unknown", "rule_active", "classified", "cpu_request", "cpu_failed", "partial"]
    .map(code => render("priority_" + code))
  expect(new Set([request, ...results]).size).toBe(9)
  expect(results.join("")).not.toMatch(/priority_|nfqws\.studio/)
  expect(results[0]).toContain(lng === "ru" ? "меньше 4 КБ" : "less than 4 KiB")
  expect(results[3]).toContain(lng === "ru" ? "все устройства" : "all devices")
  expect(results[7]).toContain(lng === "ru" ? "лишь несколько пакетов" : "only a few packets")
})
