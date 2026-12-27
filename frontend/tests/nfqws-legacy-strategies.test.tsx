import { describe, expect, test } from "bun:test"
import { createInstance } from "i18next"
import { renderToStaticMarkup } from "react-dom/server"
import { I18nextProvider } from "react-i18next"
import { NfqwsPresetGroup } from "../src/components/nfqws/preset-group"
import { enTranslation } from "../src/i18n/en"
import { ruTranslation } from "../src/i18n/ru"

const stock = "default (nfqws2 1.2.8)"
const presets = ["default", stock, "ver1", "ver1 (alt)", "ver2"]
async function render(
  language: "ru" | "en",
  activeName: string,
  names = presets,
  kind: "modern" | "legacy" = "legacy"
) {
  const i18n = createInstance()
  await i18n.init({
    lng: language,
    resources: {
      ru: { translation: ruTranslation },
      en: { translation: enTranslation },
    },
    interpolation: { escapeValue: false },
  })
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <NfqwsPresetGroup
        kind={kind}
        names={names}
        activeName={activeName}
        headers={["Strategy"]}
        columnClassNames={[]}
        renderRow={(name) => [<span key="name">{name}</span>]}
      />
    </I18nextProvider>
  )
}

describe("unused nfqws presets stay collapsed", () => {
  test.each(["ru", "en"] as const)(
    "a recognized stock strategy does not open the whole list in %s",
    async (language) => {
      const html = await render(language, stock)
      const position = html.indexOf("<details")
      expect(position).toBeGreaterThan(0)
      const visible = html.slice(0, position)
      const collapsed = html.slice(position)
      expect(visible).toContain(stock)
      expect(visible).not.toContain(">ver1<")
      expect(collapsed).not.toContain(stock)
      expect(collapsed).toContain(">ver1<")
      expect(collapsed.match(/^<details[^>]*>/)?.[0]).not.toMatch(
        /\bopen(?:\s|=|>)/
      )
      expect(collapsed).toContain("<summary")
      expect(collapsed).toContain(
        language === "ru"
          ? "История и резервные копии (4)"
          : "History and backups (4)"
      )
      expect(collapsed).toContain(
        language === "ru"
          ? "Скрыть историю и резервные копии"
          : "Hide history and backups"
      )
      expect(html).not.toContain("nfqws.legacy")
    }
  )
  test("an active old preset is also visible without expanding unused presets", async () => {
    const html = await render("ru", "ver1")
    const position = html.indexOf("<details")
    expect(html.slice(0, position)).toContain(">ver1<")
    expect(html.slice(position)).not.toContain(">ver1<")
    expect(html.slice(position)).toContain(stock)
  })
  test("all legacy presets stay under the disclosure when a current profile is active", async () => {
    const html = await render("en", "02 balanced")
    expect(html.indexOf("<details")).toBeLessThan(html.indexOf("<table"))
    expect(html).toContain("History and backups (5)")
    expect(html.match(/<details[^>]*>/)?.[0]).not.toMatch(/\bopen(?:\s|=|>)/)
  })
  test("does not offer an empty disclosure", async () => {
    expect(await render("en", stock, [stock])).not.toContain("<details")
    expect(await render("en", "", [])).toBe("")
  })
  test.each(["ru", "en"] as const)(
    "keeps an active 1.5.2 alternative outside the closed group in %s",
    async (language) => {
      const active = "1.5.2 ver1"
      const other = "1.5.2 ver2"
      const html = await render(language, active, [active, other], "modern")
      const [visible, collapsed] = html.split("<details")
      expect(visible).toContain(active)
      expect(visible).not.toContain(other)
      expect(collapsed).toContain(other)
      expect(collapsed).not.toContain(active)
      expect(collapsed).toContain(
        language === "ru"
          ? "Дополнительные стратегии (1)"
          : "Additional strategies (1)"
      )
      expect(html).not.toContain("nfqws.")
    }
  )
})
