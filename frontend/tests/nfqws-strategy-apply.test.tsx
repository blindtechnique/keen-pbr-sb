import { describe, expect, test } from "bun:test"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createInstance } from "i18next"
import type { ComponentProps } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { I18nextProvider } from "react-i18next"

import { enTranslation } from "../src/i18n/en"
import { ruTranslation } from "../src/i18n/ru"
import { StrategiesEditor } from "../src/pages/nfqws-page"

type StrategyStatus = ComponentProps<typeof StrategiesEditor>["status"]

async function renderStrategies(
  language: "ru" | "en",
  activeStrategy: string,
  strategies: StrategyStatus["strategies"],
  inventory: Pick<StrategyStatus, "files" | "blob_files"> = { files: [] }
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
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: Infinity } },
  })
  client.setQueryData(
    ["nfqws", "file", "config", "nfqws2.conf", activeStrategy],
    {
      content:
        strategies.find((item) => item.name === activeStrategy)?.content ?? "",
    }
  )
  try {
    return renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <I18nextProvider i18n={i18n}>
          <StrategiesEditor
            onDirtyChange={() => undefined}
            refresh={() => undefined}
            runOperation={async () => true}
            status={{
              installed: true,
              running: true,
              process_running: true,
              queue_active: true,
              version: "1.2.8",
              ...inventory,
              strategies,
              active_strategy: activeStrategy,
              rotator_state: {
                schema: 1,
                status: "unsupported",
                observed_at: null,
                truncated: false,
                pools: {},
              },
            }}
          />
        </I18nextProvider>
      </QueryClientProvider>
    )
  } finally {
    client.clear()
  }
}

describe("nfqws strategy table apply button", () => {
  test("current strategy precedes all three choices, with service and history on separate screens", async () => {
    const strategies = ["Безопасный", "Обычный", "Максимальный"].map(
      (name) => ({
        name,
        builtin: true,
        overridden: false,
        content: `# keen-pbr-sb · профиль «${name}»\nNFQWS_ARGS=''`,
      })
    )
    const html = await renderStrategies("ru", "Обычный", strategies)
    const current = html.indexOf(ruTranslation.nfqws.workspace.current)
    expect(current).toBeGreaterThan(0)
    for (const title of Object.values(ruTranslation.nfqws.profiles.tier)) {
      expect(html.indexOf(title)).toBeGreaterThan(current)
    }
    expect(html).not.toContain(ruTranslation.nfqws.studio.activity)
    expect(html).not.toContain(ruTranslation.nfqws.studio.versions)
    expect(html).toContain(ruTranslation.nfqws.workspace.hint)
  })

  test("a missing Lua file or blob disables only the affected strategy; gzip is valid", async () => {
    const strategies = [
      {
        name: "Current",
        builtin: false,
        overridden: false,
        content: "NFQWS_ARGS=''",
      },
      {
        name: "Candidate",
        builtin: false,
        overridden: false,
        content:
          'NFQWS_BASE_ARGS="--lua-init=@/opt/etc/nfqws2/lua/quic-upgrade.lua --blob=one:@/opt/etc/nfqws2/blobs/one.bin"',
      },
    ]
    const files = [
      { category: "lua" as const, name: "quic-upgrade.lua.gz", size: 90 },
    ]
    const check = async (
      inventory: Pick<StrategyStatus, "files" | "blob_files">
    ) => {
      const html = await renderStrategies(
        "ru",
        "Current",
        strategies,
        inventory
      )
      const row = [...html.matchAll(/<tr\b[\s\S]*?<\/tr>/g)]
        .map(([r]) => r)
        .find((r) => r.includes("Candidate"))!
      const apply = row.match(
        new RegExp(
          '<button[^>]*aria-label="' +
            ruTranslation.nfqws.applyStrategy +
            '"[^>]*>'
        )
      )?.[0]
      expect(apply).toBeDefined()
      return { row, apply }
    }
    const missing = await check({ files: [], blob_files: [] })
    expect(missing.row).toContain("lua/quic-upgrade.lua")
    expect(missing.row).toContain("blobs/one.bin")
    expect(missing.apply).toContain('disabled=""')
    expect((await check({ files, blob_files: [] })).apply).toContain(
      'disabled=""'
    )
    expect(
      (await check({ files, blob_files: ["one.bin"] })).apply
    ).not.toContain('disabled=""')
    expect((await check({ files })).apply).not.toContain('disabled=""')
  })
  test.each(["ru", "en"] as const)(
    "the active stock, legacy and custom rows cannot be reapplied in %s",
    async (language) => {
      const translation = (language === "ru" ? ruTranslation : enTranslation)
        .nfqws
      for (const strategy of [
        { name: "default (nfqws2 1.2.8)", builtin: true, overridden: false },
        { name: "default (nfqws2 1.3.1)", builtin: true, overridden: false },
        { name: "ver1", builtin: true, overridden: true },
        { name: "My strategy", builtin: false, overridden: false },
      ]) {
        const html = await renderStrategies(language, strategy.name, [
          { ...strategy, content: "NFQWS_ARGS='--filter-tcp=443'" },
          {
            name: "Other strategy",
            builtin: false,
            overridden: false,
            content: "NFQWS_ARGS=''",
          },
        ])
        const rows = [...html.matchAll(/<tr\b[\s\S]*?<\/tr>/g)].map(
          ([row]) => row
        )
        const activeRow = rows.find((row) =>
          row.includes(translation.strategyAlreadyApplied)
        )
        expect(activeRow).toBeDefined()
        const applyButton = activeRow?.match(
          new RegExp(
            `<button[^>]*aria-label="${translation.profiles.applied}"[^>]*>`
          )
        )?.[0]
        expect(applyButton).toContain('disabled=""')
        expect(applyButton).toContain(translation.strategyAlreadyApplied)

        const otherRow = rows.find((row) => row.includes("Other strategy"))
        const otherApplyButton = otherRow?.match(
          new RegExp(
            `<button[^>]*aria-label="${translation.applyStrategy}"[^>]*>`
          )
        )?.[0]
        expect(otherApplyButton).toBeDefined()
        expect(otherApplyButton).not.toContain('disabled=""')
      }
    }
  )
})
