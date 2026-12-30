import { describe, expect, test } from "bun:test"

import listTemplates from "@/data/list-templates.json"

describe("catalog-managed ready-made list templates", () => {
  test("all templates, including YouTube, use the same catalog workflow", () => {
    expect(
      listTemplates.find((template) => template.id === "youtube")
        ?.catalogPresetId
    ).toBe("youtube")
    for (const template of listTemplates)
      expect(template.catalogPresetId).toBeTruthy()
  })
  test.each([
    ["meta", "meta"],
    ["telegram", "telegram"],
    ["whatsapp", "whatsapp"],
    ["kino_pub", "kinopub"],
  ])("%s opens its managed catalog preset", (templateId, catalogPresetId) => {
    const template = listTemplates.find(
      (candidate) => candidate.id === templateId
    )

    expect(template).toBeDefined()
    expect(template?.catalogPresetId).toBe(catalogPresetId)
  })
})
