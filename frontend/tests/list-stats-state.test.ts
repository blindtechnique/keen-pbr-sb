import { describe, expect, test } from "bun:test"

import {
  getListStatsState,
  getProbeFileDomains,
} from "../src/pages/lists-utils"

describe("list stats state", () => {
  test("a list stored in the configuration is counted, even when empty", () => {
    expect(
      getListStatsState({
        stats: { totalHosts: 0, ipv4Subnets: 0, ipv6Subnets: 0 },
      })
    ).toBe("counted")
  })

  test("a downloaded list reports that it arrived, not a count we do not have", () => {
    expect(getListStatsState({ lastUpdated: "2026-08-04T10:02:14Z" })).toBe(
      "loaded"
    )
  })

  // Это и есть та пара, которую раньше было не различить: оба показывались
  // прочерком, и пустой список выглядел так же, как ни разу не скачавшийся.
  test("a list that never downloaded is not the same as an empty one", () => {
    expect(getListStatsState({})).toBe("notLoaded")
    expect(getListStatsState({ lastUpdated: "" })).toBe("notLoaded")
  })

  test("only a URL has a download status, even for mixed lists", () => {
    const draft = { file: "/opt/custom.lst", url: "" }
    expect(getListStatsState({ draft })).toBe("file")
    expect(getListStatsState({ draft, lastUpdated: "old" })).toBe("file")
    const mixed = { ...draft, url: "https://example.test/hosts" }
    expect(getListStatsState({ draft: mixed })).toBe("notLoaded")
    expect(getListStatsState({ draft: mixed, lastUpdated: "now" })).toBe(
      "loaded"
    )
  })
})

describe("probe file entries", () => {
  const id = "custom-probe"
  const file = "/opt/etc/custom/hosts.lst"
  const hosts = {
    available: true,
    list_name: id,
    list_file: file,
    routed: ["first.test", "last.test"],
    excluded: ["never.test"],
    reviews: [{ host: "first.test" }],
  }

  test("reads all routed hosts, not the last pass, reviews or exclusions", () => {
    expect(getProbeFileDomains(id, file, hosts)).toEqual(hosts.routed)
    expect(getProbeFileDomains(id, file, { ...hosts, routed: [] })).toEqual([])
  })

  test("unavailable and mismatched sources never masquerade as an empty file", () => {
    expect(getProbeFileDomains(id, file, undefined)).toBeUndefined()
    expect(
      getProbeFileDomains(id, file, { ...hosts, available: false })
    ).toBeUndefined()
    expect(getProbeFileDomains("other", file, hosts)).toBeUndefined()
    expect(getProbeFileDomains(id, undefined, hosts)).toBeUndefined()
    expect(
      getProbeFileDomains(id, "/changed", { ...hosts, config_is_draft: true })
    ).toBeUndefined()
  })
})
