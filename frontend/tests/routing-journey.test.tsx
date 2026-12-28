import { describe, expect, test } from "bun:test"
import { createInstance } from "i18next"
import { renderToStaticMarkup } from "react-dom/server"
import { I18nextProvider } from "react-i18next"
import type {
  RoutingTestEntry,
  RoutingTestResponse,
} from "../src/api/generated/model"
import { RoutingJourney } from "../src/components/overview/routing-journey"
import { matchesRoutingSource, routingJourney } from "../src/components/overview/routing-journey-model"
import { ruTranslation } from "../src/i18n/ru"

function sample() {
  const entry: RoutingTestEntry = {
    ip: "192.0.2.1",
    expected_outbound: "pool",
    actual_outbound: "pool",
    ok: true,
    evaluation: "matched",
    unknown_conditions: [],
    expected_rule_index: 0,
    actual_rule_index: 0,
    kernel_route: {
      route_status: "resolved",
      interface: "nwg1",
      table: 152,
      fwmark: 0x40000,
      detail: "",
    },
    list_matches: [
      { list: "direct", via: "example.org" },
      { list: "auto", via: "www.example.org" },
    ],
    group_member: "member4",
    probe_reason: "membership",
  }
  const d: RoutingTestResponse = {
    target: "www.example.org",
    is_domain: true,
    config_scope: "active",
    unapplied_draft: false,
    resolved_ips: [entry.ip],
    warnings: [],
    no_matching_rule: false,
    results: [entry],
    probe_list: "auto",
    rule_diagnostics: ["pool", "backup", "tcp", "disabled"].map(
      (outbound, rule_index) => ({
        rule_index,
        outbound,
        rule: { outbound, enabled: rule_index !== 3 },
        target_in_lists: true,
        interface_name: "-",
        ip_rows: [
          {
            ip: entry.ip,
            in_lists: true,
            in_ipset: true,
            evaluation: rule_index === 2 ? "insufficient_context" : "matched",
            unknown_conditions: rule_index === 2 ? ["port"] : [],
          },
        ],
      })
    ),
  }
  return { d, entry }
}
async function render(d: RoutingTestResponse) {
  const i18n = createInstance()
  await i18n.init({
    lng: "ru",
    resources: { ru: { translation: ruTranslation } },
    interpolation: { escapeValue: false },
  })
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <RoutingJourney diagnostics={d} />
    </I18nextProvider>
  )
}
describe("routing journey", () => {
  test("explains overlap, separates conditional rules, and never invents provenance", async () => {
    const { d, entry } = sample()
    const trace = routingJourney(d, entry)
    expect(trace.candidates).toEqual([
      { index: 1, tag: "backup", conditional: false },
      { index: 2, tag: "tcp", conditional: true },
    ])
    expect(trace.matches.length).toBe(2)
    expect(trace.probe?.via).toBe("www.example.org")
    const html = await render(d)
    expect(html).toContain("но стоит ниже")
    expect(html).toContain("нужны данные пакета")
    expect(html).toContain("Данных о том, как добавили запись, нет")
    expect(html).not.toContain("Реестр подтвердил")
    entry.probe_outbound = "old-tunnel"
    entry.probe_reason = "registry"
    const confirmed = await render(d)
    expect(confirmed).toContain("old-tunnel")
    expect(confirmed).toContain("Реестр подтвердил")
    expect(confirmed).toContain("member4")
  })
  test("unknown packet context and absent DNS never imply a verified route", async () => {
    const { d, entry } = sample()
    entry.actual_rule_index = 1
    expect(routingJourney(d, entry).agreement).toBe("differentRule")
    entry.ok = false
    expect(routingJourney(d, entry).agreement).toBe("differentExit")
    entry.evaluation = "insufficient_context"
    expect(routingJourney(d, entry).agreement).toBe("unknown")
    d.resolved_ips = []
    expect(routingJourney(d, entry).family).toBeNull()
    expect(routingJourney(d, entry).candidates).toHaveLength(0)
    const html = await render(d)
    expect(html).toContain("Без IP")
    expect(html).not.toContain("Участник по метке")
  })
  test("old or stale device responses are never interpreted as the requested device", () => {
    const { d } = sample()
    expect(matchesRoutingSource("", d)).toBe(true)
    expect(matchesRoutingSource("192.168.1.44", d)).toBe(false)
    d.source_ip = "2001:db8::44"
    expect(matchesRoutingSource("2001:0DB8:0::44", d)).toBe(true)
    expect(matchesRoutingSource("", d)).toBe(false)
    expect(matchesRoutingSource("2001:db8::45", d)).toBe(false)
  })

  test("device policy is separate from the resolver used for the test", async () => {
    const { d } = sample()
    d.source_ip = "192.168.1.44"
    d.client_dns_scope = "list"
    d.client_dns_servers = ["quad9"]
    const html = await render(d)
    expect(html).toContain("192.168.1.44")
    expect(html).toContain("DNS списка: quad9")
    expect(html).not.toContain("По всем устройствам")
  })
  test("per-family observations use exact destination and only the service's mark bits", async () => {
    const { d, entry } = sample()
    const v6 = { ...entry, ip: "2001:db8::1", group_member: "member6" }
    d.fwmark_mask = 0xff0000
    d.results.push(v6)
    d.resolved_ips.push(v6.ip)
    d.connections = {
      snapshot_available: true,
      truncated: true,
      snapshot_at: 1,
      total: 4,
      items: [0x40008, 0x50000, 0x40000].map((mark, i) => ({
        destination: i === 2 ? "2001:db8::10" : "2001:0db8:0:0:0:0:0:1",
        source: "2001:db8::2",
        mark,
        state: "ESTABLISHED",
        source_port: 1200 + i,
        destination_port: 443,
        protocol: i === 1 ? "UDP" : "tcp",
        last_seen: 1,
      })),
    }
    expect(routingJourney(d, v6).observed).toEqual({
      matching: 1,
      different: 1,
      partial: true,
      transports: ["TCP/443: 1", "UDP/443: 1"],
      total: 2,
    })
    expect(routingJourney(d, entry).observed?.total).toBe(0)
    const html = await render(d)
    expect(html).toContain("member6")
    expect(html).toContain("TCP/443: 1 · UDP/443: 1")
    expect(html).toContain("По всем устройствам")
    expect(html).toContain("Снимок неполный")
    expect(html.match(/<details[^>]*open/g)?.length).toBe(2)
    d.connections.snapshot_available = false
    expect(routingJourney(d, v6).observed).toBeNull()
  })
})
