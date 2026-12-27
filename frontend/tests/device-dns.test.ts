import { expect, test } from "bun:test"
import {
  assignDeviceDns,
  clientIps,
  deviceServerIp,
  deviceDnsOptions,
  keptAssignments,
} from "../src/lib/device-dns"
import {
  buildUpdatedConfigForDnsServersDelete,
  getDnsServerDeleteImpact,
} from "../src/pages/dns-servers-utils"
import {
  compareConfigEffects,
  summarizeConfigEffects,
} from "../src/lib/config-apply-guidance"

test("DoH selection retains the configured tag, not a URL or its bootstrap address", () => {
  const server = {
    tag: "secure",
    display_name: "Secure",
    type: "doh" as const,
    ips: ["9.9.9.9"],
    address: "https://dns.example/query?account=demo",
    detour: "vpn",
  }
  expect(deviceDnsOptions([server])).toEqual([
    { value: "secure", label: "Secure · DoH", ip: "" },
  ])
  expect(
    deviceDnsOptions([{ ...server, address: "http://dns.example" }])
  ).toEqual([])
  expect(assignDeviceDns([], "fd00::7", server.tag)).toEqual([
    { client: "fd00::7", server: "secure" },
  ])
})

const v4 = { client: "192.168.1.10", server: "v4" }
const v6 = { client: "fd00::10", server: "v6" }
const policy = {
  enabled: true,
  only_clients: [v4.client, v6.client],
  device_servers: [v4, v6],
}
const config = {
  dns: {
    client_dns_enforcement: policy,
    servers: [
      { tag: "v4", address: "9.9.9.9" },
      { tag: "v6", address: "2620:fe::fe" },
    ],
  },
}

test("DNS endpoints cannot silently downgrade an encrypted, tunneled or local resolver", () => {
  for (const address of [
    "",
    "dns.example",
    "127.0.0.1",
    "192.168.1.1",
    "fd00::1",
    "::1",
    "::ffff:9.9.9.9",
    "9.9.9.9:5353",
    "[2620:fe::fe]:853",
    "999.1.2.3",
    "224.0.0.1",
    "198.51.100.1",
    "2001:db8::8",
  ])
    expect(deviceServerIp({ tag: "a", address })).toBeNull()
  expect(
    deviceServerIp({ tag: "a", address: "9.9.9.9", type: "doh" })
  ).toBeNull()
  expect(
    deviceServerIp({ tag: "a", address: "9.9.9.9", detour: "test" })
  ).toBeNull()
  expect(deviceServerIp({ tag: "a", address: "9.9.9.9:53" })).toBe("9.9.9.9")
  expect(deviceServerIp({ tag: "a", address: "[2620:fe::fe]:53" })).toBe(
    "2620:fe::fe"
  )
})
test("untargeted DNS and removed addresses never retain an override", () => {
  expect(clientIps(null)).toBeUndefined()
  expect(clientIps("")).toEqual([])
  expect(keptAssignments(null, [v4, v6])).toBeUndefined()
  expect(keptAssignments("fd00::10, 192.168.1.11", [v4, v6])).toEqual([v6])
  expect(assignDeviceDns([v4, v6], v6.client, "")).toEqual([v4])
  expect(assignDeviceDns([v4, v6], v6.client, "another")).toEqual([
    v4,
    { ...v6, server: "another" },
  ])
})
test("deleting an assigned server lists affected IPs and only resets those to router DNS", () => {
  expect(getDnsServerDeleteImpact(config, ["v4"]).deviceCount).toBe(1)
  expect(
    buildUpdatedConfigForDnsServersDelete(config, ["v4"], true).dns
      ?.client_dns_enforcement
  ).toEqual({ ...policy, device_servers: [v6] })
  expect(
    buildUpdatedConfigForDnsServersDelete(config, ["v4"], false).dns
      ?.client_dns_enforcement
  ).toEqual(policy)
})
test("apply suggestions include real device DNS changes but ignore ordering", () => {
  const delta = (rows: typeof policy.device_servers) =>
    compareConfigEffects(
      summarizeConfigEffects(config),
      summarizeConfigEffects({
        dns: {
          ...config.dns,
          client_dns_enforcement: { ...policy, device_servers: rows },
        },
      })
    )
  expect(delta([v6, v4])).toBe("none")
  expect(delta([v4])).toBe("dns")
})
