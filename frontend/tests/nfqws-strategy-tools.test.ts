import { test, expect } from "bun:test"
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { parseNfqwsConfig, formatNfqwsConfig } from "../src/lib/nfqws-config"
import {
  activeBlobs,
  blobBindingsChanged,
  changeBlob,
} from "../src/lib/nfqws-blobs"
import { ipv6Scopes, wanIpv6, wanNames } from "../src/lib/nfqws-wan"

const root = join(
  import.meta.dir,
  "../../packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies"
)
for (const entry of readdirSync(root, { withFileTypes: true })) {
  if (!entry.isDirectory()) continue
  test("active blob replacements: " + entry.name, () => {
    const source = readFileSync(
      join(root, entry.name, "nfqws2.conf"),
      "utf8"
    ).replaceAll("\r\n", "\n")
    const form = parseNfqwsConfig(source)
    const bindings = activeBlobs(form)
    if (source.includes(":blob=tls_clienthello:"))
      expect(bindings.some((b) => b.alias === "tls_clienthello")).toBe(true)
    for (const { alias, path, file } of bindings) {
      const changed = changeBlob(form, alias, "new.bin", ["new.bin"])
      expect(blobBindingsChanged(changed, form)).toBe(true)
      const rendered = formatNfqwsConfig(source, changed)
      expect(rendered).toBe(
        source.replace(
          "--blob=" + alias + ":@" + path,
          "--blob=" + alias + ":@/opt/etc/nfqws2/blobs/new.bin"
        )
      )
      expect(changeBlob(changed, alias, file, [file])).toEqual(form)
    }
  })
}

test("only unambiguous active references, no path input or other section edits", () => {
  const base = "--blob=x:@/opt/etc/nfqws2/blobs/a.bin"
  const form = {
    ...parseNfqwsConfig(""),
    NFQWS_BASE_ARGS:
      base + "\n--blob=y:@/opt/etc/nfqws2/blobs/b.bin\n--blob=z:@/tmp/z.bin",
    NFQWS_ARGS:
      "--lua-desync=fake:blob=x --lua-desync=fake:blob=0xdead --lua-desync=fake:blob=z",
    NFQWS_ARGS_QUIC:
      "--lua-desync=fake:blob=x:optional --new --lua-desync=fake:blob=y --skip",
    NFQWS_ARGS_UDP: "# --lua-desync=fake:blob=y",
  }
  expect(activeBlobs(form).map((b) => [b.alias, b.references])).toEqual([
    ["x", ["NFQWS_ARGS", "NFQWS_ARGS_QUIC"]],
  ])
  expect(activeBlobs({ ...form, NFQWS_ARGS_CUSTOM: base })).toEqual([])
  for (const name of [
    "../a.bin",
    "file.txt",
    "a b.bin",
    "$HOME.bin",
    "unlisted.bin",
  ]) {
    expect(
      changeBlob(form, "x", name, [
        "../a.bin",
        "file.txt",
        "a b.bin",
        "$HOME.bin",
      ])
    ).toBe(form)
  }
})

test("WAN diagnosis distinguishes link-local, ULA, global and reserved IPv6", () => {
  expect(
    ipv6Scopes({
      name: "wan0",
      status: "up",
      ipv6_addresses: [
        "fe80::1/64",
        "FEBF:12::1",
        "fd00::2",
        "fc00::3",
        "2606::1",
        "3fff:1000::1/64",
        "2001:db8::1",
        "3fff:fff::1",
        "::1",
        "ff02::1",
        "2606::2/129",
        "not-v6",
      ],
    })
  ).toEqual({ global: 2, local: 2, link: 2, other: 6 })
})

test("WAN IPv6 is specific to the selected link and to usable global addresses", () => {
  expect(wanNames(" eth3, ppp0 eth3  ")).toEqual(["eth3", "ppp0"])
  expect(wanNames("")).toEqual([])
  const up = {
    name: "eth3",
    status: "up" as const,
    ipv6_addresses: ["fe80::1/64", "2a01:1234::2/64"],
  }
  expect(wanIpv6("eth3", [up])).toBe("global")
  expect(wanIpv6("eth", [up])).toBe("missing")
  expect(wanIpv6("ppp0", [up, { name: "ppp0", status: "up" }])).toBe("none")
  expect(wanIpv6("eth3", [{ ...up, carrier: false }])).toBe("down")
  expect(wanIpv6("eth3", [{ ...up, status: "down" }])).toBe("down")
  expect(
    wanIpv6("eth3", [
      {
        ...up,
        ipv6_addresses: [
          "::1",
          "fc00::1/64",
          "fe80::1",
          "2001:0db8::1",
          "3fff:345::1",
          "2a00:::1/64",
          "2606::1/129",
        ],
      },
    ])
  ).toBe("none")
})
