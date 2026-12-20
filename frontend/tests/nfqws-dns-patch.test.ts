import { test, expect } from "bun:test"
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { parseNfqwsConfig, formatNfqwsConfig } from "../src/lib/nfqws-config"
import { dnsPatchStatus, toggleDnsPatch } from "../src/lib/nfqws-dns-patch"

const root = join(
  import.meta.dir,
  "../../packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies"
)
for (const entry of readdirSync(root, { withFileTypes: true })) {
  if (!entry.isDirectory()) continue
  test("DoT/DoH round trip: " + entry.name, () => {
    const source = readFileSync(join(root, entry.name, "nfqws2.conf"), "utf8")
    const form = parseNfqwsConfig(source)
    const has = form.NFQWS_ARGS_CUSTOM.includes("--new=dns_dot_ip")
    expect(dnsPatchStatus(form)).toBe(has ? "on" : "off")
    const on = toggleDnsPatch(form, true)
    expect(dnsPatchStatus(on)).toBe("on")
    expect(on.TCP_PORTS.split(",")).toContain("853")
    if (!has) expect(toggleDnsPatch(on, false, form)).toEqual(form)
    const off = toggleDnsPatch(on, false)
    expect(dnsPatchStatus(off)).toBe("off")
    expect(off.NFQWS_ARGS_CUSTOM.split(" --skip").length).toBe(3)
    expect(off.NFQWS_ARGS_CUSTOM.replaceAll(" --skip", "")).toBe(
      on.NFQWS_ARGS_CUSTOM
    )
    expect(toggleDnsPatch(off, false)).toEqual(off)
    const saved = parseNfqwsConfig(formatNfqwsConfig(source, off))
    expect(toggleDnsPatch(saved, true)).toEqual(on)
    if (has) expect(on).toEqual(form)
  })
}
test("a modified DNS selector or a partial pair is left alone", () => {
  const base = parseNfqwsConfig(
    readFileSync(join(root, "03 max", "nfqws2.conf"), "utf8")
  )
  for (const edit of ["dns_dot_ip", "dns.google", "--filter-tcp=443,853"]) {
    const form = {
      ...base,
      NFQWS_ARGS_CUSTOM: base.NFQWS_ARGS_CUSTOM.replace(edit, "changed"),
    }
    expect(dnsPatchStatus(form)).toBe("conflict")
    expect(toggleDnsPatch(form, false)).toBe(form)
    expect(toggleDnsPatch(form, true)).toBe(form)
  }
})
