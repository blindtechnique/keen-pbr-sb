import type { NfqwsConfigForm } from "./nfqws-config"
import { mergePorts } from "./nfqws-studio"

// Keep these two selectors in sync with encrypted_dns_blocks() in the
// packaged presets. The fixture test checks every shipped strategy.
const tls = [
  "--filter-tcp=443,853",
  "--filter-l7=tls",
  "--hostlist-domains=common.dot.dns.yandex.net,safe.dot.dns.yandex.net,family.dot.dns.yandex.net,dns.opendns.com,doh.opendns.com,dns.google,dns.quad9.net,dns10.quad9.net,cloudflare-dns.com,one.one.one.one,dns.adguard-dns.com,dns.nextdns.io",
  "--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list",
  "--ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list",
  "--in-range=x",
  "--payload=tls_client_hello",
  "--lua-desync=multisplit:pos=midsld",
]
const dot = [
  "--filter-tcp=853",
  "--filter-l7=tls",
  "--ipset-ip=77.88.8.1,77.88.8.8,2a02:6b8::feed:0ff,2a02:6b8:0:1::feed:0ff,208.67.222.222,208.67.220.220,8.8.8.8,8.8.4.4,2001:4860:4860::8888,2001:4860:4860::8844,1.1.1.1,1.0.0.1,2606:4700:4700::1111,2606:4700:4700::1001,9.9.9.9,149.112.112.112",
  "--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list",
  "--ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list",
  "--in-range=x",
  "--payload=tls_client_hello",
  "--lua-desync=multisplit:pos=2",
]

type Match = { end: number; skipped: boolean }
function locate(raw: string) {
  const tokens = [...raw.matchAll(/\S+/g)]
  const found: Match[] = []
  const boundary = (word: string | undefined) =>
    !word || /^--new(?:=|$)/.test(word)
  // The first custom profile may have no --new marker. Retain all original
  // whitespace and boundaries, including the first subsequent YouTube profile.
  for (let i = 0; i < tokens.length; i++) {
    const marker = tokens[i - 1]?.[0]
    const profile =
      marker === "--new=dns_dot_ip"
        ? dot
        : !marker || marker === "--new=dns_tls_name"
          ? tls
          : null
    if (
      !profile ||
      !profile.every((token, offset) => tokens[i + offset]?.[0] === token)
    )
      continue
    const next = i + profile.length
    const last = tokens[next - 1]
    const end = last.index! + last[0].length
    const skipped = tokens[next]?.[0] === "--skip"
    if (!boundary(tokens[next + Number(skipped)]?.[0])) return null
    if (skipped && raw.slice(end, tokens[next].index!) !== " ") return null
    if ((profile === tls) !== (found.length === 0)) return null
    found.push({ end, skipped })
  }
  const names = tokens.filter((token) =>
    /^--new=dns_(tls_name|dot_ip)$/.test(token[0])
  )
  if (
    found.length === 2 &&
    found[0].skipped === found[1].skipped &&
    names.length === (tokens[0][0] === tls[0] ? 1 : 2)
  )
    return found
  if (
    found.length ||
    names.length ||
    /(?:--filter-tcp=\S*\b853\b|--hostlist-domains=\S*(?:dns\.google|dns\.quad9\.net|cloudflare-dns\.com))/.test(
      raw
    )
  )
    return null
  return []
}

function ports(form: NfqwsConfigForm) {
  try {
    const current = form.TCP_PORTS
    const has = (n: number) =>
      current.split(",").some((entry) => {
        const [a, b = a] = entry.split(/[:-]/).map(Number)
        return a <= n && n <= b
      })
    const extra = [443, 853].filter((n) => !has(n)).map(String)
    if (!extra.length) return current
    mergePorts([current, ...extra]) // also validates xt_multiport capacity
    return [current, ...extra].filter(Boolean).join(",")
  } catch {
    return null
  }
}

export function dnsPatchStatus(form: NfqwsConfigForm) {
  const profiles = locate(form.NFQWS_ARGS_CUSTOM)
  if (!profiles) return "conflict"
  if (profiles.length && !profiles[0].skipped && ports(form) === form.TCP_PORTS)
    return "on"
  if (!profiles.length && !form.NFQWS_BASE_ARGS.includes("zapret-antidpi.lua"))
    return "conflict"
  return ports(form) === null ? "conflict" : "off"
}

export function toggleDnsPatch(
  form: NfqwsConfigForm,
  enabled: boolean,
  baseline?: NfqwsConfigForm | null
): NfqwsConfigForm {
  // Undo an unsaved opt-in exactly (no dormant blocks or extra ports).
  if (!enabled && baseline && dnsPatchStatus(baseline) === "off") {
    const preview = toggleDnsPatch(baseline, true)
    if (
      form.NFQWS_ARGS_CUSTOM === preview.NFQWS_ARGS_CUSTOM &&
      form.TCP_PORTS === preview.TCP_PORTS
    ) {
      return {
        ...form,
        NFQWS_ARGS_CUSTOM: baseline.NFQWS_ARGS_CUSTOM,
        TCP_PORTS: baseline.TCP_PORTS,
      }
    }
  }
  const status = dnsPatchStatus(form)
  if (status === "conflict" || enabled === (status === "on")) return form
  let custom = form.NFQWS_ARGS_CUSTOM
  const profiles = locate(custom)!
  if (!profiles.length) {
    const prefix = custom.trim()
      ? custom.trimEnd() + "\n--new=dns_tls_name "
      : ""
    custom = prefix + tls.join(" ") + "\n--new=dns_dot_ip " + dot.join(" ")
  } else {
    for (const { end, skipped } of profiles.reverse()) {
      if (skipped !== enabled) continue
      custom =
        custom.slice(0, end) +
        (enabled ? "" : " --skip") +
        custom.slice(end + (enabled ? " --skip".length : 0))
    }
  }
  // TCP_PORTS is shared with operator-defined profiles. Never remove a port
  // from that shared capture list just because two selectors were disabled.
  return {
    ...form,
    NFQWS_ARGS_CUSTOM: custom,
    TCP_PORTS: enabled ? ports(form)! : form.TCP_PORTS,
  }
}
