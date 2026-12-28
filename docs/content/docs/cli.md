---
title: keen-pbr CLI usage
weight: 4
aliases:
  - /docs/advanced/cli/
  - /docs/advanced/signals/
---

`keen-pbr` can run the service, inspect live routing state, download list data, and print generated resolver configuration.

## Usage

```text
Usage: keen-pbr [options] <command>

Options:
  --config <path>    Path to JSON config file
  --log-level <lvl>  Log level: error, warn, info, verbose, debug
  --no-api           Disable REST API at runtime
  --use-raw-prerouting  Use raw PREROUTING for IPv4 forwarded traffic (iptables only)
  --version          Show version and exit
  --help             Show this help and exit

Commands:
  service
  status
  doctor
  web-password set|status|remove|entware-on|entware-off
  download
  generate-resolver-config <res>
  resolver-config-hash
  test-routing <ip-or-domain>
```

The config file is usually `/etc/keen-pbr/config.json` on OpenWrt and Debian, and `/opt/etc/keen-pbr/config.json` on Keenetic / NetCraze.

## Options

| Flag | Description |
|---|---|
| `--config <path>` | Path to the JSON config file. |
| `--log-level <lvl>` | Log verbosity: `error`, `warn`, `info`, `verbose`, or `debug`. |
| `--no-api` | Disable the REST API even if enabled in config. |
| `--use-raw-prerouting` | Opt in to raw-table IPv4 forwarded-traffic classification; available only with iptables. |
| `--version` | Print version and exit. |
| `--help` | Print help and exit. |

### `--use-raw-prerouting`

This option is disabled by default. It is intended for systems such as
KeeneticOS where another firewall manager can replace the `mangle` table. The
option moves only IPv4 forwarded-traffic classification to `raw PREROUTING`.
Router-originated traffic stays in `mangle OUTPUT`, and IPv6 continues to use
`mangle`.

On Keenetic the init script probes `iptable_raw.ko` and enables this path
automatically when it is usable. `KEEN_PBR_RAW_PREROUTING` in
`/opt/etc/keen-pbr/defaults` accepts `auto`, `on`, or `off`: `on` fails startup
when the capability is missing, while `off` provides an explicit compatibility
escape hatch. Because raw PREROUTING runs before conntrack, every forwarded
IPv4 packet is classified directly there.

## Commands

| Command | Description |
|---|---|
| `service` | Start the routing service in the foreground. |
| `status` | Show routing, route table, rule, and firewall verification status, then exit. |
| `doctor` | Print a local routing health report (JSON). Exit 0: checks OK, 1: attention, 2: incomplete or unavailable. No config, hostnames or raw logs. |
| `web-password set\|status\|remove\|entware-on\|entware-off` | [Set, check or disable the extra panel password](#separate-web-panel-password). |
| `download` | Download all URL-backed lists into cache, then exit. |
| `generate-resolver-config <res>` | Print generated resolver config to stdout. Supported resolvers: `dnsmasq-ipset`, `dnsmasq-nftset`. |
| `resolver-config-hash` | Print the MD5 hash of the generated domain-to-ipset mapping, then exit. |
| `test-routing <ip-or-domain>` | Explain routing decisions, active rules and observations for an IP or domain. |

## Separate web panel password

When Keenetic is the primary sign-in method, run `keen-pbr web-password set`
as root in the Entware SSH terminal while the service is running. Enter the
new panel password twice (at least 12 characters, at most 256 bytes). Input
is hidden. Do not pass a password on the command line.

Reload the sign-in page and choose **keen-pbr password**. No username is
needed. Confirm sensitive actions with the same password. Keenetic sign-in
remains available. Neither the router nor the Entware password changes.

- `keen-pbr web-password status` reports whether the additional login is enabled.
- `keen-pbr web-password set` creates or rotates the password.
- `keen-pbr web-password remove` disables the additional login.

Changes close existing panel sessions and take effect without restarting the
service. Both methods grant panel administrator access and require the same
protected connection. The extra login is off by default. Only a salted derived
key is stored in `auth.json`. Disabling authentication or switching to the
standalone local account removes the additional password.

On Keenetic, the setting lives in `/opt/etc/keen-pbr/auth.json` and survives
reboots. If you forget it, run `keen-pbr web-password set` again as root.
If the button is missing, check `keen-pbr web-password status` and reload the
sign-in page. For terminal help, run `keen-pbr web-password --help`.

## Signals

When `keen-pbr` is running as a managed service (daemon), you can also control it with Unix signals:

| Signal | Action |
|---|---|
| `SIGUSR1` | Re-verify routing tables and trigger immediate `urltest` latency checks |
| `SIGHUP` | Full reload: re-download lists if changed, re-apply firewall and routing rules |
| `SIGTERM` / `SIGINT` | Graceful shutdown |

Example full reload via signal:

```bash {filename="bash"}
kill -HUP $(cat /var/run/keen-pbr.pid)
```

## Examples

Check live routing and firewall state:

```bash {filename="bash"}
keen-pbr status
```

Example output:

```text
keen-pbr status - config: /etc/keen-pbr/config.json
Firewall backend: nftables

Outbounds:
  corp_vpn [interface] iface=corp_vpn fwmark=0x00010000 table=402
    route   table=402 default dev corp_vpn ............................... OK
    rule    0x00010000/0x00ff0000 -> table=402 pri=402 ........... OK [v4+v6]
  auto_vpn [urltest] fwmark=0x00060000 table=407
    route   table=407 default dev corp_vpn ............................... OK
    rule    0x00060000/0x00ff0000 -> table=407 pri=407 ........... OK [v4+v6]

Firewall:
  chain   KeenPbrTable / prerouting hook ............................... OK
  rule    kpbr4_generic -> MARK 0x00010000 ........................ MISSING
    rule not found in nftables prerouting chain

Overall: DEGRADED (2 check(s) failed)
Status values: OK / MISSING / MISMATCH / ERROR
```

Download all URL-backed lists:

```bash {filename="bash"}
keen-pbr download
```

Example output:

```text
[google] Not modified (304)
[internal.site] Skipped (no URL)
[generic] Skipped (no URL)
```

Generate resolver config:

```bash {filename="bash"}
keen-pbr generate-resolver-config dnsmasq-ipset
```

Example output:

```text
# Generated by keen-pbr (dnsmasq-ipset) - do not edit manually

address=/use-application-dns.net/

rebind-domain-ok=keen.pbr
server=/check.keen.pbr/127.0.0.88#53

server=10.100.100.100

# List: google
ipset=/google.com/www.google.com/.../kpbr4d_google,kpbr6d_google
```

The canary directive above is enabled by default. Set `dns.firefox_doh_canary`
to false to omit it; the resolver config hash reflects the setting.

Print the resolver config hash:

```bash {filename="bash"}
keen-pbr resolver-config-hash
```

Example output:

```text
6aa71fa9012013b242460b9d1e173d82
```

Explain how a route is chosen:

```bash {filename="bash"}
keen-pbr test-routing google.com
```

This uses the active configuration. For names, the test queries DNS and explains IPv4 and IPv6 separately. The resolver shown is the one queried, not necessarily its upstream; caches may intervene. IP literals skip DNS. The command does not contact the website.

- **Configured path:** matching lists, the first applicable rule and competing rules. The result can remain uncertain when a rule needs a port, a device or other packet context.
- **Active rules:** kernel set matches, the group member published for that address family and the kernel route lookup. `OK` does not mean that the site loaded.
- **Observations:** when available, the daemon reports connections to that IP and compares only the service's mark bits. Sites can share an IP. The nfqws2 profile conditions do not prove packet processing. Use the panel for a separate reachability test.

The daemon keeps the 256 most recent distinct probe additions for the current list file in memory. The reason describes the past addition, not present reachability. After a restart, for manual entries or when the source differs, only list membership may be known.

Excerpt:

```text
Target: google.com
Resolved IPs: 2001:4860:4860::8888, 142.250.74.14

IP                        | List Match               | Expected Outbound  | Actual Outbound    | Status
---------------------------------------------------------------------------------------------------
2001:4860:4860::8888      | google (via google.com)  | corp_vpn           | corp_vpn           | OK
142.250.74.14             | google (via google.com)  | corp_vpn           | corp_vpn           | OK
```
