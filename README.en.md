# keen-pbr-sb

[Русский](README.md) · [Website](https://blindtechnique.github.io/keen-pbr-sb/) · [Changelog](CHANGELOG.md)

Manage policy routing, device VPNs, list-based rules and failover on Keenetic / Netcraze. Native VPNs can be used without sing-box or nfqws2. Domain rules require clients to use the router's managed DNS path.

## Before installation

Back up the router and service. Enable open package support, Netfilter kernel modules, Xtables-addons and the component for your VPN. Use the root **Entware SSH shell**, not the router configuration CLI. Check `/opt/bin/opkg print-architecture`. Packages: `aarch64-3.10`, `mips-3.4`, `mipsel-3.4`. Do not substitute a different ABI.

Prepare HTTPS. Run these commands separately and stop on error. Remove wget-nossl only after wget-ssl has installed.

```sh
opkg update
opkg install ca-certificates wget-ssl
opkg remove wget-nossl
```

## Stable (recommended)

```sh
(
  set -e
  installer=$(mktemp /tmp/keen-pbr.XXXXXX)
  trap 'rm -f "$installer"' 0
  wget -T 30 -t 2 -O "$installer" https://raw.githubusercontent.com/blindtechnique/keen-pbr-sb/releases/latest/download/install.sh
  TMPDIR=/tmp KEEN_PBR_INSTALL_LANGUAGE=en KEEN_PBR_UPDATE_RELEASE_TAG= sh "$installer"
)
```

## Alpha (testing only)

```sh
(
  set -e
  installer=$(mktemp /tmp/keen-pbr-alpha.XXXXXX)
  trap 'rm -f "$installer"' 0
  wget -T 30 -t 2 -O "$installer" https://raw.githubusercontent.com/blindtechnique/keen-pbr-sb/alpha/install.sh
  TMPDIR=/tmp KEEN_PBR_INSTALL_LANGUAGE=en KEEN_PBR_UPDATE_RELEASE_TAG= sh "$installer" --alpha
)
```

## After installation

In Entware, use `keen-pbr --help` for grouped commands or `keen-pbr status` for routing status. The interactive installer labels each step. Set `NO_COLOR=1` for plain output. See [CLI examples](docs/content/docs/cli.ru.md) for per-device route checks and separate HTTPS probes from the router.

Open the router's LAN address on port 12121. Use the configured login method. You can set an independent panel password with `keen-pbr web-password set`. Review the channel and release notes before updating from the panel.

For support, run `keen-pbr doctor` in Entware if available. The local JSON summarizes routing checks, not internet reachability. Review it before sharing. Do not upload raw logs, credentials or backups.

[Offline routing demo](site/demo.html) · [Publication checklist](docs/demo-and-issues.ru.md) · [Package inventory](docs/reliability-stage4.ru.md)

[CLI](docs/content/docs/cli.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](LICENSE)
