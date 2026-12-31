# keen-pbr-sb

[Русский](README.md) · [Website](https://blindtechnique.github.io/keen-pbr-sb/) · [Changelog](CHANGELOG.md) · [Installation](#stable-recommended) · [Examples](#home-examples) · [Screenshots](#screenshots)

**VPN where you need it.** Route video on your TV through a VPN, keep games on your regular connection and manage both from a Keenetic or Netcraze router. You don't need a VPN app on each device. The installer offers sing-box for proxies and subscriptions, and nfqws2 for direct connections. Both are optional with a native VPN.

## Before installation

Back up the router and service. Enable open package support, Netfilter kernel modules, Xtables-addons and the component for your VPN. Use the root **Entware SSH shell**, not the router configuration CLI. Check `/opt/bin/opkg print-architecture`. Packages: `aarch64-3.10`, `mips-3.4`, `mipsel-3.4`. Do not substitute a different ABI.

Prepare HTTPS in Entware. Stop if either command fails.

```sh
opkg update &&
opkg install curl ca-certificates openssl-util
```

## Stable (recommended)

```sh
curl -fsSL https://blindtechnique.github.io/keen-pbr-sb/install.sh | sh
```

<details>
<summary>If GitHub Pages is unavailable, download from the Stable release on GitHub</summary>

```sh
(
  set -e
  installer=$(mktemp /tmp/keen-pbr.XXXXXX)
  trap 'rm -f "$installer"' 0
  curl -fL --connect-timeout 15 --max-time 120 --retry 2 -o "$installer" https://github.com/blindtechnique/keen-pbr-sb/releases/latest/download/install.sh
  TMPDIR=/tmp KEEN_PBR_INSTALL_LANGUAGE=en KEEN_PBR_UPDATE_RELEASE_TAG= sh "$installer"
)
```

</details>

For test builds only, see the [Alpha installation guide](https://github.com/blindtechnique/keen-pbr-sb/blob/alpha/README.md#установка-alpha).

## After installation

In Entware, use `keen-pbr --help` for grouped commands or `keen-pbr status` for routing status. The interactive installer labels each step. Set `NO_COLOR=1` for plain output. See [CLI examples](docs/content/docs/cli.md) for per-device route checks and separate HTTPS probes from the router.

Open the router's LAN address on port 12121. Use the configured login method. You can set an independent panel password with `keen-pbr web-password set`. Review the channel and release notes before updating from the panel.

For [support](https://github.com/blindtechnique/keen-pbr-sb/issues/new/choose), run `keen-pbr doctor` in Entware. The local JSON summarizes routing checks, not internet reachability. Review it before sharing. Do not upload raw logs, credentials or backups.

## Home examples

- **One TV, all apps:** reserve its IPv4 address, assign a VPN or group, then set the rule to block direct access if the VPN fails. This does not cover IPv6.
- **Only certain sites:** choose a service in the catalog and assign a route. Clients should use DNS through the router. Per-device DNS and DoH still feed domain rules; an app using its own encrypted DNS may bypass them.
- **Missing images:** the probe compares direct access with the rule's active tunnel. By default it adds a domain only if the tunnel helps and the domain appears in Antifilter. IP checks are opt-in. Strict mode downloads a signed index automatically and requires both an exact IP match and two comparisons in favor of the tunnel. Observation alone does not change routes.
- **YouTube and Shorts:** start with Balanced. If a download stalls or starts slowly, auto-selection can try another variant on the next connection, even with the panel closed. The router measures data transfer, not time to the first video frame.
- **Evening routing:** schedule a rule in a fixed UTC offset. Outside that interval, subsequent rules apply. The dashboard shows observed traffic since router-local midnight, not a provider bill.
- **While away:** connect to your home VPN server. Outbound VPNs can use a different protocol if the router exposes them as routes.

## Updating

Download a backup, then choose Stable under **Settings → Maintenance** and confirm the update. If the panel recognizes an unmodified built-in nfqws2 profile, it installs the new revision of the same profile and keeps the previous file for rollback. Custom profiles and manual edits are preserved. The nfqws2 package is updated separately.

## Screenshots

Captured on [Stable 3.5.0-20261228071908](https://github.com/blindtechnique/keen-pbr-sb/releases/tag/v3.5.0-20261228071908) with sample data.

[![Dashboard](docs/images/dashboard.webp)](https://blindtechnique.github.io/keen-pbr-sb/#p1)

[Routing rules](docs/images/rules.webp) · [nfqws2 profiles](docs/images/nfqws.webp) · [Offline demo files](site) · [Compatibility](docs/compatibility.md)

[CLI](docs/content/docs/cli.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](LICENSE)
