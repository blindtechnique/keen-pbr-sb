import type { ConfigObject } from "@/api/generated/model/configObject"
import { provisionTunnelProbe } from "@/lib/tunnel-probe-provisioning"

export function draftOf(config: ConfigObject) {
  return {
    ttlBypassEnabled: config.daemon?.ttl_bypass_enabled ?? true,
    tunnelProbeEnabled: config.tunnel_probe?.enabled ?? false,
    tunnelProbeOutbound: config.tunnel_probe?.outbound ?? "",
    tunnelProbeList: config.tunnel_probe?.list ?? "",
    ipEnabled: config.tunnel_probe?.ip_enabled ?? false,
    observeOnly: config.tunnel_probe?.ip_observe_only ?? false,
  }
}

export function updateNfqwsPanelConfig(
  config: ConfigObject,
  draft: ReturnType<typeof draftOf>,
  section: "ttl" | "probe"
): ConfigObject {
  if (section === "ttl")
    return {
      ...config,
      daemon: { ...config.daemon, ttl_bypass_enabled: draft.ttlBypassEnabled },
    }
  const before = draftOf(config)
  // Changing IP observation alone must not provision or repair a rule, even
  // when its operator has deliberately left the current setup incomplete.
  if (
    before.tunnelProbeEnabled === draft.tunnelProbeEnabled &&
    before.tunnelProbeOutbound === draft.tunnelProbeOutbound &&
    before.tunnelProbeList === draft.tunnelProbeList
  )
    return {
      ...config,
      tunnel_probe: {
        ...config.tunnel_probe,
        ip_enabled: draft.ipEnabled,
        ip_observe_only: draft.observeOnly,
      },
    }
  const provisioned = provisionTunnelProbe(config, {
    enabled: draft.tunnelProbeEnabled,
    outbound: draft.tunnelProbeOutbound,
    list: draft.tunnelProbeList,
  })

  return {
    ...provisioned.config,
    tunnel_probe: {
      ...config.tunnel_probe,
      ip_enabled: draft.ipEnabled,
      ip_observe_only: draft.observeOnly,
      enabled: draft.tunnelProbeEnabled,
      // Empty means "not named". Sending "" would be a name that matches
      // nothing, and the daemon would refuse it as a missing outbound rather
      // than as an unset one.
      outbound: provisioned.resolved.outbound || undefined,
      list: provisioned.resolved.list || undefined,
    },
  }
}
