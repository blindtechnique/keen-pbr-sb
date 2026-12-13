import { useGetTunnelProbeHosts } from "@/api/generated/keen-api"
import type { TunnelProbeConfig } from "@/api/generated/model/tunnelProbeConfig"
import { getProbeFileDomains } from "@/pages/lists-utils"

// Share the Settings cache. This is a read of the active automation file;
// it neither starts a probe nor sends the path from the form to the router.
export function useProbeListFile(
  probe: TunnelProbeConfig | undefined,
  id: string | undefined,
  file: string | undefined
) {
  const enabled = Boolean(probe?.enabled && id && probe.list === id && file)
  const query = useGetTunnelProbeHosts({
    query: {
      enabled,
      retry: false,
      refetchOnMount: "always",
      refetchOnWindowFocus: true,
      refetchInterval: 30_000,
    },
  })
  if (!enabled || query.isError || query.data?.status !== 200) return undefined
  return getProbeFileDomains(id, file, query.data.data)
}
