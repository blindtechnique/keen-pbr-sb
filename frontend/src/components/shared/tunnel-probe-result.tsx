import { useTranslation } from "react-i18next"

import type { TunnelProbeStateResponse } from "@/api/generated/model/tunnelProbeStateResponse"

export function TunnelProbeResult({
  state,
}: {
  state: TunnelProbeStateResponse
}) {
  const { t } = useTranslation()
  const pathResult = (result?: string, code?: number) => {
    if (result === "redirect") return t("pages.settings.general.probeRedirect", { code })
    if (code) return "HTTP " + code
    if (result === "bind") return t("pages.settings.general.probeBind")
    if (result === "tls") return t("pages.settings.general.probeTls")
    if (result === "resolve") return t("pages.settings.general.probeResolve")
    if (result === "connect") return t("pages.settings.general.probeConnect")
    if (result === "timeout") return t("pages.settings.general.probeTimeout")
    if (result === "no_response") return t("pages.settings.general.probeSilent")
    return t("pages.settings.general.probeIpsPending")
  }
  const routed = state.routed ?? []
  const unknown = state.registry_unknown ?? []
  const heldBack = (state.held_back ?? []).filter(
    (host) => !unknown.includes(host)
  )
  const registry = state.registry_status
  const registryLabel =
    registry === "current"
      ? t("pages.settings.general.probeIndexReady")
      : registry === "cached"
        ? t("pages.settings.general.probeIndexCached")
        : registry === "updating"
          ? t("pages.settings.general.probeIndexUpdating")
          : registry === "stale"
            ? t("pages.settings.general.probeIndexStale")
            : t("pages.settings.general.probeIndexUnavailable")

  return (
    <div className="space-y-1 text-[13px] text-muted-foreground">
      {!!state.ip_observations?.length && (
        <details>
          <summary>
            {t("pages.settings.general.probeIpsTitle")} (
            {state.ip_observations.length})
          </summary>
          <p>{t("pages.settings.general.probeScope")}</p>
          <ul className="divide-y">
            {state.ip_observations.map((item) => (
              <li
                key={item.host + "/" + item.address}
                className="py-2 break-all"
              >
                <strong>{item.address}</strong>{" "}
                {t("pages.settings.general.probeIpsTarget", {
                  host: item.host,
                })}
                <p>
                  {item.outbound} ·{" "}
                  {new Date(item.observed_at_ms).toLocaleString()}
                </p>
                {(item.direct_result || item.tunnel_result) && (
                  <p>
                    {t("pages.settings.general.probePaths", {
                      direct: pathResult(item.direct_result, item.direct_http),
                      tunnel: pathResult(item.tunnel_result, item.tunnel_http),
                    })}
                  </p>
                )}
                <p>
                  {t("pages.settings.general.probeIpsCounts", {
                    count: item.samples,
                    matches: item.differences,
                  })}
                </p>
                <p>
                  {item.status === "direct"
                    ? t("pages.settings.general.probeIpsDirect")
                    : item.status === "unconfirmed"
                      ? t("pages.settings.general.probeIpsNoProof")
                      : item.status === "confirmed"
                        ? t("pages.settings.general.probeIpsProof")
                        : item.status === "observing"
                          ? t("pages.settings.general.probeIpsWatching")
                          : t("pages.settings.general.probeIpsPending")}
                </p>
              </li>
            ))}
          </ul>
        </details>
      )}
      {state.refusal ? (
        <p>
          {t("pages.settings.general.tunnelProbeRefused", {
            reason: state.refusal,
          })}
        </p>
      ) : state.ever_ran && registry && registry !== "disabled" ? (
        <p>
          {t("pages.settings.general.probeCounts", {
            checked: state.probed ?? 0,
            routed: routed.length,
            pending: state.registry_pending ?? 0,
            held: heldBack.length,
          })}
        </p>
      ) : state.ever_ran ? (
        <p>{state.summary}</p>
      ) : (
        <p>{t("pages.settings.general.tunnelProbeNoPassYet")}</p>
      )}

      {registry && registry !== "disabled" && !state.refusal ? (
        <p>
          {registryLabel}
          {state.registry_updated_at_unix_ms
            ? t("pages.settings.general.probeIndexDate", {
                date: new Date(
                  state.registry_updated_at_unix_ms
                ).toLocaleString(),
              })
            : null}
        </p>
      ) : null}
      {unknown.length > 0 ? (
        <p className="break-all">
          {t("pages.settings.general.probeIndexUnknown", {
            hosts: unknown.join(", "),
          })}
        </p>
      ) : null}
      {state.summary &&
      state.ever_ran &&
      registry &&
      registry !== "disabled" ? (
        <details className="break-words">
          <summary className="cursor-pointer text-primary">
            {t("pages.settings.general.probeDetails")}
          </summary>
          {state.summary}
        </details>
      ) : null}
      {routed.length > 0 ? (
        <p className="text-foreground">
          {t("pages.settings.general.tunnelProbeRouted", {
            hosts: routed.join(", "),
          })}
        </p>
      ) : null}

      {heldBack.length > 0 ? (
        <p>
          {t("pages.settings.general.tunnelProbeHeldBack", {
            hosts: heldBack.join(", "),
          })}
        </p>
      ) : null}
    </div>
  )
}
