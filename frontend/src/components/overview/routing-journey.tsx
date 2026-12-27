import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"
import type { ConfigObject, RoutingTestResponse } from "@/api/generated/model"
import { getListReferenceLabel } from "@/lib/list-display"
import {
  getRoutingOutboundLabel,
  isKnownRoutingOutbound,
} from "./routing-diagnostics-path"
import { routingJourney } from "./routing-journey-model"

function Step({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid min-w-0 gap-x-4 gap-y-1 py-1.5 sm:grid-cols-[12rem_minmax(0,1fr)]">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  )
}

export function RoutingJourney({
  diagnostics: d,
  lists,
  outbounds,
  interfaceLabelFor,
}: {
  diagnostics: RoutingTestResponse
  lists?: ConfigObject["lists"]
  outbounds?: ConfigObject["outbounds"]
  interfaceLabelFor?: (name: string) => string
}) {
  const { t } = useTranslation()
  const label = (tag: string) =>
    tag === "(default)"
      ? t("overview.routingDiagnostics.pathDefault")
      : !isKnownRoutingOutbound(tag)
        ? t("overview.routingDiagnostics.pathUnknown")
        : getRoutingOutboundLabel(tag, outbounds ?? [], interfaceLabelFor)
  const route = (index: number | undefined, tag: string) =>
    index == null
      ? label(tag)
      : t("overview.routingJourney.rule", {
          number: index + 1,
          exit: label(tag),
        })
  const showFamilies = new Set<string | null>()
  const ipv6 = d.resolved_ips.filter((ip) => ip.includes(":")).length
  return (
    <section
      className="min-w-0 space-y-2 text-sm"
      aria-label={t("overview.routingJourney.heading")}
    >
      <h4 className="font-medium">{t("overview.routingJourney.heading")}</h4>
      <dl>
        {d.source_ip && (
          <Step label={t("overview.routingTest.device")}>
            {d.source_ip}
            {d.client_dns_scope && (
              <div>
                {d.client_dns_scope === "device" ? t("overview.routingJourney.deviceDns")
                  : d.client_dns_scope === "list" ? t("overview.routingJourney.listDns")
                  : d.client_dns_scope === "domain" ? t("overview.routingJourney.domainDns")
                  : d.client_dns_scope === "router" ? t("overview.routingJourney.routerDns")
                  : t("overview.routingJourney.noForcedDns")}
                {d.client_dns_servers?.length ? ": " + d.client_dns_servers.join(", ") : null}
              </div>
            )}
            {d.is_domain && (
              <p className="text-xs text-muted-foreground">
                {t("overview.routingJourney.sourceScope")}
              </p>
            )}
          </Step>
        )}
        <Step label={t("overview.routingJourney.dns")}>
          {!d.is_domain ? (
            t("overview.routingJourney.literal")
          ) : (
            <>
              {d.dns_server ??
                (d.dns_source === "system_resolver"
                  ? t("overview.routingDiagnostics.evidence.dnsSystem")
                  : t("overview.routingDiagnostics.pathUnknown"))}
              <span className="ml-3 text-muted-foreground">
                {t("overview.routingJourney.familyCounts", {
                  v4: d.resolved_ips.length - ipv6,
                  v6: ipv6,
                })}
              </span>
              {d.dns_server ? (
                <p className="text-xs text-muted-foreground">
                  {t("overview.routingJourney.dnsScope")}
                </p>
              ) : null}
              {d.dns_unresolved?.length ? (
                <p>
                  {t("overview.routingJourney.dnsFail", {
                    types: d.dns_unresolved.join(", "),
                  })}
                </p>
              ) : null}
            </>
          )}
        </Step>
      </dl>
      {d.results.map((entry) => {
        const { family, candidates, matches, probe, agreement, observed } =
          routingJourney(d, entry)
        const expand = !showFamilies.has(family)
        showFamilies.add(family)
        const ruleSummary =
          agreement === "differentExit"
            ? t("overview.routingJourney.differentExit")
            : agreement === "differentRule"
              ? t("overview.routingJourney.differentRule")
              : agreement === "same"
                ? t("overview.routingJourney.same")
                : t("overview.routingJourney.unknown")
        const kernel = entry.kernel_route
        const via = { exit: label(entry.probe_outbound ?? "") }
        return (
          <details key={entry.ip} open={expand} className="border-t py-1.5">
            <summary className="cursor-pointer [overflow-wrap:anywhere]">
              {family ? (
                <>
                  {family} · {entry.ip} → {label(entry.expected_outbound)}
                </>
              ) : (
                t("overview.routingJourney.noIp")
              )}
            </summary>
            <dl className="mt-1">
              <Step label={t("overview.routingJourney.lists")}>
                {matches.length
                  ? matches.map((m) => (
                      <div key={m.list}>
                        {getListReferenceLabel(m.list, lists)}{" "}
                        <span className="text-muted-foreground">· {m.via}</span>
                      </div>
                    ))
                  : t("overview.routingJourney.none")}
              </Step>
              {probe ? (
                <Step label={t("overview.routingJourney.probe")}>
                  {!entry.probe_outbound
                    ? t("overview.routingJourney.membership")
                    : entry.probe_reason === "registry"
                      ? t("overview.routingJourney.registry", via)
                      : entry.probe_reason === "connectivity"
                        ? t("overview.routingJourney.connectivity", via)
                        : entry.probe_reason === "ip_registry"
                          ? t("overview.routingJourney.ipRegistry", via)
                          : t("overview.routingJourney.membership")}
                </Step>
              ) : null}
              <Step label={t("overview.routingJourney.plan")}>
                {route(entry.expected_rule_index, entry.expected_outbound)}
                {candidates.length && entry.expected_rule_index != null ? (
                  <p>{t("overview.routingJourney.priority")}</p>
                ) : null}
                {candidates.map((c) => {
                  const v = { number: c.index + 1, exit: label(c.tag) }
                  return (
                    <p key={c.index} className="text-muted-foreground">
                      {c.conditional
                        ? t("overview.routingJourney.conditional", v)
                        : entry.expected_rule_index == null
                          ? t("overview.routingJourney.uncertain", v)
                          : c.tag !== entry.expected_outbound
                            ? t("overview.routingJourney.conflict", v)
                            : t("overview.routingJourney.sameExit", v)}
                    </p>
                  )
                })}
              </Step>
              {family ? (
                <>
                  <Step label={t("overview.routingJourney.applied")}>
                    {route(entry.actual_rule_index, entry.actual_outbound)} ·{" "}
                    {ruleSummary}
                  </Step>
                  {entry.group_member ? (
                    <Step
                      label={t("overview.routingJourney.member", { family })}
                    >
                      {label(entry.group_member)}
                    </Step>
                  ) : null}
                  <Step label={t("overview.routingDiagnostics.pathKernel")}>
                    {kernel.route_status === "unroutable"
                      ? t("overview.routingDiagnostics.pathKernelUnroutable")
                      : kernel.route_status === "not_applicable"
                        ? t(
                            "overview.routingDiagnostics.pathKernelNotApplicable"
                          )
                        : kernel.route_status !== "resolved"
                          ? t(
                              "overview.routingDiagnostics.pathKernelUnavailable"
                            )
                          : kernel.table != null
                            ? kernel.interface
                              ? t(
                                  "overview.routingDiagnostics.pathKernelResolvedTable",
                                  {
                                    interface: kernel.interface,
                                    table: kernel.table,
                                  }
                                )
                              : t(
                                  "overview.routingDiagnostics.pathKernelTableOnly",
                                  { table: kernel.table }
                                )
                            : kernel.interface ||
                              t(
                                "overview.routingDiagnostics.pathKernelUnavailable"
                              )}
                  </Step>
                  <Step label={t("overview.routingJourney.flows")}>
                    {!observed
                      ? t("overview.routingJourney.noSnapshot")
                      : !observed.total
                        ? t("overview.routingJourney.noFlows")
                        : observed.matching + observed.different === 0
                          ? t("overview.routingJourney.unmarked", {
                              total: observed.total,
                            })
                          : t("overview.routingJourney.flowCounts", {
                              total: observed.total,
                              matching: observed.matching,
                              different: observed.different,
                            })}
                    {observed?.transports.length ? (
                      <div className="text-muted-foreground">
                        {observed.transports.join(" · ")}.{" "}
                        {!d.source_ip && t("overview.routingJourney.transportScope")}
                      </div>
                    ) : null}
                    {observed?.partial
                      ? " " + t("overview.routingJourney.partial")
                      : null}
                  </Step>
                </>
              ) : null}
            </dl>
          </details>
        )
      })}
      <p className="text-xs text-muted-foreground">
        {d.source_ip ? t("overview.routingJourney.clientFlows") : t("overview.routingJourney.scope")}
      </p>
    </section>
  )
}
