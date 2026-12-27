import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"
import { Button } from "@/components/ui/button"
import { getObserverSummary } from "@/api/generated/keen-api"

// No navigation, background dashboard requests, detailed errors or cached
// admin data: an observer is deliberately a separate, minimal application.
export function ObserverPage() {
  const { t } = useTranslation()
  const [logoutFailed, setLogoutFailed] = useState(false)
  const states: Record<string, string> = {
    applying: t("observer.applying"),
    broken: t("observer.broken"),
    restart_required: t("observer.restart"),
    starting: t("observer.starting"),
    shutting_down: t("observer.stopping"),
    stopped: t("observer.stopped"),
    running: t("observer.running"),
  }
  const { data, isError, isFetching, refetch } = useQuery({
    queryKey: ["observer-summary"],
    queryFn: async ({ signal }) => {
      const result = await getObserverSummary({ signal, cache: "no-store" })
      if (result.status !== 200) throw new Error(t("observer.unavailable"))
      return result.data
    },
    retry: false,
    refetchInterval: 30000,
    gcTime: 0,
  })
  async function logout() {
    try {
      const result = await fetch("/api/auth/logout", { method: "POST" })
      if (!result.ok) throw new Error()
      window.location.replace("/")
    } catch {
      setLogoutFailed(true)
    }
  }
  return (
    <main className="mx-auto max-w-xl space-y-5 px-4 py-10">
      <h1 className="flex flex-wrap items-baseline gap-2 text-2xl font-bold">
        keen-pbr-sb
        {data?.version && (
          <span className="text-sm font-normal text-muted-foreground">
            {data.version}
          </span>
        )}
      </h1>
      <p>{t("observer.mode")}</p>
      <section className="space-y-4 rounded-md bg-card p-5" aria-live="polite">
        {isError ? (
          <p>{t("observer.unavailable")}</p>
        ) : !data ? (
          <p>{t("common.loading")}</p>
        ) : (
          <>
            <p>
              {t("observer.service")}:{" "}
              {data.runtime && states[data.runtime]
                ? states[data.runtime]
                : data.service === "running"
                  ? t("observer.running")
                  : t("observer.stopped")}
            </p>
            <p>
              DNS:{" "}
              {data.resolver === "healthy"
                ? t("observer.healthy")
                : data.resolver === "unavailable"
                  ? t("observer.offline")
                  : data.resolver === "degraded"
                    ? t("observer.degraded")
                    : t("observer.unknown")}
            </p>
            {data.exits && (
              <div className="space-y-2 border-t pt-4">
                <h2 className="font-medium">
                  {t("observer.exits", { total: data.exits.total })}
                </h2>
                <p>
                  {t("observer.exitHealth", {
                    ...data.exits,
                    unknown: Math.max(
                      0,
                      data.exits.total -
                        data.exits.healthy -
                        data.exits.degraded -
                        data.exits.unavailable
                    ),
                  })}
                </p>
              </div>
            )}
            {data.last_change && (
              <p className="text-sm text-muted-foreground">
                {t("observer.lastChange", {
                  time: new Date(data.last_change * 1000).toLocaleString(),
                })}
              </p>
            )}
            {data.draft && <p>{t("observer.draft")}</p>}
          </>
        )}
      </section>
      <div className="flex flex-wrap gap-3">
        <Button disabled={isFetching} onClick={() => void refetch()}>
          {t("observer.refresh")}
        </Button>
        <Button variant="outline" onClick={() => void logout()}>
          {t("observer.logout")}
        </Button>
      </div>
      {logoutFailed && <p role="alert">{t("observer.logoutFailed")}</p>}
    </main>
  )
}
