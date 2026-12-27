import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"
import { getConfigHistory } from "@/api/generated/keen-api"
import { Button } from "@/components/ui/button"

export function ConfigHistory() {
  const { t, i18n } = useTranslation()
  const [open, setOpen] = useState(false)
  const { data, isFetching, isError, refetch } = useQuery({
    queryKey: ["config-history"],
    queryFn: async ({ signal }) => {
      const result = await getConfigHistory({ signal, cache: "no-store" })
      if (result.status !== 200 || !Array.isArray(result.data))
        throw new Error(t("configHistory.error"))
      return result.data
    },
    enabled: open,
    gcTime: 0,
    staleTime: 0,
    retry: false,
  })
  const sections: Record<string, string> = {
    route: t("configHistory.route"),
    dns: "DNS",
    lists: t("configHistory.lists"),
    daemon: t("configHistory.daemon"),
    outbounds: t("configHistory.outbounds"),
    transports: t("configHistory.transports"),
    other: t("configHistory.other"),
  }
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>{t("configHistory.title")}</summary>
      <div className="space-y-3 py-3 text-sm">
        <p className="text-muted-foreground">{t("configHistory.hint")}</p>
        {isError ? (
          <p role="alert">{t("configHistory.error")}</p>
        ) : !data ? (
          <p role="status">{t("common.loading")}</p>
        ) : data.length === 0 ? (
          <p>{t("configHistory.empty")}</p>
        ) : (
          <ol className="divide-y">
            {data.map(({ at, sections: keys, details }, index) => (
              <li
                className="flex flex-wrap gap-x-4 gap-y-1 py-2"
                key={at + ":" + index}
              >
                <time className="text-muted-foreground">
                  {new Date(at * 1000).toLocaleString(i18n.language)}
                </time>
                <span>
                  {keys
                    .map((key) => sections[key] ?? sections.other)
                    .join(", ")}
                </span>
                {details?.map(({ section, ...counts }) => (
                  <span
                    key={section}
                    className="basis-full text-muted-foreground"
                  >
                    {sections[section] ?? sections.other} ·{" "}
                    {t("configHistory.counts", counts)}
                  </span>
                ))}
              </li>
            ))}
          </ol>
        )}
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={isFetching}
          onClick={() => void refetch()}
        >
          {t("observer.refresh")}
        </Button>
      </div>
    </details>
  )
}
