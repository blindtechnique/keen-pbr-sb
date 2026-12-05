import { useState } from "react"
import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { toast } from "sonner"
import { initI18n } from "@/i18n"
import { ActivityPanel, Studio, Versions } from "@/components/nfqws/studio"
import { CdnLab } from "@/components/nfqws/cdn-lab"
import { ThemeProvider } from "@/components/theme-provider"
import { UpsertPage } from "@/components/shared/upsert-page"
import { Toaster } from "@/components/ui/sonner"
import { parseNfqwsConfig } from "@/lib/nfqws-config"

const client = new QueryClient({
  defaultOptions: { queries: { retry: false } },
})
const source =
  'TCP_PORTS=443,853\nUDP_PORTS=443\nNFQWS_ARGS="--filter-tcp=443"\nNFQWS_ARGS_CUSTOM="--filter-tcp=853 --new=discord_udp --filter-udp=50000"\n'
export function Fixture() {
  const [form, change] = useState(() => parseNfqwsConfig(source))
  const [version, setVersion] = useState("")
  const [draft, setDraft] = useState<string>()
  return (
    <main className="mx-auto max-w-3xl p-3">
      <Versions
        current="1.5.2"
        blocked={false}
        choose={(r) => setVersion(r.version)}
      />
      <output id="choice">{version}</output>
      <ActivityPanel
        events={[
          {
            time: 1800000000,
            pool: "yt_quic",
            server: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            protocol: "udp",
            slot: 1,
            next: 2,
            bytes: 9874,
            reason: "small_replies",
          },
        ]}
      />
      <Studio
        form={form}
        source={source}
        change={change}
        refresh={() => {}}
        files={[]}
        version="1.5.2"
        strategies={[]}
        blockLists={false}
      />
      <CdnLab />
      <output className="break-all" id="draft">
        {form.NFQWS_ARGS} {form.NFQWS_ARGS_CUSTOM}
      </output>
      <button onClick={() => setDraft("")}>Открыть форму</button>
      {draft !== undefined && (
        <UpsertPage
          presentation="dialog"
          title="Настройки"
          description=""
          cardTitle="Изменение параметров стратегии на телефоне"
          cardDescription="Проверка закрытия без сохранения"
          dirty={draft !== ""}
          onClose={() => setDraft(undefined)}
        >
          <input
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
          />
        </UpsertPage>
      )}
      <button
        onClick={() =>
          toast.error("Не удалось подтвердить привязку маршрута к панели", {
            duration: Infinity,
            action: { label: "Повторить", onClick: () => {} },
          })
        }
      >
        Показать ошибку
      </button>
      <button
        onClick={() => toast.success("Сохранено", { duration: Infinity })}
      >
        Показать успех
      </button>
    </main>
  )
}
localStorage.setItem("language", "ru")
await initI18n()
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={client}>
    <ThemeProvider>
      <Fixture />
      <Toaster />
    </ThemeProvider>
  </QueryClientProvider>
)
