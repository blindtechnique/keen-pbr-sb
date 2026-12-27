import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { initI18n } from "@/i18n"
import { ThemeProvider } from "@/components/theme-provider"
import { ObserverPage } from "@/components/observer-page"
import { WanIpv6Check } from "@/components/nfqws/strategy-tools"
import { ConfigHistory } from "@/components/settings/config-history"

localStorage.setItem("language", "ru")
await initI18n()
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={new QueryClient()}>
    <ThemeProvider>
      {location.pathname === "/observer" ? (
        <ObserverPage />
      ) : (
        <main className="mx-auto max-w-3xl space-y-5 p-5">
          <ConfigHistory />
          <WanIpv6Check wan="eth2" />
        </main>
      )}
    </ThemeProvider>
  </QueryClientProvider>
)
