import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createRoot } from "react-dom/client"

import { initI18n } from "@/i18n"
import { ListsPage } from "@/pages/lists-page"
import { ListUpsertPage } from "@/pages/list-upsert-page"
import { TunnelProbeHosts } from "@/components/shared/tunnel-probe-hosts"

localStorage.setItem("language", "ru")
await initI18n()
const client = new QueryClient({
  defaultOptions: { queries: { retry: false } },
})
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={client}>
    {location.search === "?edit" ? (
      <ListUpsertPage mode="edit" listId="custom" />
    ) : location.search === "?settings" ? (
      <TunnelProbeHosts />
    ) : (
      <ListsPage />
    )}
  </QueryClientProvider>
)
