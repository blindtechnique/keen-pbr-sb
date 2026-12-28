import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { initI18n } from "@/i18n"
import { NotificationsBell } from "@/components/layout/notifications-bell"
import { Toaster } from "@/components/ui/sonner"
import { ThemeProvider } from "@/components/theme-provider"

localStorage.setItem("language", "ru")
await initI18n()
const client = new QueryClient({
  defaultOptions: { queries: { retry: false } },
})
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={client}>
    <ThemeProvider>
      <NotificationsBell />
      <Toaster />
    </ThemeProvider>
  </QueryClientProvider>
)
