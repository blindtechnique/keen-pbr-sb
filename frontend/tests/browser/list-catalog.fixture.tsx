import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { Route, Switch } from "wouter"
import { initI18n } from "@/i18n"
import { CatalogPage } from "@/pages/catalog-page"
import { ListUpsertPage } from "@/pages/list-upsert-page"
import { ThemeProvider } from "@/components/theme-provider"
import { Toaster } from "@/components/ui/sonner"

localStorage.setItem("language", "ru")
await initI18n()
const client = new QueryClient({
  defaultOptions: { queries: { retry: false } },
})
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={client}>
    <ThemeProvider>
      <Switch>
        <Route path="/catalog">
          <CatalogPage />
        </Route>
        <Route path="/lists/create">
          <ListUpsertPage mode="create" presentation="dialog" />
        </Route>
        <Route path="/lists/create-advanced">
          <ListUpsertPage mode="create" />
        </Route>
        <Route>
          <div>Закрыто</div>
        </Route>
      </Switch>
      <Toaster />
    </ThemeProvider>
  </QueryClientProvider>
)
