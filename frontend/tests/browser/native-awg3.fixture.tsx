import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { NativeWireGuardImportFields } from "@/components/transports/native-wireguard-import-card"
import { AuthStatusContext } from "@/lib/auth-status-context"
import { initI18n } from "@/i18n"

localStorage.setItem("language", "ru")
await initI18n()
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={new QueryClient()}>
    <AuthStatusContext.Provider
      value={{
        enabled: true,
        authenticated: true,
        provider: "local",
        trustedLocalConnection: false,
        trustedLocalConnectionGeneration: null,
        trustedLocalConnectionValidUntilMs: 0,
        noAuthScope: null,
        networkApiBlocked: false,
      }}
    >
      <NativeWireGuardImportFields mode="file" />
    </AuthStatusContext.Provider>
  </QueryClientProvider>
)
