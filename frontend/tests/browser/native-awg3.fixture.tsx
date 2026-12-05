import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { NativeWireGuardImportFields } from "@/components/transports/native-wireguard-import-card"
import { NativeMutationRecovery } from "@/components/transports/native-mutation-recovery"
import { ThemeProvider } from "@/components/theme-provider"
import { Toaster } from "@/components/ui/sonner"
import { AuthStatusContext } from "@/lib/auth-status-context"
import {
  clearStagedNativeWireGuardImportCompletion,
  readStagedNativeWireGuardImportCompletion,
  stageNativeWireGuardImportCompletion,
} from "@/lib/native-wireguard-import-completion"
import { initI18n } from "@/i18n"

let checks = 0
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
      {!readStagedNativeWireGuardImportCompletion() && (
        <NativeWireGuardImportFields mode="file" />
      )}
      <ThemeProvider>
        <Toaster />
        <button
          onClick={() =>
            stageNativeWireGuardImportCompletion({
              tag: "test-link",
              displayName: "Test VPN",
              createOutbound: true,
              autoStart: false,
              identity: {
                firmwareInterface: "Wireguard4",
                kernelInterface: "nwg4",
                kind: "amnezia_wireguard",
              },
            })
          }
        >
          Проверить привязку
        </button>
        <output id="link-result" />
        <NativeMutationRecovery
          onDeleteTerminal={() => {}}
          onInventoryRefresh={async () => {}}
          onImportNoWork={(reportError) => {
            const plan = readStagedNativeWireGuardImportCompletion()
            if (!plan) throw new Error("Lost staged import")
            if (++checks === 1) {
              reportError?.("Тест: сохранение маршрута не подтверждено")
              return false
            }
            document.getElementById("link-result")!.textContent = [
              checks,
              plan.tag,
              plan.identity?.kernelInterface,
            ].join(":")
            clearStagedNativeWireGuardImportCompletion(plan.tag)
            return true
          }}
        />
      </ThemeProvider>
    </AuthStatusContext.Provider>
  </QueryClientProvider>
)
