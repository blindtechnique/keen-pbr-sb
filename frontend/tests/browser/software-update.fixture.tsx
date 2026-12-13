import { createRoot } from "react-dom/client"
import { initI18n } from "@/i18n"
import { SoftwareUpdateCard } from "@/components/settings/maintenance-cards"

localStorage.setItem("language", "ru")
await initI18n()
createRoot(document.getElementById("root")!).render(<SoftwareUpdateCard />)
