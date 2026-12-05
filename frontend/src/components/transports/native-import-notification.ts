import type { ReactNode } from "react"
import { toast } from "sonner"

import { NATIVE_WIREGUARD_IMPORT_PROGRESS_TOAST_ID } from "@/lib/native-wireguard-import-completion"

export function showNativeLinkError(detail: ReactNode) {
  toast.error(detail, {
    id: NATIVE_WIREGUARD_IMPORT_PROGRESS_TOAST_ID,
    richColors: true,
  })
}
