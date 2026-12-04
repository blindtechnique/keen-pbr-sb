"use client"

import { Toaster as Sonner, type ToasterProps } from "sonner"
import { useTranslation } from "react-i18next"

import { useTheme } from "@/components/theme-provider"

const resolveTheme = (theme: ReturnType<typeof useTheme>["theme"]) =>
  theme === "system" ? undefined : theme

export function Toaster({ toastOptions, ...props }: ToasterProps) {
  const { theme } = useTheme()
  const { t } = useTranslation()

  return (
    <Sonner
      theme={resolveTheme(theme)}
      closeButton
      toastOptions={{
        closeButtonAriaLabel: t("common.chrome.close"),
        ...toastOptions,
      }}
      {...props}
    />
  )
}
