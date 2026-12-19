import { nfqwsBuiltinTitle } from "@/pages/nfqws-strategy-model"
import { useState } from "react"
import { useTranslation } from "react-i18next"
import { Button } from "@/components/ui/button"
import type { NfqwsProfileTier } from "@/pages/nfqws-strategy-model"

export interface NfqwsProfileEntry {
  readonly name: string
  readonly tier: NfqwsProfileTier
  readonly content: string
  readonly active: boolean
  /**
   * Файл на роутере отличается от профиля из поставки. Карточка от этого не
   * исчезает — иначе выбор из трёх ступеней молча превращался бы в выбор из
   * двух, а применённая ступень переставала быть видна.
   */
  readonly modified: boolean
}

export function NfqwsProfileCards({
  profiles,
  activeName,
  onApply,
  onOpen,
  onRestore,
}: {
  readonly profiles: readonly NfqwsProfileEntry[]
  readonly activeName?: string
  readonly onApply: (name: string) => void
  readonly onOpen: (name: string) => void
  readonly onRestore: (name: string) => void
}) {
  const { t } = useTranslation()
  const [picked, setPicked] = useState("")
  const selected = profiles.find((p) => p.name === picked)
  if (!profiles.length) return null

  return (
    <section className="space-y-3 border-t pt-4">
      <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
        {t("nfqws.workspace.primary")}
      </h3>
      <ul className="grid grid-cols-3 gap-1 sm:gap-6">
        {profiles.map((p) => (
          <li key={p.name} className="min-w-0">
            <button
              type="button"
              aria-pressed={p === selected}
              className="flex min-h-11 w-full cursor-pointer flex-col items-start gap-2 rounded-sm py-2 text-left outline-offset-2 max-sm:items-center max-sm:aria-pressed:bg-primary/10"
              onClick={() => setPicked(p === selected ? "" : p.name)}
            >
              <span className="flex items-center gap-1.5 text-sm font-medium text-primary sm:text-lg">
                <span
                  aria-hidden
                  className={
                    "hidden size-3.5 rounded-full border sm:block " +
                    (p === selected
                      ? "border-primary bg-primary ring-2 ring-background ring-inset"
                      : "border-muted-foreground")
                  }
                />
                {t(`nfqws.profiles.tier.${p.tier}`)}
              </span>
              <span className="hidden text-sm text-muted-foreground sm:block">
                {t(`nfqws.workspace.short.${p.tier}`)}
              </span>
              {p.active && (
                <span className="text-xs text-green-700 dark:text-green-400">
                  {t("nfqws.profiles.applied")}
                </span>
              )}
              {p.modified && (
                <span className="text-xs text-warning-foreground">
                  {t("nfqws.profiles.modified")}
                </span>
              )}
            </button>
          </li>
        ))}
      </ul>
      <div aria-live="polite">
        {!selected ? (
          <p className="text-sm text-muted-foreground">
            {t("nfqws.workspace.hint")}
          </p>
        ) : (
          <div className="space-y-2 rounded-[4px] bg-primary/5 p-3 text-sm [overflow-wrap:anywhere]">
            <strong>
              {!selected.active && activeName ? activeName + " → " : ""}
              {nfqwsBuiltinTitle(selected.name)}
            </strong>
            <p>
              {selected.modified
                ? t("nfqws.profiles.modifiedHint")
                : t(`nfqws.profiles.description.${selected.tier}`)}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              {!selected.active && (
                <Button onClick={() => onApply(selected.name)}>
                  {t("nfqws.workspace.compare")}
                </Button>
              )}
              <Button variant="link" onClick={() => onOpen(selected.name)}>
                {t("nfqws.profiles.details")}
              </Button>
              {selected.modified && (
                <Button variant="link" onClick={() => onRestore(selected.name)}>
                  {t("nfqws.restoreBuiltin")}
                </Button>
              )}
              <Button variant="ghost" onClick={() => setPicked("")}>
                {t("nfqws.workspace.reset")}
              </Button>
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
