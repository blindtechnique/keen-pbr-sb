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
  unavailable,
}: {
  readonly profiles: readonly NfqwsProfileEntry[]
  readonly activeName?: string
  readonly onApply: (name: string) => void
  readonly onOpen: (name: string) => void
  readonly onRestore: (name: string) => void
  readonly unavailable?: (name: string) => string
}) {
  const { t } = useTranslation()
  const [picked, setPicked] = useState("")
  const selected = profiles.find((p) => p.name === picked)
  // The active profile is marked by default, without opening a comparison.
  const marked = selected ?? profiles.find((p) => p.active)
  const issue = selected && !selected.active && unavailable?.(selected.name)
  if (!profiles.length) return null

  return (
    <section className="space-y-3 border-t pt-4">
      <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
        {t("nfqws.workspace.primary")}
      </h3>
      <ul className="grid min-w-0 gap-1 sm:grid-cols-3 sm:gap-4">
        {profiles.map((p) => (
          <li key={p.name} className="min-w-0">
            <button
              type="button"
              aria-pressed={p === marked}
              aria-expanded={p === selected}
              title={
                p.modified
                  ? t("nfqws.profiles.modifiedHint")
                  : t(`nfqws.workspace.short.${p.tier}`)
              }
              className="group/choice flex min-h-11 w-full cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 rounded-sm px-1 py-2 text-left outline-offset-2 hover:bg-accent focus-visible:bg-accent aria-pressed:bg-primary/10"
              onClick={() => setPicked(p === selected ? "" : p.name)}
            >
              <span className="flex min-w-0 items-center gap-2 text-base font-medium [overflow-wrap:anywhere] text-primary">
                <span
                  aria-hidden
                  className={
                    "size-4 shrink-0 rounded-full border-2 " +
                    (p === marked
                      ? "border-primary bg-primary ring-2 ring-background ring-inset"
                      : "border-muted-foreground")
                  }
                />
                {t(`nfqws.profiles.tier.${p.tier}`)}
              </span>
              <span className="order-last hidden w-full pl-6 text-sm text-muted-foreground group-focus-visible/choice:block sm:block">
                {p.modified
                  ? t("nfqws.profiles.modified")
                  : t(`nfqws.workspace.short.${p.tier}`)}
              </span>
              {p.active && (
                <span className="text-xs font-medium text-green-700 dark:text-green-400">
                  {t("nfqws.profiles.applied")}
                </span>
              )}
              {p.modified && (
                <span className="text-xs text-warning-foreground sm:hidden">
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
              {t(`nfqws.profiles.tier.${selected.tier}`)}
            </strong>
            <p>
              {selected.modified
                ? t("nfqws.profiles.modifiedHint")
                : t(`nfqws.profiles.description.${selected.tier}`)}
            </p>
            {issue && <p role="alert">{issue}</p>}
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
