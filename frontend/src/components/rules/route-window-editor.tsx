import { useTranslation } from "react-i18next"
import {
  routeWindowParts,
  utcOffset,
  validRouteWindow,
} from "@/lib/route-window"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"

const offsets = Array.from({ length: 105 }, (_, index) =>
  utcOffset(-720 + index * 15)
)

export function RouteWindowEditor({
  value,
  onChange,
}: {
  value: string
  onChange: (value: string) => void
}) {
  const { t } = useTranslation()
  const parts = routeWindowParts(value)
  const update = (patch: Partial<NonNullable<typeof parts>>) => {
    if (!parts) return
    const { days, start, end, offset } = { ...parts, ...patch }
    onChange(`${days}@${start}-${end}${offset}`)
  }
  return (
    <fieldset className="min-w-0 space-y-3">
      <label className="flex items-center gap-3 text-sm">
        <Checkbox
          checked={Boolean(value)}
          onCheckedChange={(v) =>
            onChange(
              v === true
                ? "1234567@09:00-18:00" +
                    utcOffset(-new Date().getTimezoneOffset())
                : ""
            )
          }
        />
        {t("routeWindow.label")}
      </label>
      {parts && (
        <>
          <div className="flex flex-wrap gap-1">
            {t("routeWindow.days")
              .split(" ")
              .map((label, index) => {
                const day = String(index + 1)
                const selected = parts.days.includes(day)
                return (
                  <button
                    key={day}
                    type="button"
                    aria-pressed={selected}
                    className="min-h-10 min-w-10 rounded-sm text-sm text-primary aria-pressed:bg-primary aria-pressed:text-primary-foreground"
                    onClick={() =>
                      update({
                        days: selected
                          ? parts.days.replace(day, "")
                          : [...parts.days, day].sort().join(""),
                      })
                    }
                  >
                    {label}
                  </button>
                )
              })}
          </div>
          <div className="flex max-w-lg flex-wrap gap-3 text-sm">
            <label className="min-w-0 flex-1 basis-28">
              {t("routeWindow.start")}
              <Input
                type="time"
                value={parts.start}
                onChange={(event) => update({ start: event.target.value })}
              />
            </label>
            <label className="min-w-0 flex-1 basis-28">
              {t("routeWindow.end")}
              <Input
                type="time"
                value={parts.end}
                onChange={(event) => update({ end: event.target.value })}
              />
            </label>
            <label className="min-w-0 flex-1 basis-32">
              {t("routeWindow.offset")}
              <select
                className="block h-9 w-full rounded-sm border border-input bg-background px-2"
                value={parts.offset}
                onChange={(event) => update({ offset: event.target.value })}
              >
                {Array.from(new Set([...offsets, parts.offset])).map((o) => (
                  <option key={o} value={o}>
                    UTC{o}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <p className="text-sm text-muted-foreground">
            {t("routeWindow.hint")}
          </p>
        </>
      )}
      {!validRouteWindow(value) && (
        <p role="alert" className="text-sm text-destructive">
          {t("routeWindow.invalid")}
        </p>
      )}
    </fieldset>
  )
}
