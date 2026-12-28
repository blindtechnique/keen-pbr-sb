// Days are ISO 1..7. The explicit UTC offset is part of the persisted rule,
// never recomputed on edit from a different browser or timezone.
export function routeWindowParts(value: string) {
  const match = /^([1-7]*)@(\d\d:\d\d)?-(\d\d:\d\d)?([+-]\d\d:\d\d)$/.exec(
    value
  )
  if (!match) return null
  return {
    days: match[1],
    start: match[2] ?? "",
    end: match[3] ?? "",
    offset: match[4],
  }
}

export function validRouteWindow(value: string) {
  if (!value) return true
  const parts = routeWindowParts(value)
  if (!parts || !parts.days || new Set(parts.days).size !== parts.days.length)
    return false
  const time = /^([01]\d|2[0-3]):[0-5]\d$/
  const { offset, start, end } = parts
  return (
    time.test(start) &&
    time.test(end) &&
    start !== end &&
    time.test(offset.slice(1)) &&
    offset.slice(1) <= (offset[0] === "+" ? "14:00" : "12:00")
  )
}

export function utcOffset(minutes: number) {
  const abs = Math.abs(minutes)
  return (
    (minutes < 0 ? "-" : "+") +
    String(Math.floor(abs / 60)).padStart(2, "0") +
    ":" +
    String(abs % 60).padStart(2, "0")
  )
}

export function routeWindowLabel(value: string, labels: string[]) {
  const p = routeWindowParts(value)
  return p && validRouteWindow(value)
    ? p.days
        .split("")
        .map((d) => labels[Number(d) - 1])
        .join(", ") +
        " · " +
        p.start +
        "–" +
        p.end +
        " UTC" +
        p.offset
    : value
}
