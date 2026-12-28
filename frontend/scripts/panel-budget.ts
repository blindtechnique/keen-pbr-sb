import { gzipSync } from "node:zlib"
import type { Plugin } from "vite"

export const panelLimits = {
  loginGzip: 440 * 1024,
  allGzip: 900 * 1024,
  allRaw: 3300 * 1024,
}

// Entry resources plus the larger of the two lazy dictionaries. The browser
// measurement also includes chunks loaded dynamically before the login form.
export function checkPanelBudget(
  html: string,
  files: Map<string, string | Uint8Array>,
  limits = panelLimits
) {
  const entry = new Set(
    Array.from(
      html.matchAll(/(?:src|href)=["']\/?([^"'?#]+\.(?:m?js|css))["']/gi),
      (match) => match[1]
    )
  )
  if (!entry.size || [...entry].some((name) => !files.has(name))) {
    throw new Error("Cannot identify panel entry resources in index.html")
  }
  let allRaw = 0,
    allGzip = 0,
    loginGzip = 0,
    locale = 0
  for (const [name, data] of files) {
    if (!/\.(m?js|css)$/.test(name)) continue
    const bytes = gzipSync(data, { level: 9 }).length
    allRaw +=
      typeof data === "string" ? Buffer.byteLength(data) : data.byteLength
    allGzip += bytes
    if (entry.has(name)) loginGzip += bytes
    else if (/(^|\/)(ru|en)-[^/]+\.js$/.test(name))
      locale = Math.max(locale, bytes)
  }
  loginGzip += locale
  const report = { loginGzip, allGzip, allRaw }
  for (const key of Object.keys(report) as (keyof typeof report)[]) {
    if (report[key] > limits[key]) {
      throw new Error(
        `Panel budget: ${key} ${report[key]} > ${limits[key]} bytes`
      )
    }
  }
  return report
}

export function panelBudget(): Plugin {
  return {
    name: "keen-panel-budget",
    apply: "build",
    enforce: "post",
    writeBundle(_, bundle) {
      const files = new Map<string, string | Uint8Array>()
      for (const file of Object.values(bundle)) {
        files.set(
          file.fileName,
          file.type === "chunk" ? file.code : file.source
        )
      }
      const index = files.get("index.html")
      if (!index) throw new Error("Missing panel index.html")
      const report = checkPanelBudget(
        Buffer.from(index).toString("utf8"),
        files
      )
      console.log("Panel bytes:", report)
    },
  }
}
