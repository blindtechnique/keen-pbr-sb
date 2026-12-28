import {
  configSummary,
  serviceSummary,
  routingSummary,
  outboundSummary,
  extraSummary,
  type JsonValue,
} from "../../lib/diagnostic-summary"

export type { JsonPrimitive, JsonValue } from "../../lib/diagnostic-summary"

export type FetchLike = (
  input: RequestInfo | URL,
  init?: RequestInit
) => Promise<Response>

export const LOG_DIAGNOSTICS_ENDPOINTS = {
  router: "/api/system/router",
  logs: "/api/logs?lines=1",
  service_health: "/api/health/service",
  routing_health: "/api/health/routing",
  runtime_outbounds: "/api/runtime/outbounds",
  runtime_interfaces: "/api/runtime/interfaces",
  tasks: "/api/diagnostics/tasks",
  transports: "/api/transports",
  config: "/api/config",
} as const

export type LogDiagnosticsSectionName = keyof typeof LOG_DIAGNOSTICS_ENDPOINTS

export type DiagnosticSectionCapture =
  | {
      ok: true
      endpoint: string
      http_status: number
      data: JsonValue
    }
  | {
      ok: false
      endpoint: string
      http_status: number | null
      error: string
    }

export type LogDiagnosticsBundle = {
  format_version: 2
  generated_at: string
  privacy: {
    list_contents_redacted: boolean
    contains_log_lines: false
  }
  sections: Record<LogDiagnosticsSectionName, DiagnosticSectionCapture>
}

export type LogTail = {
  path: string | null
  exists: boolean | null
  size_bytes: number | null
  lines: string[]
}

export type CollectLogDiagnosticsOptions = {
  fetcher?: FetchLike
  generatedAt?: Date
  includeListContents?: boolean
  requestTimeoutMs?: number
}

const defaultFetch: FetchLike = (input, init) => fetch(input, init)

export async function collectLogDiagnostics({
  fetcher = defaultFetch,
  generatedAt = new Date(),
  includeListContents = false,
  requestTimeoutMs = 10_000,
}: CollectLogDiagnosticsOptions = {}): Promise<LogDiagnosticsBundle> {
  const capture = async (
    name: LogDiagnosticsSectionName
  ): Promise<DiagnosticSectionCapture> => {
    const raw = await captureJsonEndpoint(
      LOG_DIAGNOSTICS_ENDPOINTS[name],
      fetcher,
      requestTimeoutMs
    )
    if (!raw.ok) return raw
    const summarize = (): JsonValue => {
      switch (name) {
        case "config":
          return configSummary(raw.data, includeListContents)
        case "service_health":
          return serviceSummary(raw.data)
        case "routing_health":
          return routingSummary(raw.data)
        case "runtime_outbounds":
          return outboundSummary(raw.data)
        default:
          return extraSummary(name, raw.data)
      }
    }
    return { ...raw, data: summarize() }
  }
  const names = Object.keys(
    LOG_DIAGNOSTICS_ENDPOINTS
  ) as LogDiagnosticsSectionName[]
  const entries = await Promise.all(
    names.map(async (name) => [name, await capture(name)] as const)
  )
  return {
    format_version: 2,
    generated_at: generatedAt.toISOString(),
    privacy: {
      list_contents_redacted: !includeListContents,
      contains_log_lines: false,
    },
    sections: Object.fromEntries(entries) as LogDiagnosticsBundle["sections"],
  }
}

export async function loadLogTail(
  fetcher: FetchLike = defaultFetch,
  signal?: AbortSignal
): Promise<LogTail> {
  const endpoint = "/api/logs?lines=1000"
  const response = await fetcher(endpoint, jsonRequest(signal))
  const parsed = await parseResponseBody(response)

  if (!response.ok) {
    throw new Error(errorMessage(response.status, parsed))
  }
  if (!parsed.ok || !isRecord(parsed.value)) {
    throw new Error(parsed.ok ? "Invalid log response" : parsed.error)
  }

  const lines = parsed.value.lines
  if (!Array.isArray(lines) || !lines.every(isString)) {
    throw new Error("Invalid log response: lines must be an array of strings")
  }

  return {
    path: optionalString(parsed.value.path),
    exists: optionalBoolean(parsed.value.exists),
    size_bytes: optionalNumber(parsed.value.size_bytes),
    lines,
  }
}

export function errorText(error: unknown): string {
  if (error instanceof Error && error.message) {
    return error.message
  }
  return String(error)
}

async function captureJsonEndpoint(
  endpoint: string,
  fetcher: FetchLike,
  timeoutMs: number
): Promise<DiagnosticSectionCapture> {
  const controller = new AbortController()
  let timeout: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      (async (): Promise<DiagnosticSectionCapture> => {
        const response = await fetcher(endpoint, jsonRequest(controller.signal))
        const parsed = await parseResponseBody(response)
        if (!response.ok || !parsed.ok) {
          return {
            ok: false,
            endpoint,
            http_status: response.status,
            error: response.ok ? "invalid_response" : "http_error",
          }
        }
        return {
          ok: true,
          endpoint,
          http_status: response.status,
          data: parsed.value,
        }
      })(),
      new Promise<never>((_, reject) => {
        timeout = setTimeout(
          () => {
            controller.abort()
            reject(controller.signal.reason)
          },
          Math.max(1, timeoutMs)
        )
      }),
    ])
  } catch {
    return {
      ok: false,
      endpoint,
      http_status: null,
      error: controller.signal.aborted ? "timeout" : "request_failed",
    }
  } finally {
    if (timeout) clearTimeout(timeout)
  }
}

function jsonRequest(signal?: AbortSignal): RequestInit {
  return {
    method: "GET",
    cache: "no-store",
    headers: {
      Accept: "application/json",
    },
    ...(signal ? { signal } : {}),
  }
}

type ParsedBody =
  | {
      ok: true
      value: JsonValue
    }
  | {
      ok: false
      error: string
    }

async function parseResponseBody(response: Response): Promise<ParsedBody> {
  let body: string
  try {
    body = await response.text()
  } catch (error) {
    return {
      ok: false,
      error: `Cannot read response: ${errorText(error)}`,
    }
  }

  if (!body.trim()) {
    return { ok: true, value: null }
  }

  try {
    const parsed: unknown = JSON.parse(body)
    if (!isJsonValue(parsed)) {
      return {
        ok: false,
        error: "Response contains a value that cannot be stored as JSON",
      }
    }
    return { ok: true, value: parsed }
  } catch (error) {
    return {
      ok: false,
      error: `Invalid JSON response: ${errorText(error)}`,
    }
  }
}

function errorMessage(status: number, parsed: ParsedBody): string {
  if (parsed.ok && isRecord(parsed.value)) {
    const error = parsed.value.error
    if (typeof error === "string" && error) {
      return error
    }

    const message = parsed.value.message
    if (typeof message === "string" && message) {
      return message
    }
  }

  return parsed.ok ? `HTTP ${status}` : `HTTP ${status}: ${parsed.error}`
}

function isJsonValue(value: unknown): value is JsonValue {
  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "number" ||
    typeof value === "string"
  ) {
    return true
  }
  if (Array.isArray(value)) {
    return value.every(isJsonValue)
  }
  if (isRecord(value)) {
    return Object.values(value).every(isJsonValue)
  }
  return false
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isString(value: unknown): value is string {
  return typeof value === "string"
}

function optionalString(value: unknown): string | null {
  return typeof value === "string" ? value : null
}

function optionalBoolean(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null
}

function optionalNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null
}
