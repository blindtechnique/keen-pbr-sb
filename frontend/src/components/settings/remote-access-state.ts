export type RemoteAccess = {
  enabled: boolean
  port: number
  login_required: boolean
  internal_port: number
  listen?: string
  listen_reachable?: boolean
  auth_provider?: "local" | "keenetic" | "unavailable"
  blocked_reason?:
    | "auth_state_unavailable"
    | "login_disabled"
    | "keenetic_auth_plaintext_wan"
    | "listen_loopback"
    | null
  custom_port_supported?: boolean
  supported_port?: number
  runtime?: {
    state?: "closed" | "pending" | "applied" | "degraded"
    desired_generation?: number
    applied_generation?: number
    maintenance?: boolean
    incident_active?: boolean
  }
}

// The rule is observable; reachability from the internet is not. Never infer
// a published port from the listen address or an unsaved switch.
export function remoteAccessState(data?: RemoteAccess, failed = false) {
  const unknown =
    failed ||
    data?.auth_provider === "unavailable" ||
    data?.blocked_reason === "auth_state_unavailable"
  const runtime = data?.runtime
  const current =
    typeof runtime?.desired_generation === "number" &&
    runtime.desired_generation > 0 &&
    runtime.applied_generation === runtime.desired_generation
  const verified =
    !failed && current && !runtime?.maintenance && !runtime?.incident_active
  return {
    blocked:
      unknown ||
      data?.login_required !== true ||
      data.listen_reachable === false ||
      data.auth_provider === "keenetic",
    loginDisabled: !unknown && data?.login_required === false,
    unavailable: unknown,
    applied: verified && data?.enabled === true && runtime?.state === "applied",
    unexpectedRule:
      verified && data?.enabled === false && runtime?.state === "applied",
    unconfirmed:
      !failed &&
      !!data &&
      (runtime?.state === "degraded" ||
        runtime?.state === "pending" ||
        runtime?.maintenance ||
        runtime?.incident_active ||
        (data.enabled
          ? !verified || runtime?.state !== "applied"
          : !verified && runtime?.state === "applied")),
  }
}
