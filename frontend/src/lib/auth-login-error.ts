import type { TFunction } from "i18next"

import type { AuthStatus } from "./auth-status"

export type LoginError = { message: string; invalidFields?: boolean }

// Render only known reasons. The router's response and arbitrary server text
// must never be copied into the sign-in form.
export function describeLoginError(
  t: TFunction,
  provider: AuthStatus["provider"],
  status: number,
  payload: unknown,
  retryAfter: string | null
): LoginError {
  const body = payload && typeof payload === "object" ? payload : {}
  const code = "code" in body ? body.code : null
  const reason = "error" in body ? body.error : null
  if (status === 429) {
    const message =
      code === "keenetic_auth_limited"
        ? t("auth.routerLimited")
        : t("auth.loginLimited")
    const seconds =
      retryAfter && /^\d+$/.test(retryAfter) ? Number(retryAfter) : 0
    return {
      message:
        seconds > 0 && seconds <= 86400
          ? message + " " + t("auth.retryInSeconds", { seconds })
          : message,
    }
  }
  if (status === 401) {
    if (provider === "local") {
      return { message: t("auth.invalidCredentials"), invalidFields: true }
    }
    if (code === "keenetic_auth_ndw2_rejected")
      return { message: t("auth.routerNdw2Rejected") }
    // Older services mapped every router refusal to 401, including outages.
    return {
      message:
        code === "keenetic_auth_rejected"
          ? t("auth.routerRejected")
          : t("auth.routerNotConfirmed"),
    }
  }
  if (status === 403 && code === "keenetic_auth_forbidden")
    return { message: t("auth.routerForbidden") }
  if (status === 409) return { message: t("auth.settingsChanged") }
  if (status === 503) {
    if (code === "keenetic_auth_ndw4_unavailable")
      return { message: t("auth.routerNdw4Unavailable") }
    if (code === "keenetic_auth_protocol")
      return { message: t("auth.routerUnexpected") }
    if (
      code === "keenetic_auth_unavailable" ||
      reason === "auth_endpoint_unavailable"
    )
      return { message: t("auth.routerUnavailable") }
    if (reason === "session limit reached")
      return { message: t("auth.sessionLimit") }
    if (reason === "authentication is busy") return { message: t("auth.busy") }
  }
  return { message: t("auth.loginFailed", { status }) }
}
