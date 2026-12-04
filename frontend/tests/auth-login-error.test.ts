import { describe, expect, test } from "bun:test"
import { createInstance } from "i18next"

import { ruTranslation } from "../src/i18n/ru"
import { describeLoginError } from "../src/lib/auth-login-error"

const i18n = createInstance()
await i18n.init({
  lng: "ru",
  resources: { ru: { translation: ruTranslation } },
})
const t = i18n.getFixedT("ru")
const router = (status: number, code?: string, retry: string | null = null) =>
  describeLoginError(t, "keenetic", status, { code, error: "private" }, retry)

describe("login error reporting", () => {
  test("only a local rejection marks the credential fields invalid", () => {
    expect(describeLoginError(t, "local", 401, null, null)).toEqual({
      message: ruTranslation.auth.invalidCredentials,
      invalidFields: true,
    })
    expect(router(401)).toEqual({
      message: ruTranslation.auth.routerNotConfirmed,
    })
    expect(router(401, "keenetic_auth_rejected")).toEqual({
      message: ruTranslation.auth.routerRejected,
    })
  })

  test("explains the two methods offered by firmware 5.2 without blaming the password", () => {
    expect(router(401, "keenetic_auth_ndw2_rejected")).toEqual({
      message: ruTranslation.auth.routerNdw2Rejected,
    })
    expect(router(503, "keenetic_auth_ndw4_unavailable")).toEqual({
      message: ruTranslation.auth.routerNdw4Unavailable,
    })
  })

  test("distinguishes denial, protocol mismatch, outage and changed settings", () => {
    expect(router(403, "keenetic_auth_forbidden").message).toBe(
      ruTranslation.auth.routerForbidden
    )
    expect(router(503, "keenetic_auth_protocol").message).toBe(
      ruTranslation.auth.routerUnexpected
    )
    expect(router(503, "keenetic_auth_unavailable").message).toBe(
      ruTranslation.auth.routerUnavailable
    )
    expect(router(409).message).toBe(ruTranslation.auth.settingsChanged)
    expect(router(500).message).not.toContain("private")
    expect(router(403).message).not.toBe(ruTranslation.auth.invalidCredentials)
  })

  test("distinguishes local and firmware rate limits and bounds any delay", () => {
    expect(router(429, "keenetic_auth_limited", "75").message).toBe(
      ruTranslation.auth.routerLimited +
        " " +
        t("auth.retryInSeconds", { seconds: 75 })
    )
    for (const retry of ["75private", "-5", "0", "86401", null]) {
      expect(router(429, undefined, retry).message).toBe(
        ruTranslation.auth.loginLimited
      )
    }
  })

  test("keeps older endpoint and local capacity errors actionable", () => {
    for (const [error, message] of [
      ["auth_endpoint_unavailable", ruTranslation.auth.routerUnavailable],
      ["session limit reached", ruTranslation.auth.sessionLimit],
      ["authentication is busy", ruTranslation.auth.busy],
    ]) {
      expect(describeLoginError(t, "keenetic", 503, { error }, null)).toEqual({
        message,
      })
    }
  })
})
