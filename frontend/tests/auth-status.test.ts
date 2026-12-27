import { describe, expect, test } from "bun:test"

import {
  authCredentialsMayBeCollected,
  authStatusRefreshDelayMs,
  authEndpointModeLabelKey,
  authSettingsRestartRequired,
  confirmAuthEnabledChange,
  parseAuthStatus,
  refreshCredentialTransportStatus,
  refreshTrustedLocalCredentialTransport,
} from "../src/lib/auth-status"
import { enTranslation } from "../src/i18n/en"
import { ruTranslation } from "../src/i18n/ru"
import { stepUpAuthorityKey, webCredentials } from "../src/lib/step-up"

describe("optional internal panel login", () => {
  const wire = {
    enabled: true,
    authenticated: false,
    provider: "keenetic",
    trusted_local_connection: true,
    trusted_local_connection_generation: "12",
    trusted_local_connection_valid_for_seconds: 5,
    internal_login_available: true,
  }

  test("observer is a session flag and not implied by availability", () => {
    const status = { ...wire, observer_available: true, authenticated: true }
    expect(parseAuthStatus(status)?.observerAvailable).toBe(true)
    expect(parseAuthStatus(status)?.observerSession).toBeUndefined()
    expect(
      parseAuthStatus({ ...status, observer_session: true })?.observerSession
    ).toBe(true)
    expect(
      parseAuthStatus({ ...wire, observer_session: true })?.observerSession
    ).toBeUndefined()
  })

  test("Entware is separately opted in and bound to the session and trusted transport", () => {
    const status = parseAuthStatus(
      {
        ...wire,
        entware_login_available: true,
        error: "auth_endpoint_unavailable",
      },
      1000
    )
    expect(
      authCredentialsMayBeCollected(
        parseAuthStatus(wire, 1000),
        1100,
        true,
        false,
        true
      )
    ).toBe(false)
    expect(
      authCredentialsMayBeCollected(status, 1100, false, false, true)
    ).toBe(true)
    expect(
      authCredentialsMayBeCollected(status, 7000, false, false, true)
    ).toBe(false)
    expect(authCredentialsMayBeCollected(status, 1100, true, true, true)).toBe(
      false
    )
    expect(webCredentials(false, "ignored", "sample", true)).toEqual({
      entware_password: "sample",
    })
    const session = {
      ...wire,
      authenticated: true,
      entware_login_available: true,
    }
    const os = parseAuthStatus({ ...session, entware_session: true }, 1000)
    expect(os?.entwareSession).toBe(true)
    expect(stepUpAuthorityKey(os, 1100)).not.toEqual(
      stepUpAuthorityKey(parseAuthStatus(session, 1000), 1100)
    )
  })

  test("only an explicit server capability enables the additional form", () => {
    for (const change of [
      { internal_login_available: undefined },
      { internal_login_available: "true" },
      { provider: "local" },
      { enabled: false },
    ]) {
      const status = parseAuthStatus({ ...wire, ...change }, 1000)
      expect(authCredentialsMayBeCollected(status, 1100, true, true)).toBe(
        false
      )
    }
    expect(webCredentials(true, "unused", "panel")).toEqual({
      internal_password: "panel",
    })
    expect(webCredentials(false, "admin", "router")).toEqual({
      username: "admin",
      password: "router",
    })
  })

  test("a router outage does not remove the local option or relax transport checks", async () => {
    const unavailable = { ...wire, error: "auth_endpoint_unavailable" }
    const status = parseAuthStatus(unavailable, 1000)
    expect(authCredentialsMayBeCollected(status, 1100, false)).toBe(false)
    expect(authCredentialsMayBeCollected(status, 1100, false, true)).toBe(true)
    expect(authCredentialsMayBeCollected(status, 6000, false, true)).toBe(false)
    const broken = parseAuthStatus(
      { ...wire, error: "auth_misconfigured" },
      1000
    )
    expect(authCredentialsMayBeCollected(broken, 1100, true, true)).toBe(false)
    const fresh = async () => Response.json(unavailable)
    expect(
      await refreshCredentialTransportStatus(
        fresh as typeof fetch,
        () => 1000,
        false,
        true
      )
    ).not.toBeNull()
    expect(
      await refreshCredentialTransportStatus(
        fresh as typeof fetch,
        () => 1000,
        false,
        false
      )
    ).toBeNull()
  })

  test("step-up follows the authenticated session, not the primary provider", () => {
    const primary = parseAuthStatus({ ...wire, authenticated: true }, 1000)
    const internal = parseAuthStatus(
      { ...wire, authenticated: true, internal_session: true },
      1000
    )
    expect(internal?.provider).toBe("keenetic")
    expect(internal?.internalSession).toBe(true)
    expect(stepUpAuthorityKey(internal, 1100, false)).not.toBe(
      stepUpAuthorityKey(primary, 1100, false)
    )
    expect(
      parseAuthStatus({ ...wire, internal_session: true }, 1000)
        ?.internalSession
    ).toBeUndefined()
  })
})

describe("authentication status contract", () => {
  test("refreshes a trusted LAN proof before it can visibly expire", () => {
    const status = parseAuthStatus(
      {
        enabled: true,
        authenticated: true,
        provider: "keenetic",
        trusted_local_connection: true,
        trusted_local_connection_generation: "19",
        trusted_local_connection_valid_for_seconds: 5,
      },
      1_000
    )

    expect(authStatusRefreshDelayMs(status, 1_000)).toBe(2_500)
    expect(authStatusRefreshDelayMs(status, 5_800)).toBe(0)
    expect(authStatusRefreshDelayMs(status, 6_000)).toBe(0)
    expect(authStatusRefreshDelayMs(null, 1_000)).toBe(30_000)
  })

  test("requires an explicit warning before disabling network authentication", () => {
    let confirmations = 0
    const deny = () => {
      confirmations += 1
      return false
    }
    expect(confirmAuthEnabledChange(true, false, deny)).toBe(false)
    expect(confirmations).toBe(1)
    expect(confirmAuthEnabledChange(true, true, deny)).toBe(true)
    expect(confirmAuthEnabledChange(false, true, deny)).toBe(true)
    expect(confirmations).toBe(1)
    expect(enTranslation.pages.settings.auth.disableConfirm).toContain(
      "after the daemon restarts"
    )
    expect(ruTranslation.pages.settings.auth.disableConfirm).toContain(
      "До перезапуска"
    )
    expect(enTranslation.pages.settings.auth.disableRestartRequired).toContain(
      "still requires sign-in"
    )
    expect(ruTranslation.pages.settings.auth.disableRestartRequired).toContain(
      "текущая служба"
    )
  })

  test("treats only an explicit restart-required response as staged", () => {
    expect(authSettingsRestartRequired({ restart_required: true })).toBe(true)
    expect(authSettingsRestartRequired({ restart_required: false })).toBe(false)
    expect(authSettingsRestartRequired({ restart_required: "true" })).toBe(
      false
    )
    expect(authSettingsRestartRequired(null)).toBe(false)
  })

  test("accepts only the explicit boolean contract", () => {
    expect(
      parseAuthStatus({ enabled: true, authenticated: false }, 1_000)
    ).toEqual({
      enabled: true,
      authenticated: false,
      provider: null,
      trustedLocalConnection: false,
      trustedLocalConnectionGeneration: null,
      trustedLocalConnectionValidUntilMs: 0,
      noAuthScope: null,
      networkApiBlocked: false,
    })
    expect(
      parseAuthStatus(
        {
          enabled: true,
          authenticated: true,
          provider: "keenetic",
          trusted_local_connection: true,
          trusted_local_connection_generation: "7",
          trusted_local_connection_valid_for_seconds: 5,
        },
        1_000
      )
    ).toEqual({
      enabled: true,
      authenticated: true,
      provider: "keenetic",
      trustedLocalConnection: true,
      trustedLocalConnectionGeneration: "7",
      trustedLocalConnectionValidUntilMs: 6_000,
      noAuthScope: null,
      networkApiBlocked: false,
    })
    expect(
      parseAuthStatus(
        {
          enabled: true,
          authenticated: true,
          trusted_local_connection: "true",
        },
        1_000
      )
    ).toEqual({
      enabled: true,
      authenticated: true,
      provider: null,
      trustedLocalConnection: false,
      trustedLocalConnectionGeneration: null,
      trustedLocalConnectionValidUntilMs: 0,
      noAuthScope: null,
      networkApiBlocked: false,
    })
  })

  test("parses the explicit loopback-only recovery scope", () => {
    const status = parseAuthStatus({
      enabled: false,
      authenticated: false,
      provider: "local",
      no_auth_scope: "loopback_only",
      network_api_blocked: true,
    })
    expect(status?.noAuthScope).toBe("loopback_only")
    expect(status?.networkApiBlocked).toBe(true)
    expect(enTranslation.auth.loopbackOnlyDescription).toContain("SSH")
    expect(ruTranslation.auth.loopbackOnlyDescription).toContain("LAN")
  })

  test("requires bounded generation-bearing local evidence", () => {
    for (const evidence of [
      {},
      {
        trusted_local_connection_generation: "0",
        trusted_local_connection_valid_for_seconds: 5,
      },
      {
        trusted_local_connection_generation: "1",
        trusted_local_connection_valid_for_seconds: 0,
      },
      {
        trusted_local_connection_generation: "1",
        trusted_local_connection_valid_for_seconds: 61,
      },
      {
        trusted_local_connection_generation: 1,
        trusted_local_connection_valid_for_seconds: 5,
      },
    ]) {
      expect(
        parseAuthStatus(
          {
            enabled: true,
            authenticated: true,
            trusted_local_connection: true,
            ...evidence,
          },
          1_000
        )?.trustedLocalConnection
      ).toBe(false)
    }
  })

  test("collects Keenetic credentials over fresh local proof or secure HTTPS", () => {
    const status = parseAuthStatus(
      {
        enabled: true,
        authenticated: false,
        provider: "keenetic",
        trusted_local_connection: true,
        trusted_local_connection_generation: "9",
        trusted_local_connection_valid_for_seconds: 5,
      },
      1_000
    )
    expect(authCredentialsMayBeCollected(status, 5_999)).toBe(true)
    expect(authCredentialsMayBeCollected(status, 6_000)).toBe(false)
    expect(authCredentialsMayBeCollected(status, 99_000, true)).toBe(true)
    expect(authCredentialsMayBeCollected(null, 1_000)).toBe(false)

    const remoteKeenetic = parseAuthStatus(
      {
        enabled: true,
        authenticated: false,
        provider: "keenetic",
        trusted_local_connection: false,
      },
      1_000
    )
    expect(authCredentialsMayBeCollected(remoteKeenetic, 1_000, true)).toBe(
      true
    )
    expect(authCredentialsMayBeCollected(remoteKeenetic, 1_000, false)).toBe(
      false
    )
    expect(
      authCredentialsMayBeCollected(
        parseAuthStatus(
          { enabled: true, authenticated: false, provider: "unknown" },
          1_000
        ),
        1_000
      )
    ).toBe(false)
    expect(
      authCredentialsMayBeCollected(
        parseAuthStatus(
          {
            enabled: true,
            authenticated: false,
            provider: "local",
            error: "auth_misconfigured",
          },
          1_000
        ),
        1_000
      )
    ).toBe(false)
    expect(
      authCredentialsMayBeCollected(
        parseAuthStatus(
          {
            enabled: true,
            authenticated: true,
            provider: "local",
          },
          1_000
        ),
        99_000
      )
    ).toBe(true)
  })

  test("refreshes a credential-locality proof before password POST", async () => {
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const fetchImpl = (async (url, init) => {
      calls.push([url, init])
      return new Response(
        JSON.stringify({
          enabled: true,
          authenticated: false,
          provider: "keenetic",
          trusted_local_connection: true,
          trusted_local_connection_generation: "12",
          trusted_local_connection_valid_for_seconds: 5,
        }),
        { status: 200 }
      )
    }) as typeof fetch

    const status = await refreshCredentialTransportStatus(
      fetchImpl,
      () => 2_000
    )
    expect(status?.trustedLocalConnectionValidUntilMs).toBe(7_000)
    expect(calls).toHaveLength(1)
    expect(calls[0]?.[0]).toBe("/api/auth/status?credential_transport=1")
    expect(calls[0]?.[1]).toMatchObject({
      cache: "no-store",
      credentials: "same-origin",
    })
  })

  test("accepts a fresh status over browser-proven HTTPS without local proof", async () => {
    const remoteStatus = (async () =>
      new Response(
        JSON.stringify({
          enabled: true,
          authenticated: false,
          provider: "keenetic",
          trusted_local_connection: false,
        }),
        { status: 200 }
      )) as typeof fetch

    expect(
      await refreshCredentialTransportStatus(remoteStatus, () => 1_000, true)
    ).toMatchObject({ provider: "keenetic", trustedLocalConnection: false })
    expect(
      await refreshCredentialTransportStatus(remoteStatus, () => 1_000, false)
    ).toBeNull()
  })

  test("fails credential preflight closed", async () => {
    const malformed = (async () =>
      new Response(
        JSON.stringify({
          enabled: true,
          authenticated: false,
          provider: "keenetic",
          trusted_local_connection: true,
        }),
        { status: 200 }
      )) as typeof fetch
    const unavailable = (async () =>
      new Response("", { status: 503 })) as typeof fetch
    expect(
      await refreshCredentialTransportStatus(malformed, () => 1_000)
    ).toBeNull()
    expect(
      await refreshCredentialTransportStatus(unavailable, () => 1_000)
    ).toBeNull()
  })

  test("rejects a credential proof that expired while its response was delayed", async () => {
    let nowMs = 1_000
    const calls: Array<[RequestInfo | URL, RequestInit | undefined]> = []
    const delayed = (async (url, init) => {
      calls.push([url, init])
      nowMs = 7_000
      return new Response(
        JSON.stringify({
          enabled: true,
          authenticated: true,
          provider: "keenetic",
          trusted_local_connection: true,
          trusted_local_connection_generation: "14",
          trusted_local_connection_valid_for_seconds: 5,
        }),
        { status: 200 }
      )
    }) as typeof fetch

    expect(
      await refreshCredentialTransportStatus(delayed, () => nowMs)
    ).toBeNull()
    nowMs = 1_000
    expect(
      await refreshTrustedLocalCredentialTransport(delayed, () => nowMs)
    ).toBeNull()
    expect(calls).toHaveLength(2)
    expect(calls.every(([, init]) => init?.body === undefined)).toBe(true)
  })

  test("requires locality for settings even while current provider is local", async () => {
    const untrustedLocalProvider = (async () =>
      new Response(
        JSON.stringify({
          enabled: true,
          authenticated: true,
          provider: "local",
          trusted_local_connection: false,
        }),
        { status: 200 }
      )) as typeof fetch
    const trustedLocalProvider = (async () =>
      new Response(
        JSON.stringify({
          enabled: true,
          authenticated: true,
          provider: "local",
          trusted_local_connection: true,
          trusted_local_connection_generation: "13",
          trusted_local_connection_valid_for_seconds: 5,
        }),
        { status: 200 }
      )) as typeof fetch

    expect(
      await refreshTrustedLocalCredentialTransport(
        untrustedLocalProvider,
        () => 1_000
      )
    ).toBeNull()
    expect(
      (
        await refreshTrustedLocalCredentialTransport(
          trustedLocalProvider,
          () => 1_000
        )
      )?.trustedLocalConnection
    ).toBe(true)
  })

  test("rejects malformed and truthy lookalike responses", () => {
    expect(parseAuthStatus(null)).toBeNull()
    expect(parseAuthStatus({})).toBeNull()
    expect(parseAuthStatus({ enabled: "false", authenticated: 1 })).toBeNull()
  })

  test("maps Keenetic endpoint modes to localized labels", () => {
    expect(authEndpointModeLabelKey("auto")).toBe(
      "pages.settings.auth.endpointModeAuto"
    )
    expect(authEndpointModeLabelKey("manual")).toBe(
      "pages.settings.auth.endpointModeManual"
    )
    expect(ruTranslation.pages.settings.auth.endpointModeAuto).toBe(
      "Автоматически через NDMS"
    )
    expect(ruTranslation.pages.settings.auth.endpointModeManual).toBe("Вручную")
    expect(enTranslation.pages.settings.auth.endpointModeAuto).toBe(
      "Automatically via NDMS"
    )
    expect(enTranslation.pages.settings.auth.endpointModeManual).toBe(
      "Manually"
    )
  })
})
