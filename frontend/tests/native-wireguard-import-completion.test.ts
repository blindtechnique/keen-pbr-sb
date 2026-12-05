import { afterEach, describe, expect, mock, test } from "bun:test"
import type {
  NdmsInterfaceInventoryResponse,
  Outbound,
  TransportSpec,
} from "@/api/generated/model"

import {
  buildStagedNativeWireGuardTransport,
  cancelActiveNativeWireGuardImportCompletion,
  clearStagedNativeWireGuardImportCompletion,
  findStagedNativeWireGuardImportIdentity,
  offerNativeWireGuardImportCompletion,
  readStagedNativeWireGuardImportCompletion,
  readBackgroundNativeWireGuardImportCompletion,
  reconnectStagedNativeWireGuardImport,
  rememberNativeWireGuardImportedIdentity,
  stagedNativeWireGuardLinkState,
  subscribeNativeWireGuardImportCompletion,
  registerActiveNativeWireGuardImportCompletion,
  stageNativeWireGuardImportCompletion,
} from "@/lib/native-wireguard-import-completion"

const identity = {
  firmwareInterface: "Wireguard6",
  kernelInterface: "nwg6",
  kind: "amnezia_wireguard" as const,
}

describe("active native import completion hand-off", () => {
  test("gives a recovered identity to the open import form", () => {
    let received: typeof identity | undefined
    const unsubscribe = registerActiveNativeWireGuardImportCompletion(
      (next) => {
        received = next
        return true
      }
    )
    try {
      expect(offerNativeWireGuardImportCompletion(identity)).toBe(true)
      expect(received).toEqual(identity)
    } finally {
      unsubscribe()
    }
    expect(offerNativeWireGuardImportCompletion(identity)).toBe(false)
  })

  test("an old StrictMode cleanup cannot unregister the current form", () => {
    const first = registerActiveNativeWireGuardImportCompletion(() => false)
    const second = registerActiveNativeWireGuardImportCompletion(() => true)
    first()
    expect(offerNativeWireGuardImportCompletion(identity)).toBe(true)
    second()
  })

  test("cancels a waiting form after authoritative no-work absence", () => {
    let cancelled = false
    const unsubscribe = registerActiveNativeWireGuardImportCompletion(
      (next) => {
        cancelled = next === null
        return true
      }
    )
    try {
      cancelActiveNativeWireGuardImportCompletion()
      expect(cancelled).toBe(true)
    } finally {
      unsubscribe()
    }
  })

  test("keeps the non-secret operator plan after the import form closes", () => {
    stageNativeWireGuardImportCompletion({
      tag: "vpn_sdd45",
      displayName: "  vpn-sdd45  ",
      createOutbound: true,
      strictEnforcement: false,
      autoStart: false,
      geoMode: "auto",
      endpointHost: " 95.85.242.33 ",
    })

    const plan = readStagedNativeWireGuardImportCompletion()
    expect(plan).toEqual({
      tag: "vpn_sdd45",
      displayName: "vpn-sdd45",
      createOutbound: true,
      strictEnforcement: false,
      autoStart: false,
      geoMode: "auto",
      endpointHost: "95.85.242.33",
    })
    expect(buildStagedNativeWireGuardTransport(plan!, identity)).toEqual({
      tag: "vpn_sdd45",
      display_name: "vpn-sdd45",
      type: "native",
      interface: "nwg6",
      auto_start: false,
      geo_mode: "auto",
      country_code: undefined,
      country: undefined,
    })

    clearStagedNativeWireGuardImportCompletion()
    expect(readStagedNativeWireGuardImportCompletion()).toBeUndefined()
  })

  test("recovers newly allowed slots only with exact panel ownership", () => {
    const plan = {
      tag: "imported_awg",
      displayName: "Imported AWG",
      createOutbound: true,
      autoStart: true,
    }
    for (const slot of [0, 4, 99, 126]) {
      const row = {
        firmware_interface_name: `Wireguard${slot}`,
        kernel_name: `nwg${slot}`,
        label: plan.displayName,
        kind: "amnezia_wireguard",
        native_mutation: { ownership_state: "panel_owned_active" },
      }
      expect(
        findStagedNativeWireGuardImportIdentity(plan, [row as never], [])
      ).toEqual({
        firmwareInterface: row.firmware_interface_name,
        kernelInterface: row.kernel_name,
        kind: row.kind,
      })
      for (const ownership of ["foreign", "unknown", "panel_owned_deleted"]) {
        expect(
          findStagedNativeWireGuardImportIdentity(
            plan,
            [
              {
                ...row,
                native_mutation: { ownership_state: ownership },
              } as never,
            ],
            []
          )
        ).toBeUndefined()
      }
      expect(
        findStagedNativeWireGuardImportIdentity(
          plan,
          [row as never],
          [row.kernel_name]
        )
      ).toBeUndefined()
      expect(
        findStagedNativeWireGuardImportIdentity(
          plan,
          [{ ...row, label: "Existing VPN" } as never],
          []
        )
      ).toBeUndefined()
    }
  })

  test("recovers one exact untracked panel-owned interface after no-work", () => {
    const plan = {
      tag: "fraystor_awg",
      displayName: "fraystor AWG",
      createOutbound: true,
      autoStart: false,
    }
    const row = {
      firmware_interface_name: "Wireguard5",
      kernel_name: "nwg5",
      label: "fraystor AWG",
      kind: "amnezia_wireguard",
      native_mutation: { ownership_state: "panel_owned_active" },
    }

    expect(
      findStagedNativeWireGuardImportIdentity(plan, [row as never], [])
    ).toEqual({
      firmwareInterface: "Wireguard5",
      kernelInterface: "nwg5",
      kind: "amnezia_wireguard",
    })
    expect(
      findStagedNativeWireGuardImportIdentity(plan, [row as never], ["nwg5"])
    ).toBeUndefined()
    expect(
      findStagedNativeWireGuardImportIdentity(
        plan,
        [
          row as never,
          { ...row, firmware_interface_name: "Wireguard6" } as never,
        ],
        []
      )
    ).toBeUndefined()
  })
})

describe("panel completion after the native journal is gone", () => {
  const plan = {
    tag: "imported_awg",
    displayName: "Imported AWG",
    createOutbound: true,
    autoStart: false,
  }
  const transport = buildStagedNativeWireGuardTransport(plan, identity)
  const outbound = {
    type: "interface" as const,
    tag: plan.tag,
    interface: identity.kernelInterface,
  }

  afterEach(() => clearStagedNativeWireGuardImportCompletion())

  const ok = <T>(data: T) => ({
    isError: false,
    data: { status: 200 as const, headers: new Headers(), data },
  })
  const reads = (
    transports: TransportSpec[] = [transport],
    outbounds: Outbound[] = [outbound],
    draft = false
  ) => ({
    transports: async () => ok(transports),
    config: async () =>
      ok({
        config: { schema_version: 2, outbounds },
        is_draft: draft,
        revision: "0".repeat(64),
      }),
    inventory: mock(async () => ({ isError: true })),
  })

  test("opening Interfaces retires an applied link silently without NDMS or a second save", async () => {
    stageNativeWireGuardImportCompletion({ ...plan, identity })
    const renamed = { ...transport, display_name: "Renamed after recovery" }
    const read = reads([renamed])
    const saved = mock(() => {})
    const resume = mock(async () => false)
    expect(
      await reconnectStagedNativeWireGuardImport(read, saved, resume)
    ).toBe(true)
    expect(saved).toHaveBeenCalledWith(renamed)
    expect(read.inventory).not.toHaveBeenCalled()
    expect(resume).not.toHaveBeenCalled()
    expect(readStagedNativeWireGuardImportCompletion()).toBeUndefined()
  })

  test("a plan without identity needs the exact alias, native WireGuard tracker and route", async () => {
    stageNativeWireGuardImportCompletion(plan)
    const saved = mock(() => {})
    const resume = mock(async () => false)
    for (const read of [
      reads([{ ...transport, display_name: "Someone else" }]),
      reads(
        [{ ...transport, interface: "eth0" }],
        [{ ...outbound, interface: "eth0" }]
      ),
      reads([{ ...transport, tag: "foreign" }]),
    ]) {
      expect(
        await reconnectStagedNativeWireGuardImport(read, saved, resume)
      ).toBeUndefined()
    }
    expect(saved).not.toHaveBeenCalled()
    expect(
      await reconnectStagedNativeWireGuardImport(reads(), saved, resume)
    ).toBe(true)
    expect(saved).toHaveBeenCalledTimes(1)
    expect(resume).not.toHaveBeenCalled()
  })

  test("draft, stale response, wrong interface or incomplete link retain the plan", async () => {
    stageNativeWireGuardImportCompletion({ ...plan, identity })
    const saved = mock(() => {})
    const resume = mock(async () => false)
    const stale = reads()
    for (const read of [
      reads([transport], [outbound], true),
      {
        ...stale,
        config: async () => ({ ...(await stale.config()), isError: true }),
      },
      {
        ...stale,
        transports: async () => ({
          ...(await stale.transports()),
          isError: true,
        }),
      },
      reads([], [outbound]),
      reads([transport], []),
      reads([transport], [{ ...outbound, tag: "other" }]),
      reads([transport], [{ ...outbound, interface: "nwg7" }]),
      reads(
        [{ ...transport, interface: "nwg7" }],
        [{ ...outbound, interface: "nwg7" }]
      ),
    ]) {
      expect(
        await reconnectStagedNativeWireGuardImport(read, saved, resume)
      ).toBeUndefined()
      expect(readStagedNativeWireGuardImportCompletion()?.identity).toEqual(
        identity
      )
    }
    expect(saved).not.toHaveBeenCalled()
    expect(resume).not.toHaveBeenCalled()
  })

  test("tracker-only imports do not require a route", async () => {
    stageNativeWireGuardImportCompletion({
      ...plan,
      identity,
      createOutbound: false,
    })
    expect(
      await reconnectStagedNativeWireGuardImport(
        reads([transport], []),
        () => {},
        async () => false
      )
    ).toBe(true)
    expect(readStagedNativeWireGuardImportCompletion()).toBeUndefined()
  })

  test("an old read cannot clear a replacement submission reusing the tag", async () => {
    stageNativeWireGuardImportCompletion(plan)
    const attempt = readBackgroundNativeWireGuardImportCompletion()
    rememberNativeWireGuardImportedIdentity(identity)
    expect(readBackgroundNativeWireGuardImportCompletion()).toBe(attempt)
    const read = reads()
    const saved = mock(() => {})
    const resume = mock(async () => true)
    expect(
      await reconnectStagedNativeWireGuardImport(
        {
          ...read,
          config: async () => {
            stageNativeWireGuardImportCompletion({ ...plan, identity })
            return read.config()
          },
        },
        saved,
        resume
      )
    ).toBeUndefined()
    expect(readBackgroundNativeWireGuardImportCompletion()).not.toBe(attempt)
    expect(readStagedNativeWireGuardImportCompletion()?.tag).toBe(plan.tag)
    expect(saved).not.toHaveBeenCalled()
    expect(resume).not.toHaveBeenCalled()
  })

  test("an unfinished link still resumes only from the owned inventory row", async () => {
    stageNativeWireGuardImportCompletion({ ...plan, identity })
    const resume = mock(async () => false)
    const saved = mock(() => {})
    const inventory = {
      available: true,
      interfaces: [
        {
          firmware_interface_name: identity.firmwareInterface,
          kernel_name: identity.kernelInterface,
          kind: identity.kind,
          label: plan.displayName,
          native_mutation: { ownership_state: "panel_owned_active" },
        },
      ],
    }
    expect(
      await reconnectStagedNativeWireGuardImport(
        {
          ...reads([], []),
          inventory: async () =>
            ok(inventory as NdmsInterfaceInventoryResponse),
        },
        saved,
        resume
      )
    ).toBe(false)
    expect(resume).toHaveBeenCalledWith(identity)
    expect(saved).not.toHaveBeenCalled()
    expect(readStagedNativeWireGuardImportCompletion()?.tag).toBe(plan.tag)
  })

  test("a saved tab plan wakes recovery after reload but not while its form owns completion", () => {
    let changes = 0
    const stop = subscribeNativeWireGuardImportCompletion(() => {
      changes++
    })
    try {
      stageNativeWireGuardImportCompletion(plan)
      expect(readBackgroundNativeWireGuardImportCompletion()?.tag).toBe(
        plan.tag
      )
      const closeForm = registerActiveNativeWireGuardImportCompletion(
        () => true
      )
      expect(readBackgroundNativeWireGuardImportCompletion()).toBeUndefined()
      closeForm()
      expect(readBackgroundNativeWireGuardImportCompletion()?.tag).toBe(
        plan.tag
      )
      clearStagedNativeWireGuardImportCompletion(plan.tag)
      expect(readBackgroundNativeWireGuardImportCompletion()).toBeUndefined()
      expect(changes).toBe(4)
    } finally {
      stop()
      clearStagedNativeWireGuardImportCompletion()
    }
  })

  test("remembers the confirmed interface without depending on its later alias", () => {
    stageNativeWireGuardImportCompletion(plan)
    rememberNativeWireGuardImportedIdentity(identity)
    const stored = readStagedNativeWireGuardImportCompletion()!
    expect(stored.identity).toEqual(identity)
    const row = {
      firmware_interface_name: identity.firmwareInterface,
      kernel_name: identity.kernelInterface,
      label: "Renamed VPN",
      kind: identity.kind,
      native_mutation: { ownership_state: "panel_owned_active" },
    }
    expect(
      findStagedNativeWireGuardImportIdentity(stored, [row as never], [])
    ).toEqual(identity)
    expect(
      findStagedNativeWireGuardImportIdentity(
        stored,
        [{ ...row, kernel_name: "foreign0" } as never],
        []
      )
    ).toBeUndefined()
    clearStagedNativeWireGuardImportCompletion()
  })

  test("does not create a duplicate after an apply succeeded but its response was lost", () => {
    expect(stagedNativeWireGuardLinkState(plan, identity, [], [])).toBe(
      "create"
    )
    expect(
      stagedNativeWireGuardLinkState(plan, identity, [transport], [outbound])
    ).toBe("complete")
  })

  test("does not mistake a visible tracker or a foreign route for completed linking", () => {
    expect(
      stagedNativeWireGuardLinkState(plan, identity, [transport], [])
    ).toBe("conflict")
    expect(stagedNativeWireGuardLinkState(plan, identity, [], [outbound])).toBe(
      "conflict"
    )
    expect(
      stagedNativeWireGuardLinkState(
        plan,
        identity,
        [{ ...transport, interface: "foreign0" }],
        [outbound]
      )
    ).toBe("conflict")
    expect(
      stagedNativeWireGuardLinkState(
        plan,
        identity,
        [transport],
        [{ ...outbound, interface: "foreign0" }]
      )
    ).toBe("conflict")
    expect(
      stagedNativeWireGuardLinkState(
        plan,
        identity,
        [{ ...transport, tag: "existing_vpn" }],
        []
      )
    ).toBe("conflict")
  })

  test("honors the explicit choice not to create a route", () => {
    const trackerOnly = { ...plan, createOutbound: false }
    expect(stagedNativeWireGuardLinkState(trackerOnly, identity, [], [])).toBe(
      "create"
    )
    expect(
      stagedNativeWireGuardLinkState(trackerOnly, identity, [transport], [])
    ).toBe("complete")
  })
})
