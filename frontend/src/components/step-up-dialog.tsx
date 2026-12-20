import { LoaderCircleIcon } from "lucide-react"
import { type FormEvent, useCallback, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  useRevokeTrustedLocalConnection,
  useTrustedAuthStatus,
} from "@/lib/auth-status-context"
import { refreshCredentialTransportStatus } from "@/lib/auth-status"
import {
  setProtectedTransportUnavailableHandler,
  setStepUpPrompt,
  stepUpAuthorityKey,
  webCredentials,
  type StepUpCredentials,
} from "@/lib/step-up"

type PendingPrompt = {
  resolve: (credentials: StepUpCredentials | null) => void
}

/**
 * Asks for the password again before an operation that installs software or
 * changes how the router is reached.
 *
 * Mounted once, near the root. It installs itself as the prompt the API client
 * calls, so no privileged screen has to know this exists - which is the same
 * reason the server enforces the requirement in one pre-routing guard instead
 * of in every handler.
 */
export function StepUpDialog() {
  const { t } = useTranslation()
  const authStatus = useTrustedAuthStatus()
  const entware = authStatus?.entwareSession === true
  const internal = authStatus?.internalSession === true
  const authorityKey = stepUpAuthorityKey(authStatus)
  const revokeTrustedLocalConnection = useRevokeTrustedLocalConnection()
  const [pending, setPending] = useState<PendingPrompt | null>(null)
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [submitting, setSubmitting] = useState(false)
  // Held in a ref so the unmount cleanup can settle a prompt that is still
  // open. Leaving it unsettled would hang the request that is awaiting it.
  const pendingRef = useRef<PendingPrompt | null>(null)

  // Synchronising the external prompt registry also has to settle a prompt
  // whose authority was revoked. Those state clears are intentionally part of
  // the subscription teardown, not derived render state.
  /* eslint-disable react-hooks/set-state-in-effect -- revoking the external prompt authority must synchronously settle and wipe any pending secret */
  useEffect(() => {
    if (authorityKey === null) {
      setStepUpPrompt(null)
      setProtectedTransportUnavailableHandler(null)
      const current = pendingRef.current
      pendingRef.current = null
      setPending(null)
      setUsername("")
      setPassword("")
      setSubmitting(false)
      current?.resolve(null)
      return
    }
    setStepUpPrompt(
      () =>
        new Promise<StepUpCredentials | null>((resolve) => {
          setUsername("")
          setPassword("")
          setSubmitting(false)
          const next = { resolve }
          pendingRef.current = next
          setPending(next)
        })
    )
    setProtectedTransportUnavailableHandler(() => {
      revokeTrustedLocalConnection()
      const current = pendingRef.current
      pendingRef.current = null
      setPending(null)
      setUsername("")
      setPassword("")
      setSubmitting(false)
      current?.resolve(null)
    })

    return () => {
      setStepUpPrompt(null)
      setProtectedTransportUnavailableHandler(null)
      const current = pendingRef.current
      pendingRef.current = null
      setPending(null)
      setUsername("")
      setPassword("")
      setSubmitting(false)
      current?.resolve(null)
    }
  }, [authorityKey, revokeTrustedLocalConnection])
  /* eslint-enable react-hooks/set-state-in-effect */

  const settle = useCallback((credentials: StepUpCredentials | null) => {
    const current = pendingRef.current
    pendingRef.current = null
    setPending(null)
    // The password is not kept after the prompt closes. It is forwarded once
    // and never held for a possible retry.
    setPassword("")
    setSubmitting(false)
    current?.resolve(credentials)
  }, [])

  const handleSubmit = useCallback(
    async (event: FormEvent) => {
      event.preventDefault()
      if (submitting) {
        return
      }
      setSubmitting(true)
      if (authStatus?.provider === "keenetic") {
        const fresh = await refreshCredentialTransportStatus(
          fetch,
          Date.now,
          undefined,
          internal,
          entware
        )
        if (
          !fresh?.authenticated ||
          fresh.provider !== "keenetic" ||
          (fresh.internalSession === true) !== internal ||
          (fresh.entwareSession === true) !== entware
        ) {
          revokeTrustedLocalConnection()
          settle(null)
          return
        }
      }
      settle(webCredentials(internal, username, password, entware))
    },
    [
      authStatus?.provider,
      internal,
      entware,
      password,
      revokeTrustedLocalConnection,
      settle,
      submitting,
      username,
    ]
  )

  return (
    <Dialog
      open={pending !== null}
      onOpenChange={(open) => {
        // Dismissing is a refusal, not a silent no-op: the awaiting request
        // must be told, or it waits forever.
        if (!open) {
          settle(null)
        }
      }}
    >
      <DialogContent className="sm:max-w-md">
        <form onSubmit={handleSubmit}>
          <DialogHeader>
            <DialogTitle>{t("auth.stepUp.title")}</DialogTitle>
            <DialogDescription>
              {t("auth.stepUp.description")}
            </DialogDescription>
          </DialogHeader>

          <div className="grid gap-4 py-4">
            {!internal && !entware && (
              <div className="grid gap-2">
                <Label htmlFor="step-up-username">{t("auth.username")}</Label>
                <Input
                  autoComplete="username"
                  id="step-up-username"
                  onChange={(event) => setUsername(event.target.value)}
                  required
                  value={username}
                />
              </div>
            )}
            <div className="grid gap-2">
              <Label htmlFor="step-up-password">
                {t(
                  entware
                    ? "auth.entwarePassword"
                    : internal
                      ? "auth.internalPassword"
                      : "auth.password"
                )}
              </Label>
              <Input
                autoComplete={
                  entware
                    ? "section-entware current-password"
                    : internal
                      ? "section-kpbr current-password"
                      : "current-password"
                }
                autoFocus
                id="step-up-password"
                onChange={(event) => setPassword(event.target.value)}
                required
                type="password"
                value={password}
              />
            </div>
          </div>

          <DialogFooter>
            <Button
              onClick={() => settle(null)}
              type="button"
              variant="outline"
            >
              {t("common.cancel")}
            </Button>
            <Button disabled={submitting} type="submit">
              {submitting ? (
                <LoaderCircleIcon className="mr-2 size-4 animate-spin" />
              ) : null}
              {t("auth.stepUp.confirm")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
