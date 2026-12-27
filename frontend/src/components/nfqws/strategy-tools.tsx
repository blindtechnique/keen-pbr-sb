import { useMutation } from "@tanstack/react-query"
import { RefreshCwIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { checkWanIpv6 } from "@/api/generated/keen-api"
import { getRuntimeInterfaces } from "@/api/queries"
import { Button } from "@/components/ui/button"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { activeBlobs, blobFilename, changeBlob } from "@/lib/nfqws-blobs"
import type { NfqwsConfigForm } from "@/lib/nfqws-config"
import { ipv6Scopes, wanIpv6, wanNames } from "@/lib/nfqws-wan"

export function BlobSelector({
  form,
  base,
  files,
  change,
}: {
  form: NfqwsConfigForm
  base: NfqwsConfigForm | null
  files?: string[]
  change: (form: NfqwsConfigForm) => void
}) {
  const { t } = useTranslation()
  const bindings = activeBlobs(form)
  const originals = new Map(
    base ? activeBlobs(base).map((b) => [b.alias, b.file]) : []
  )
  const options = files?.filter(blobFilename) ?? []
  return (
    <details className="min-w-0 space-y-4 border-t pt-2">
      <summary className="cursor-pointer py-2 text-sm text-primary">
        {t("nfqws.blobs.title")}
      </summary>
      <p className="text-xs text-muted-foreground">
        {t(
          !bindings.length
            ? "nfqws.blobs.empty"
            : !options.length
              ? "nfqws.blobs.noFiles"
              : "nfqws.blobs.hint"
        )}
      </p>
      {bindings.map(({ alias, file, references }) => {
        const original = originals.get(alias)
        const choices = [...new Set([file, ...options])]
        return (
          <div
            key={alias}
            className="grid min-w-0 gap-2 sm:grid-cols-2 sm:items-center"
          >
            <div className="min-w-0">
              <label
                htmlFor={"blob-" + alias}
                className="font-mono text-sm break-all"
              >
                {alias}
              </label>
              <p className="text-xs text-muted-foreground">
                {references.map((k) => t(`nfqws.fields.${k}.label`)).join(", ")}
              </p>
            </div>
            <div className="min-w-0 space-y-1">
              <Select
                value={file}
                disabled={choices.length < 2}
                items={choices.map((value) => ({ value, label: value }))}
                onValueChange={(value) => {
                  if (value) change(changeBlob(form, alias, value, options))
                }}
              >
                <SelectTrigger
                  className="w-full min-w-0"
                  id={"blob-" + alias}
                  aria-label={alias}
                >
                  <SelectValue className="truncate" />
                </SelectTrigger>
                <SelectContent className="max-w-[calc(100vw-2rem)]">
                  {choices.map((name) => (
                    <SelectItem key={name} value={name}>
                      <span className="break-all">{name}</span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {original && original !== file && (
                <p className="text-xs break-all text-muted-foreground">
                  {original} → {file}
                </p>
              )}
            </div>
          </div>
        )
      })}
    </details>
  )
}

function WanConnectivity({ name }: { name: string }) {
  const { t } = useTranslation()
  const check = useMutation({
    mutationFn: async (extended: boolean) => {
      const result = await checkWanIpv6(
        { interface_name: name, ...(extended ? { extended } : {}) },
        { cache: "no-store" }
      )
      if (
        result.status !== 200 ||
        result.data.interface_name !== name ||
        !result.data.attempts.length
      )
        throw new Error()
      return result.data.attempts
    },
    retry: false,
  })
  const label = {
    connected: t("nfqws.wanIpv6.connected"),
    bind_failed: t("nfqws.wanIpv6.bind"),
    unreachable: t("nfqws.wanIpv6.unreachable"),
    refused: t("nfqws.wanIpv6.refused"),
    unsupported: t("nfqws.wanIpv6.unsupported"),
    timeout: t("nfqws.wanIpv6.timeout"),
    failed: t("nfqws.wanIpv6.failed"),
  }
  const code = (check.error as { status?: number } | null)?.status
  return (
    <div className="space-y-2 py-2">
      <p className="text-xs text-muted-foreground">
        {t("nfqws.wanIpv6.notice")}
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={check.isPending}
          onClick={() => check.mutate(false)}
        >
          {check.isPending
            ? t("nfqws.wanIpv6.pending")
            : t("nfqws.wanIpv6.external", { name })}
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={check.isPending}
          onClick={() => check.mutate(true)}
        >
          {t("nfqws.wanIpv6.extended")}
        </Button>
      </div>
      {check.isError && (
        <p role="alert">
          {code === 429
            ? t("nfqws.wanIpv6.busy")
            : code === 409 || code === 400
              ? t("nfqws.wanIpv6.recheck")
              : t("nfqws.wanIpv6.failed")}
        </p>
      )}
      {check.data?.map((item) => (
        <p key={item.address} className="break-words">
          <strong>
            {item.protocol === "doh"
              ? "DoH"
              : item.protocol === "http3"
                ? "HTTP/3"
                : "TCP"}
          </strong>{" "}
          <span className="font-mono break-all">{item.address}</span> —{" "}
          {item.result === "unsupported" && item.protocol === "http3"
            ? t("nfqws.wanIpv6.noHttp3")
            : item.tls === false
              ? t("nfqws.wanIpv6.tlsFailed")
              : item.dns === false
                ? t("nfqws.wanIpv6.dnsFailed")
                : item.dns
                  ? t("nfqws.wanIpv6.dnsOk")
                  : label[item.result]}{" "}
          · {t("nfqws.wanIpv6.elapsed", { ms: item.elapsed_ms })}
        </p>
      ))}
    </div>
  )
}

// Remount on WAN edits: an outstanding response must never describe a new target.
export function WanIpv6Check({ wan }: { wan: string }) {
  const { t } = useTranslation()
  const names = wanNames(wan)
  const check = useMutation({
    mutationFn: async () => {
      const reply = await getRuntimeInterfaces()
      if (reply.status !== 200 || !Array.isArray(reply.data.interfaces))
        throw new Error()
      return reply.data.interfaces
    },
  })
  return (
    <div className="max-w-[480px] space-y-1">
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={!names.length || check.isPending}
        onClick={() => check.mutate()}
      >
        <RefreshCwIcon className={check.isPending ? "animate-spin" : ""} />
        {t("nfqws.wanIpv6.check")}
      </Button>
      <div role="status" className="text-sm break-words">
        {check.isError && (
          <p className="text-destructive">{t("nfqws.wanIpv6.error")}</p>
        )}
        {check.data &&
          names.map((name) => {
            const nic = check.data.find((item) => item.name === name)
            return (
              <div key={name}>
                <p>
                  <strong>{name}</strong>:{" "}
                  {t(`nfqws.wanIpv6.${wanIpv6(name, check.data)}`)}
                </p>
                {nic?.ipv6_addresses && (
                  <p className="text-xs text-muted-foreground">
                    {t("nfqws.wanIpv6.scopes", ipv6Scopes(nic))}
                  </p>
                )}
                {wanIpv6(name, check.data) === "global" && (
                  <WanConnectivity name={name} />
                )}
              </div>
            )
          })}
      </div>
      <p className="text-xs text-muted-foreground">
        {t(names.length ? "nfqws.wanIpv6.hint" : "nfqws.wanIpv6.choose")}
      </p>
    </div>
  )
}
