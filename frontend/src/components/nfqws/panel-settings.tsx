import { useForm } from "@tanstack/react-form"
import { useQueryClient } from "@tanstack/react-query"
import { useEffect, useMemo } from "react"
import { useTranslation } from "react-i18next"
import { toast } from "sonner"
import type { ConfigObject } from "@/api/generated/model/configObject"
import { usePostConfigMutation } from "@/api/mutations"
import { queryKeys } from "@/api/query-keys"
import { useGetConfig, useGetTunnelProbeState } from "@/api/queries"
import { selectConfig } from "@/api/selectors"
import {
  Field,
  FieldContent,
  FieldGroup,
  FieldHint,
  FieldLabel,
} from "@/components/shared/field"
import { HelpHint } from "@/components/shared/help-hint"
import { OutboundSelect } from "@/components/shared/outbound-select"
import { TunnelProbeHosts } from "@/components/shared/tunnel-probe-hosts"
import { TunnelProbeResult } from "@/components/shared/tunnel-probe-result"
import { getFirstFieldError } from "@/lib/form-field-error"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  getListDisplayName,
  sortListIdsByDisplayName,
} from "@/lib/list-display"
import { draftOf, updateNfqwsPanelConfig } from "@/lib/nfqws-panel-config"

const TUNNEL_PROBE_LIST_AUTO = "__auto__"

const names = {
  ttlBypassEnabled: "ttlBypassEnabled",
  quicVideoPriority: "quicVideoPriority",
  tunnelProbeEnabled: "tunnelProbeEnabled",
  requireRegistryConfirmation: "requireRegistryConfirmation",
  tunnelProbeList: "tunnelProbeList",
  tunnelProbeOutbound: "tunnelProbeOutbound",
} as const
function TunnelProbeLastPass() {
  const query = useGetTunnelProbeState()
  const state = query.data?.status === 200 ? query.data.data : undefined

  if (!state) return null

  return <TunnelProbeResult state={state} />
}

export function NfqwsPanelSettings({
  section,
  onDirtyChange,
}: {
  section: "ttl" | "probe"
  onDirtyChange?: (value: boolean) => void
}) {
  const { t } = useTranslation()
  const query = useGetConfig()
  const config = selectConfig(query.data)
  if (!config)
    return (
      <p>
        {t(query.isLoading ? "common.loading" : "nfqws.settingsLoadFailed")}
      </p>
    )
  return (
    <Editor
      loadedConfig={config}
      section={section}
      onDirtyChange={onDirtyChange}
    />
  )
}

function Editor({
  loadedConfig,
  section,
  onDirtyChange,
}: {
  loadedConfig: ConfigObject
  section: "ttl" | "probe"
  onDirtyChange?: (value: boolean) => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  // Туннели, против которых можно измерять: только те, у кого есть интерфейс.
  // Каждая нога пробы привязывается к устройству, и исходящее с одной лишь
  // меткой измеряло бы то, что выберет маршрутизация, — то есть ничего.
  const selectionModes = [
    { value: "confirmed", label: t("pages.settings.general.probeConfirmed") },
    { value: "all", label: t("pages.settings.general.probeAll") },
  ]
  const tunnelProbeOutbounds = useMemo(
    () =>
      (loadedConfig.outbounds ?? []).filter(
        (outbound) =>
          typeof outbound.interface === "string" && outbound.interface !== ""
      ),
    [loadedConfig.outbounds]
  )
  // Списки, куда автоматика может складывать найденное, по псевдонимам.
  // Первым идёт «завести новый» — обычный случай при включении.
  const tunnelProbeListItems = useMemo(() => {
    const lists = loadedConfig.lists ?? {}
    return [
      {
        value: TUNNEL_PROBE_LIST_AUTO,
        label: t("pages.settings.general.tunnelProbeListAuto"),
      },
      ...sortListIdsByDisplayName(Object.keys(lists), lists).map((id) => ({
        value: id,
        label: getListDisplayName(id, lists),
      })),
    ]
  }, [loadedConfig.lists, t])
  const mutation = usePostConfigMutation()
  const form = useForm({
    defaultValues: draftOf(loadedConfig),
    onSubmit: async ({ value }) => {
      const next = updateNfqwsPanelConfig(loadedConfig, value, section)
      try {
        await mutation.mutateAsync({ data: next })
        form.reset(draftOf(next))
        await queryClient.invalidateQueries({ queryKey: queryKeys.config() })
        toast.success(t("pages.settings.saved"))
      } catch (error) {
        toast.error(
          error instanceof Error ? error.message : t("nfqws.settingsSaveFailed")
        )
      }
    },
  })
  useEffect(() => {
    const subscription = form.store.subscribe(() =>
      onDirtyChange?.(!form.state.isDefaultValue)
    )
    return () => subscription.unsubscribe()
  }, [form, onDirtyChange])
  return (
    <fieldset disabled={mutation.isPending} className="min-w-0 space-y-4">
      <FieldGroup>
        {section === "ttl" && (
          <form.Field name={names.quicVideoPriority}>
            {(field) => (
              <Field width="short">
                <FieldContent>
                  <div className="flex items-center space-x-3">
                    <Checkbox
                      id="quic-video-priority"
                      checked={field.state.value}
                      onCheckedChange={(checked) => field.handleChange(checked === true)}
                    />
                    <FieldLabel className="cursor-pointer" htmlFor="quic-video-priority">
                      {t("nfqws.studio.quicPriority")}
                    </FieldLabel>
                  </div>
                  <FieldHint description={t("nfqws.studio.quicPriorityHint")} />
                </FieldContent>
              </Field>
            )}
          </form.Field>
        )}
        {section === "ttl" ? (
          <form.Field name={names.ttlBypassEnabled}>
            {(field) => (
              <Field width="short">
                <FieldContent>
                  <div className="flex items-center space-x-3">
                    <Checkbox
                      checked={field.state.value}
                      id="ttl-bypass-enabled"
                      aria-label={t(
                        "pages.settings.general.ttlBypassEnabledLabel"
                      )}
                      onCheckedChange={(checked) =>
                        field.handleChange(checked === true)
                      }
                    />
                    <FieldLabel
                      className="cursor-pointer flex-col items-start gap-0"
                      htmlFor="ttl-bypass-enabled"
                    >
                      {t("pages.settings.general.ttlBypassEnabledLabel")}
                    </FieldLabel>
                  </div>
                  <FieldHint
                    description={t(
                      "pages.settings.general.ttlBypassEnabledHint"
                    )}
                  />
                </FieldContent>
              </Field>
            )}
          </form.Field>
        ) : (
          <>
            <form.Field name={names.tunnelProbeEnabled}>
              {(field) => (
                <Field width="short">
                  <FieldContent>
                    <div className="flex items-center space-x-3">
                      <Checkbox
                        checked={field.state.value}
                        id="tunnel-probe-enabled"
                        onCheckedChange={(checked) =>
                          field.handleChange(checked === true)
                        }
                      />
                      <FieldLabel
                        className="cursor-pointer flex-col items-start gap-0"
                        htmlFor="tunnel-probe-enabled"
                      >
                        {t("pages.settings.general.tunnelProbeEnabledLabel")}
                      </FieldLabel>
                      <HelpHint
                        text={t("pages.settings.general.tunnelProbeHelp")}
                      />
                    </div>
                    <FieldHint
                      description={t(
                        "pages.settings.general.tunnelProbeEnabledHint"
                      )}
                    />
                  </FieldContent>
                </Field>
              )}
            </form.Field>

            <form.Field name={names.requireRegistryConfirmation}>
              {(field) => (
                <Field width="short">
                  <FieldLabel htmlFor="tunnel-probe-mode">
                    {t("pages.settings.general.probeMode")}
                  </FieldLabel>
                  <FieldContent>
                    <Select
                      items={selectionModes}
                      value={field.state.value ? "confirmed" : "all"}
                      onValueChange={(value) =>
                        field.handleChange(value !== "all")
                      }
                    >
                      <SelectTrigger id="tunnel-probe-mode">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          {selectionModes.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <FieldHint
                      description={t(
                        field.state.value
                          ? "pages.settings.general.probeConfirmedHint"
                          : "pages.settings.general.probeAllHint"
                      )}
                      error={null}
                    />
                  </FieldContent>
                </Field>
              )}
            </form.Field>
            <form.Field name={names.tunnelProbeOutbound}>
              {(field) => {
                const error = getFirstFieldError(field.state.meta.errors)

                return (
                  <Field width="short" invalid={Boolean(error)}>
                    <FieldLabel>
                      {t("pages.settings.general.tunnelProbeOutboundLabel")}
                    </FieldLabel>
                    <FieldContent>
                      {/* Выбор, а не ввод технического тега: у туннелей есть
                            псевдонимы, и человек знает их по ним. Показываются
                            только исходящие с интерфейсом — нога пробы
                            привязывается к устройству, и исходящее с одной
                            лишь меткой её не понесёт. */}
                      <OutboundSelect
                        allowEmpty
                        ariaInvalid={Boolean(error)}
                        emptyLabel={t(
                          "pages.settings.general.tunnelProbeOutboundAuto"
                        )}
                        onValueChange={(value) => field.handleChange(value)}
                        outbounds={tunnelProbeOutbounds}
                        value={field.state.value}
                      />
                      <FieldHint
                        description={t(
                          "pages.settings.general.tunnelProbeOutboundHint"
                        )}
                        error={error ?? null}
                      />
                    </FieldContent>
                  </Field>
                )
              }}
            </form.Field>

            <form.Field name={names.tunnelProbeList}>
              {(field) => {
                const error = getFirstFieldError(field.state.meta.errors)

                return (
                  <Field width="short" invalid={Boolean(error)}>
                    <FieldLabel htmlFor="tunnel-probe-list">
                      {t("pages.settings.general.tunnelProbeListLabel")}
                    </FieldLabel>
                    <FieldContent>
                      {/* Выбор, а не ввод технического ключа: у списков есть
                            псевдонимы, и человек знает их по ним. Пустое
                            значение означает «завести новый», и это обычный
                            случай, поэтому оно первое. */}
                      <Select
                        items={tunnelProbeListItems}
                        onValueChange={(value) =>
                          field.handleChange(
                            !value || value === TUNNEL_PROBE_LIST_AUTO
                              ? ""
                              : value
                          )
                        }
                        value={field.state.value || TUNNEL_PROBE_LIST_AUTO}
                      >
                        <SelectTrigger aria-invalid={Boolean(error)}>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            {tunnelProbeListItems.map((item) => (
                              <SelectItem key={item.value} value={item.value}>
                                {item.label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                      <FieldHint
                        description={t(
                          "pages.settings.general.tunnelProbeListHint"
                        )}
                        error={error ?? null}
                      />
                    </FieldContent>
                  </Field>
                )
              }}
            </form.Field>
            <form.Field name="ipEnabled">
              {(field) => (
                <Field width="short">
                  <FieldContent>
                    <label className="flex items-center gap-3">
                      <Checkbox
                        aria-label={t("pages.settings.general.probeIp")}
                        checked={field.state.value}
                        onCheckedChange={(v) => field.handleChange(v === true)}
                      />
                      {t("pages.settings.general.probeIp")}
                    </label>
                    {field.state.value && (
                      <form.Field name="observeOnly">
                        {(mode) => (
                          <>
                            <label className="flex items-center gap-3">
                              <Checkbox
                                aria-label={t(
                                  "pages.settings.general.probeObserve"
                                )}
                                checked={mode.state.value}
                                onCheckedChange={(v) =>
                                  mode.handleChange(v === true)
                                }
                              />
                              {t("pages.settings.general.probeObserve")}
                            </label>
                            <FieldHint
                              description={t(
                                mode.state.value
                                  ? "pages.settings.general.probeObserveHint"
                                  : "pages.settings.general.probeStrictHint"
                              )}
                            />
                          </>
                        )}
                      </form.Field>
                    )}
                  </FieldContent>
                </Field>
              )}
            </form.Field>
            <Field width="short">
              <FieldLabel>
                {t("pages.settings.general.tunnelProbeLastPass")}
              </FieldLabel>
              <FieldContent>
                <TunnelProbeLastPass />
              </FieldContent>
            </Field>
            <TunnelProbeHosts />
          </>
        )}
      </FieldGroup>
      <form.Subscribe selector={(state) => state.isDefaultValue}>
        {(clean) =>
          !clean && (
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                variant="outline"
                onClick={() => form.reset(draftOf(loadedConfig))}
              >
                {t("common.cancel")}
              </Button>
              <Button type="button" onClick={() => void form.handleSubmit()}>
                {t("pages.settings.actions.save")}
              </Button>
            </div>
          )
        }
      </form.Subscribe>
    </fieldset>
  )
}
