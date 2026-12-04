import { Maximize2Icon } from "lucide-react"
import {
  type ReactNode,
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react"
import { useTranslation } from "react-i18next"
import { useLocation, useSearch } from "wouter"

import { PageHeader } from "@/components/shared/page-header"
import { UpsertCloseContext } from "@/components/shared/upsert-page-context"
import { Button } from "@/components/ui/button"
import { SectionCard } from "@/components/shared/section-card"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { useConfigMutationPending } from "@/api/mutations"
import { useIsMobile } from "@/hooks/use-mobile"
import { buildAdvancedEditorHref } from "@/lib/upsert-presentation"
import { cn } from "@/lib/utils"

export type UpsertPagePresentation = "page" | "dialog"

/** Two secondary actions share a row on phones; the submit action always has its own. */
export function UpsertFormActions({
  children,
  deleteAction,
  onCancel,
}: {
  children: ReactNode
  deleteAction?: ReactNode
  onCancel: () => void
}) {
  const { t } = useTranslation()
  return (
    <div
      data-upsert-actions
      className={cn(
        "grid gap-2 max-sm:*:h-auto max-sm:*:min-h-11 max-sm:*:w-full max-sm:*:min-w-0 max-sm:*:px-2 max-sm:*:py-2 max-sm:*:whitespace-normal sm:flex sm:justify-end sm:gap-3 max-sm:[&>button[type=submit]]:col-span-full",
        deleteAction ? "grid-cols-2" : "grid-cols-1"
      )}
    >
      {deleteAction}
      <Button onClick={onCancel} size="xl" type="button" variant="outline">
        {t("common.cancel")}
      </Button>
      {children}
    </div>
  )
}

export function UpsertPage({
  title,
  description,
  cardTitle,
  cardDescription,
  children,
  dirty = false,
  onClose,
  presentation = "page",
  showAdvancedEditor = true,
}: {
  title: string
  description: string
  cardTitle: string
  cardDescription: string
  children: ReactNode
  dirty?: boolean
  onClose?: () => void
  presentation?: UpsertPagePresentation
  showAdvancedEditor?: boolean
}) {
  const { t } = useTranslation()
  const [location, navigate] = useLocation()
  const search = useSearch()
  const isMobile = useIsMobile()
  const mutationPending = useConfigMutationPending()
  const [discardDialogOpen, setDiscardDialogOpen] = useState(false)

  const close = useCallback(() => {
    if (mutationPending) {
      return
    }

    if (dirty) {
      setDiscardDialogOpen(true)
      return
    }

    onClose?.()
  }, [dirty, mutationPending, onClose])
  const complete = useCallback(() => onClose?.(), [onClose])
  const closeContextValue = useMemo(
    () => ({ close, complete }),
    [close, complete]
  )

  useEffect(() => {
    if (!dirty) {
      return
    }

    const preventUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault()
    }

    window.addEventListener("beforeunload", preventUnload)
    return () => window.removeEventListener("beforeunload", preventUnload)
  }, [dirty])

  const discardDialog = (
    <Dialog onOpenChange={setDiscardDialogOpen} open={discardDialogOpen}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("common.unsavedChanges.title")}</DialogTitle>
          <DialogDescription>
            {t("common.unsavedChanges.description")}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button
            disabled={mutationPending}
            onClick={() => setDiscardDialogOpen(false)}
            type="button"
            variant="outline"
          >
            {t("common.unsavedChanges.continueEditing")}
          </Button>
          <Button
            disabled={mutationPending}
            onClick={() => {
              setDiscardDialogOpen(false)
              onClose?.()
            }}
            type="button"
            variant="destructive"
          >
            {t("common.unsavedChanges.discard")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )

  if (presentation === "dialog") {
    return (
      <UpsertCloseContext.Provider value={closeContextValue}>
        <Dialog
          onOpenChange={(open) => {
            if (!open) {
              close()
            }
          }}
          open
        >
          <DialogContent
            closeDisabled={mutationPending}
            className="grid max-h-[calc(100dvh-2rem)] grid-rows-[auto_minmax(0,1fr)] gap-0 overflow-hidden p-0 max-sm:top-auto max-sm:bottom-0 max-sm:left-0 max-sm:max-h-[calc(100dvh-0.75rem)] max-sm:max-w-none max-sm:translate-x-0 max-sm:translate-y-0 max-sm:rounded-b-none max-sm:border-x-0 max-sm:border-b-0 sm:max-w-4xl"
          >
            <DialogHeader className="border-b px-5 py-4 pr-14">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0 space-y-1">
                  <DialogTitle className="text-xl leading-7">
                    {cardTitle}
                  </DialogTitle>
                  <DialogDescription>{cardDescription}</DialogDescription>
                </div>
                {showAdvancedEditor ? (
                  <Button
                    aria-label={t("common.openAdvancedEditor")}
                    disabled={dirty || mutationPending}
                    onClick={() =>
                      navigate(buildAdvancedEditorHref(location, search), {
                        state: window.history.state,
                      })
                    }
                    size={isMobile ? "icon-sm" : "sm"}
                    title={
                      dirty || mutationPending
                        ? t("common.unsavedChanges.advancedEditorDisabled")
                        : t("common.openAdvancedEditor")
                    }
                    type="button"
                    variant="outline"
                  >
                    <Maximize2Icon />
                    {isMobile ? null : t("common.openAdvancedEditor")}
                  </Button>
                ) : null}
              </div>
            </DialogHeader>
            <div className="upsert-dialog-body min-h-0 overflow-y-auto px-5 pt-5">
              {children}
            </div>
          </DialogContent>
        </Dialog>
        {discardDialog}
      </UpsertCloseContext.Provider>
    )
  }

  return (
    <UpsertCloseContext.Provider value={closeContextValue}>
      <div className="space-y-5 md:space-y-6">
        <PageHeader description={description} title={title} />
        {/* Плоский раздел вместо карточки: расширенный редактор — обычная
            страница, и рамка вокруг всей формы была лишним прямоугольником
            (решение владельца — «плоский» UI без карточек). Внутри карточки
            повтор заголовка выглядел терпимо, на плоской странице те же
            строки дважды подряд — как ошибка, поэтому подзаголовок остаётся
            только когда он говорит что-то новое (например, имя записи). */}
        {cardTitle === title ? (
          children
        ) : (
          <SectionCard
            flat
            description={
              cardDescription === description ? undefined : cardDescription
            }
            title={cardTitle}
          >
            {children}
          </SectionCard>
        )}
      </div>
      {discardDialog}
    </UpsertCloseContext.Provider>
  )
}
