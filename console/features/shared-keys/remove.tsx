import { RiCloseLine } from "@remixicon/react"
import { useMutation } from "@tanstack/react-query"
import { type RefObject, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { tsigKeyRemove } from "@/features/shared-keys/reads"
import { UseLines } from "@/features/shared-keys/uses"
import { removeNotice } from "@/features/shared-keys/view"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { KeyUse } from "@/lib/api/problem"
import type { TsigKey } from "@/lib/api/tsig-keys"
import { notify, warned } from "@/lib/feedback/toast"

// A key that the server kept, because settings use it, with those settings.
export type Kept = { name: string; uses: readonly KeyUse[] }

// "Remove key" of the menu of a row: the question, the DELETE, and what its answer gives. A toast
// says the outcome, and a key that settings use gets the box "Not removed" above the table. The
// question stays open while the DELETE runs. At its close, the focus goes back to the menu button
// of the row, to the box, or to `title`, the heading of the page, where the row is gone.
export function useRemoveKey(title: RefObject<HTMLHeadingElement | null>) {
  const { t } = useTranslation()
  const [asked, setAsked] = useState<TsigKey | null>(null)
  const [open, setOpen] = useState(false)
  const [kept, setKept] = useState<Kept | null>(null)
  const [waiting, setWaiting] = useState(false)
  // Where the focus goes as the question closes, from the answer.
  const focusTo = useRef<"menu" | "title" | "box">("menu")
  const { mutateAsync } = useMutation(tsigKeyRemove())
  const alive = useUnmountSignal()

  // One DELETE of the key and its outcome. "Remove again" of the toast sends it with no question,
  // because the user asked already.
  async function send(name: string) {
    setKept(null)
    setWaiting(true)
    const step = await mutateAsync(name)
    setWaiting(false)
    if (alive().aborted) return
    const gone = step.kind === "removed" || step.kind === "gone"
    focusTo.current = step.kind === "inUse" ? "box" : gone ? "title" : "menu"
    setOpen(false)
    if (step.kind === "inUse") {
      setKept({ name, uses: step.uses })
      return
    }
    if (step.kind === "uncertain") {
      warned(t("sharedKeys.removeUncertain", { name }), undefined, {
        label: t("sharedKeys.removeAgain"),
        onClick: () => void send(name),
      })
      return
    }
    const notice = removeNotice(step, name)
    if (notice) notify([notice], t)
    // The row is gone, so its menu button with it. "Remove again" of a toast has no question that
    // moves the focus at its close.
    if (gone) title.current?.focus()
  }

  const ask = (
    <Ask
      open={open}
      onOpenChange={setOpen}
      question={t("sharedKeys.removeQuestion", { name: asked?.name ?? "" })}
      description={t("sharedKeys.removeText")}
      action={t("sharedKeys.remove")}
      stays
      busy={waiting}
      // The box takes the focus itself as it shows, so the close leaves the focus there.
      finalFocus={() => (focusTo.current === "title" ? title.current : focusTo.current === "menu")}
      onConfirm={() => {
        if (asked) void send(asked.name)
      }}
    >
      {asked && asked.used_by.length > 0 ? (
        <div className="flex flex-col gap-1 text-sm">
          <p>{t("sharedKeys.removeUses")}</p>
          <UseLines uses={asked.used_by} className="flex list-disc flex-col gap-1 pl-5" />
        </div>
      ) : null}
    </Ask>
  )

  return {
    ask,
    kept,
    dropKept: () => setKept(null),
    actions: {
      waiting,
      onRemove: (key: TsigKey) => {
        focusTo.current = "menu"
        setAsked(key)
        setOpen(true)
      },
    },
  }
}

// The box "Not removed" above the table: the server kept the key, because these settings use it.
// Each use is one plain line. At its show, the box takes the focus, so a screen reader reads it.
export function NotRemovedBox({ kept, onClose }: { kept: Kept; onClose: () => void }) {
  const { t } = useTranslation()
  const box = useRef<HTMLElement>(null)
  useEffect(() => {
    box.current?.focus()
  }, [kept])
  return (
    <section
      ref={box}
      tabIndex={-1}
      aria-labelledby="shared-keys-kept"
      className="border-crimson/40 flex max-w-prose flex-col gap-2 rounded-lg border p-4 outline-none"
    >
      <div className="flex items-start justify-between gap-3">
        <h2 id="shared-keys-kept" className="text-crimson font-semibold">
          {t("sharedKeys.notRemoved")}
        </h2>
        <Button variant="ghost" size="icon-sm" aria-label={t("feedback.close")} onClick={onClose}>
          <RiCloseLine aria-hidden="true" />
        </Button>
      </div>
      <p>{t("sharedKeys.inUse", { name: kept.name })}</p>
      <UseLines uses={kept.uses} links className="flex list-disc flex-col gap-1 pl-5 text-sm" />
    </section>
  )
}
