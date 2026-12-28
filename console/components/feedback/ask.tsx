import { useEffect, useRef } from "react"
import { useTranslation } from "react-i18next"

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"

type AskProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  // The question names what the action removes: "Flush 4 120 entries from the cache?"
  question: string
  description?: string
  // The button says what it does: "Flush cache".
  action: string
  onConfirm: () => void
  // A choice that goes with the action, such as a checkbox, between the question and the buttons.
  children?: React.ReactNode
  // Where the focus goes when the question closes. The button that opened it by default.
  finalFocus?: () => HTMLElement | boolean | null
  // The question stays open after the action, and the page closes it after the answer, such as a
  // remove whose answer decides where the focus goes. While `busy`, its buttons are off, and
  // nothing closes it.
  stays?: boolean
  busy?: boolean
  // False while the action waits for something, such as a read that names what it removes. Cancel
  // still works.
  ready?: boolean
  // For a question that stays and changes its words after its action, such as a refusal that it
  // shows in place: the description is a status part, so a screen reader reads each new text, and
  // the focus goes back to Cancel when the action ends with the question still open, so a key press
  // does not run the action of the new text. Off by default, so no other question changes.
  live?: boolean
}

// The question before a destructive action. It opens with the focus on Cancel, so a
// key press by mistake does not run the action.
export function Ask({
  open,
  onOpenChange,
  question,
  description,
  action,
  onConfirm,
  children,
  finalFocus,
  stays = false,
  busy = false,
  ready = true,
  live = false,
}: AskProps) {
  const { t } = useTranslation()
  const cancelRef = useRef<HTMLButtonElement>(null)
  // The question fades out after the close, and its button can take a second click then. So a
  // question that closes at its action runs it once for each open.
  const ran = useRef(false)
  useEffect(() => {
    if (open) ran.current = false
  }, [open])
  // A question that stays and changes its words after its action gives the focus to Cancel, because
  // the action turned its button off while it ran, and its new words can name another change.
  const acted = useRef(false)
  useEffect(() => {
    if (!live || !open || busy || !acted.current) return
    acted.current = false
    cancelRef.current?.focus()
  }, [live, open, busy, description])

  // onConfirm runs at once, in the same task as the close. The leave guard
  // relies on this: its "Cancel" waits for a microtask, so it cannot win over "Leave".
  function confirm() {
    if (!stays) {
      if (ran.current) return
      ran.current = true
      onOpenChange(false)
    } else acted.current = true
    onConfirm()
  }

  return (
    <AlertDialog
      open={open}
      onOpenChange={(next) => {
        if (next || !busy) onOpenChange(next)
      }}
    >
      <AlertDialogContent initialFocus={cancelRef} finalFocus={finalFocus}>
        <AlertDialogHeader>
          <AlertDialogTitle className="font-semibold wrap-anywhere">{question}</AlertDialogTitle>
          {live ? (
            <AlertDialogDescription>
              <span role="status">{description}</span>
            </AlertDialogDescription>
          ) : description ? (
            <AlertDialogDescription>{description}</AlertDialogDescription>
          ) : null}
        </AlertDialogHeader>
        {children}
        <AlertDialogFooter>
          <AlertDialogCancel ref={cancelRef} disabled={busy}>
            {t("feedback.cancel")}
          </AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            onClick={confirm}
            disabled={busy || !ready}
            aria-busy={busy || undefined}
          >
            {action}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
