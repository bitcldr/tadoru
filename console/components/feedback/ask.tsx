import { useRef } from "react"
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
}: AskProps) {
  const { t } = useTranslation()
  const cancelRef = useRef<HTMLButtonElement>(null)

  // onConfirm runs at once, in the same task as the close. The leave guard
  // relies on this: its "Cancel" waits for a microtask, so it cannot win over "Leave".
  function confirm() {
    if (!stays) onOpenChange(false)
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
          <AlertDialogTitle className="font-semibold">{question}</AlertDialogTitle>
          {description ? <AlertDialogDescription>{description}</AlertDialogDescription> : null}
        </AlertDialogHeader>
        {children}
        <AlertDialogFooter>
          <AlertDialogCancel ref={cancelRef} disabled={busy}>
            {t("feedback.cancel")}
          </AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={confirm} disabled={busy} aria-busy={busy || undefined}>
            {action}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
