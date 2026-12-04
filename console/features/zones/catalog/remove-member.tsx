import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import type { Problem } from "@/lib/api/problem"
import type { LeaveStep } from "@/features/zones/catalog/catalog"

type RemoveMemberProps = {
  // The member that the question asks about, with no final dot, or null
  // while the question is closed.
  member: { zone: string; name: string } | null
  catalogName: string
  sending: boolean
  onClose: () => void
  // The send of the removal of `member`, which the panel made the target of
  // its save as the question opened.
  onSend: () => Promise<LeaveStep | null>
  // Where the focus goes as the question closes.
  finalFocus: () => HTMLElement | boolean | null
}

// What the question shows after a send that did not close it: the words of
// the server, and the line of a stale read or of an unknown outcome.
type Stay = { problem: Problem | null; line: "moved" | "unknown" | null }

// "Take example.com out of catalog.invalid?": a small question in the middle,
// with the button in the destructive style. It stays open while it sends, and
// after an answer that does not close it (leaveStep), so the user reads the
// answer and can send again. The same button then sends the same key.
export function RemoveMember({ member, catalogName, sending, onClose, onSend, finalFocus }: RemoveMemberProps) {
  const { t } = useTranslation()
  const cancelRef = useRef<HTMLButtonElement>(null)
  const [stay, setStay] = useState<Stay | null>(null)
  // The words stay with the member that they name. The last member keeps its
  // name in the question while it slides out.
  const [asked, setAsked] = useState(member)
  if (member !== null && member !== asked) {
    setAsked(member)
    setStay(null)
  }
  const name = (member ?? asked)?.name ?? ""

  async function send() {
    if (member === null) return
    const step = await onSend()
    if (step === null || step.kind === "aborted") return
    if (step.kind === "close") return onClose()
    setStay({ problem: step.problem, line: step.line })
  }

  return (
    <AlertDialog
      open={member !== null}
      onOpenChange={(open) => {
        // While it sends, the question holds every close.
        if (!open && !sending) onClose()
      }}
    >
      <AlertDialogContent initialFocus={cancelRef} finalFocus={finalFocus}>
        <AlertDialogHeader>
          <AlertDialogTitle className="font-semibold">
            {t("zones.catalog.leaveTitle", { name, catalog: catalogName })}
          </AlertDialogTitle>
          <AlertDialogDescription>{t("zones.catalog.leaveDescription", { name })}</AlertDialogDescription>
        </AlertDialogHeader>
        {stay !== null ? (
          <div className="flex flex-col gap-2 text-sm">
            {stay.line !== null ? (
              <p role="alert" className="text-ochre">
                {t(stay.line === "moved" ? "zones.catalog.leaveMoved" : "zones.catalog.leaveUnknown")}
              </p>
            ) : null}
            <ProblemLines problem={stay.problem} live={stay.line === null} />
          </div>
        ) : null}
        <AlertDialogFooter>
          <AlertDialogCancel ref={cancelRef} disabled={sending}>
            {t("feedback.cancel")}
          </AlertDialogCancel>
          <Button variant="destructive" disabled={sending} aria-busy={sending} onClick={() => void send()}>
            {sending ? t("settings.saving") : t("zones.catalog.leave")}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
