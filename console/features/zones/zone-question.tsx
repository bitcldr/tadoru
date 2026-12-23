import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { ProblemLines } from "@/components/feedback/states"
import type { Problem } from "@/lib/api/problem"
import type { LeaveStep } from "@/features/zones/catalog/catalog"

type ZoneQuestionProps = {
  open: boolean
  title: string
  description: string
  // The word of the button that sends, and the lines of a stale read and of an unknown outcome.
  action: string
  moved: string
  unknown: string
  sending: boolean
  onClose: () => void
  onSend: () => Promise<LeaveStep | null>
  // Where the focus goes as the question closes.
  finalFocus: () => HTMLElement | boolean | null
}

// What the question shows after a send that did not close it: the words of
// the server, and the line of a stale read or of an unknown outcome.
type Stay = { problem: Problem | null; line: "moved" | "unknown" | null }

// A small question in the middle about one change of a zone, with the button in the destructive
// style. It stays open while it sends, and after an answer that does not close it (leaveStep), so
// the user reads the answer and can send again. The same button then sends the same key. Each open
// starts with no answer.
export function ZoneQuestion({
  open,
  title,
  description,
  action,
  moved,
  unknown,
  sending,
  onClose,
  onSend,
  finalFocus,
}: ZoneQuestionProps) {
  const { t } = useTranslation()
  const [stay, setStay] = useState<Stay | null>(null)
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) setStay(null)
  }

  async function send() {
    const step = await onSend()
    if (step === null || step.kind === "aborted") return
    if (step.kind === "close") return onClose()
    setStay({ problem: step.problem, line: step.line })
  }

  return (
    <Ask
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose()
      }}
      question={title}
      description={description}
      action={sending ? t("settings.saving") : action}
      onConfirm={() => void send()}
      finalFocus={finalFocus}
      stays
      busy={sending}
    >
      {stay !== null ? (
        <div className="flex flex-col gap-2 text-sm">
          {stay.line !== null ? (
            <p role="alert" className="text-ochre">
              {stay.line === "moved" ? moved : unknown}
            </p>
          ) : null}
          <ProblemLines problem={stay.problem} live={stay.line === null} />
        </div>
      ) : null}
    </Ask>
  )
}
