import { type RefObject, useRef, useState } from "react"

import { changedLists } from "@/features/accounts/reads"
import type { Result } from "@/lib/api/client"
import type { Problem } from "@/lib/api/problem"

// What the question does after a refusal that changed nothing. "close" is for a refusal that has its toast.
// "stay" shows it in the question as `problem`. "leave" closes the question for another dialog, which the
// caller opened and which takes the focus.
export type AfterRefusal = "close" | "stay" | "leave"

// The state of a question before a change that can take its row away. It stays open until the answer, because the answer decides
// where the focus goes: to the tab of the page where the lists read again, because the row or its button
// is then gone or off, and else to `opener`, or to the button that opened the question.
export function useQuestion<Asked>({
  send,
  tab,
  opener = () => true,
  refused,
}: {
  // The change, with its toast.
  send: (asked: Asked) => Promise<Result<unknown>>
  tab: RefObject<HTMLElement | null>
  opener?: (asked: Asked) => HTMLElement | true
  // Without it, each refusal closes the question.
  refused?: (problem: Problem, asked: Asked) => AfterRefusal
}) {
  const [asked, setAsked] = useState<Asked | null>(null)
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const focus = useRef<"opener" | "tab" | "none">("opener")

  const run = async () => {
    if (asked === null) return
    setBusy(true)
    setProblem(null)
    const answer = await send(asked)
    setBusy(false)
    focus.current = changedLists(answer) ? "tab" : "opener"
    if (!answer.ok && !changedLists(answer)) {
      const next = refused?.(answer.problem, asked) ?? "close"
      if (next === "stay") {
        setProblem(answer.problem)
        return
      }
      if (next === "leave") focus.current = "none"
    }
    setOpen(false)
  }

  return {
    // The words stay after the question closes, so they do not go blank during the close animation.
    asked,
    ask: (next: Asked) => {
      focus.current = "opener"
      setProblem(null)
      setAsked(next)
      setOpen(true)
    },
    busy,
    // The refusal that the open question shows.
    problem,
    question: {
      open,
      onOpenChange: setOpen,
      stays: true,
      busy,
      // A question that can stay after a refusal gives the focus back to Cancel then.
      live: refused !== undefined,
      finalFocus: () => {
        if (focus.current === "none") return false
        return focus.current === "tab" ? tab.current : asked === null || opener(asked)
      },
      onConfirm: () => void run(),
    },
  }
}
