import { type RefObject, useRef, useState } from "react"

import { changedLists } from "@/features/accounts/reads"
import type { Result } from "@/lib/api/client"

// The state of a question before a change that can take its row away. It stays open until the answer, because the answer decides
// where the focus goes: to the tab of the page where the lists read again, because the row or its button
// is then gone or off, and else to `opener`, or to the button that opened the question.
export function useQuestion<Asked>({
  send,
  tab,
  opener = () => true,
}: {
  // The change, with its toast.
  send: (asked: Asked) => Promise<Result<unknown>>
  tab: RefObject<HTMLElement | null>
  opener?: (asked: Asked) => HTMLElement | true
}) {
  const [asked, setAsked] = useState<Asked | null>(null)
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const toTab = useRef(false)

  const run = async () => {
    if (asked === null) return
    setBusy(true)
    const answer = await send(asked)
    toTab.current = changedLists(answer)
    setBusy(false)
    setOpen(false)
  }

  return {
    // The words stay after the question closes, so they do not go blank during the close animation.
    asked,
    ask: (next: Asked) => {
      toTab.current = false
      setAsked(next)
      setOpen(true)
    },
    busy,
    question: {
      open,
      onOpenChange: setOpen,
      stays: true,
      busy,
      finalFocus: () => (toTab.current ? tab.current : asked === null || opener(asked)),
      onConfirm: () => void run(),
    },
  }
}
