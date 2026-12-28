import { type RefObject, useEffect, useRef, useState } from "react"

import type { Problem } from "@/lib/api/problem"
import { refusesProof } from "@/lib/api/proof"

export type OwnPasswordState = {
  value: string
  setValue: (value: string) => void
  // The words of the server for a refusal of the password, under the field.
  error: string | null
  inputRef: RefObject<HTMLInputElement | null>
  clear: () => void
  // Runs one send with the password. The field is empty after each answer, also where the send
  // throws, so no password stays in the form.
  sendWith: <Answer>(send: (password: string) => Promise<Answer>) => Promise<Answer>
  // Takes a refusal of the password: its words show under the field, and the focus moves there.
  // False for every other problem, which the form shows at its top.
  takes: (problem: Problem) => boolean
}

// The state of the field "Your password", the password of the user that a change needs again. It
// lives in the form alone, and goes to no storage, no address and no log.
// `first` is a refusal that came before the form opened: the form opens with its words under the field.
export function useOwnPassword(first: Problem | null = null): OwnPasswordState {
  const [value, setValue] = useState("")
  const [error, setError] = useState<string | null>(first?.title ?? null)
  // The field is enabled again only after the answer, and can come with the refusal itself, so an
  // effect moves the focus. The words of the refusal are a new line under the input, and a focus
  // alone does not scroll to them, so the whole field comes into view.
  const inputRef = useRef<HTMLInputElement>(null)
  const [refusals, setRefusals] = useState(0)
  useEffect(() => {
    if (refusals === 0) return
    inputRef.current?.focus()
    inputRef.current?.closest('[data-slot="field"]')?.scrollIntoView({ block: "nearest" })
  }, [refusals])

  function clear() {
    setValue("")
    setError(null)
  }

  return {
    value,
    setValue,
    error,
    inputRef,
    clear,
    sendWith: async (send) => {
      setError(null)
      try {
        return await send(value)
      } finally {
        setValue("")
      }
    },
    takes: (problem) => {
      if (!refusesProof(problem)) return false
      setError(problem.title)
      setRefusals((count) => count + 1)
      return true
    },
  }
}
