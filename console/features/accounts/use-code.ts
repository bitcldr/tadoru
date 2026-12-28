import { type RefObject, useState } from "react"

import { useSession } from "@/contexts/session"
import { useFieldFocus } from "@/features/accounts/use-field-focus"
import { codePhrase, codeRefusal, phoneCodePhrase, plainCode } from "@/lib/api/code"
import type { Problem } from "@/lib/api/problem"
import type { Phrase } from "@/lib/phrase"

export type CodeState = {
  // Whether the form shows the field: the session says that the account has a second factor, or the
  // server asked for a code.
  asks: boolean
  // The i18next key of the help under the field.
  help: string
  value: string
  setValue: (value: string) => void
  // The code for the request, or empty.
  plain: string
  // The words of a refusal, under the field.
  error: Phrase | null
  inputRef: RefObject<HTMLInputElement | null>
  clear: () => void
  // Drops the words of the last refusal alone. A form does so at each send, because they say nothing of
  // the code that it sends now.
  clearError: () => void
  // Takes a refusal of the code: its words show under the field, and the focus moves there. The field
  // empties, but for a text that is no code, which the user can correct. False for every other problem.
  takes: (problem: Problem) => boolean
}

// The state of the field "Code", the code of the second factor beside a password of the user. It lives
// in the form alone, and goes to no storage, no address and no log. `phoneOnly` is true for a change that
// takes no recovery code.
export function useCode(phoneOnly = false): CodeState {
  const session = useSession()
  const [value, setValue] = useState("")
  const [error, setError] = useState<Phrase | null>(null)
  const [needed, setNeeded] = useState(false)
  const { inputRef, focus } = useFieldFocus()
  const on = session?.secondFactorSince !== undefined || session?.recoveryCodesLeft !== undefined
  // Once the factor goes off, an earlier question of the server for a code says nothing any more.
  const [wasOn, setWasOn] = useState(on)
  if (on !== wasOn) {
    setWasOn(on)
    if (!on) setNeeded(false)
  }
  const asks = needed || on
  return {
    asks,
    help: phoneOnly ? "factor.codeHelp" : "code.help",
    value,
    setValue,
    plain: asks ? plainCode(value) : "",
    error,
    inputRef,
    clear: () => {
      setValue("")
      setError(null)
    },
    clearError: () => setError(null),
    takes: (problem) => {
      const refusal = codeRefusal(problem)
      if (refusal === null) return false
      // The first question for the code is no error of the user.
      setError(refusal === "needed" && !asks ? null : (phoneOnly ? phoneCodePhrase : codePhrase)(refusal, problem))
      if (refusal !== "invalid") setValue("")
      setNeeded(true)
      focus()
      return true
    },
  }
}
