import { type RefObject, useState } from "react"

import { type CodeState, useCode } from "@/features/accounts/use-code"
import { useFieldFocus } from "@/features/accounts/use-field-focus"
import { usePageHide } from "@/hooks/use-page-hide"
import type { Result } from "@/lib/api/client"
import { codeRefusal, isRecoveryCode } from "@/lib/api/code"
import type { Problem } from "@/lib/api/problem"
import { type ProofPart, proofOf, refusesProof } from "@/lib/api/proof"
import { readOwnRights } from "@/lib/api/session"
import * as session from "@/lib/session/store"

export type OwnProofState = {
  password: string
  setPassword: (value: string) => void
  // The words of the server for a refusal of the password, under the field.
  error: string | null
  inputRef: RefObject<HTMLInputElement | null>
  code: CodeState
  // What the user typed in the fields, as one text, so the form knows whether a close loses it.
  typed: string
  clear: () => void
  // Runs one send with the proof as the part of the body that holds it. No password and no code stay in
  // the form after the answer, also where the send throws. The one exception is a refusal of the code:
  // the password was right, so it stays for the next code.
  sendWith: <Answer extends Result<unknown> | null>(send: (proof: ProofPart) => Promise<Answer>) => Promise<Answer>
  // Takes a refusal of the password or of the code: its words show under the field, and the focus moves
  // there. False for every other problem, which the form shows at its top.
  takes: (problem: Problem) => boolean
}

// The state of the fields of OwnProof: the password of the user and the code of the second factor, which
// a change needs again. It lives in the form alone, and goes to no storage, no address and no log. It goes
// when the user leaves the page. No
// form builds a proof of its own, so none leaves out the code.
// `first` is a refusal that came before the form opened: the form opens with its words under the field.
// `phoneOnly` is true for a change that takes no recovery code.
export function useOwnProof(first: Problem | null = null, phoneOnly = false): OwnProofState {
  const [password, setPassword] = useState("")
  const [error, setError] = useState<string | null>(first?.title ?? null)
  const { inputRef, focus } = useFieldFocus()
  const code = useCode(phoneOnly)

  function clear() {
    setPassword("")
    setError(null)
    code.clear()
  }
  usePageHide(clear)

  return {
    password,
    setPassword,
    error,
    inputRef,
    code,
    typed: password + code.value,
    clear,
    sendWith: async (send) => {
      setError(null)
      code.clearError()
      const user = session.get()?.identity.id
      let keeps = false
      try {
        const answer = await send(proofOf(password, code.plain))
        keeps = answer !== null && !answer.ok && codeRefusal(answer.problem) !== null
        return answer
      } finally {
        if (!keeps) clear()
        // The server can have used up a recovery code, so the count of the session is old.
        if (!keeps && isRecoveryCode(code.plain) && session.get()?.identity.id === user) void readOwnRights()
      }
    },
    takes: (problem) => {
      if (code.takes(problem)) return true
      if (!refusesProof(problem)) return false
      setError(problem.title)
      focus()
      return true
    },
  }
}
