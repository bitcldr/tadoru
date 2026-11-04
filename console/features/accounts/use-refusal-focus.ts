import { useEffect, useId, useState } from "react"

// The id of the lines of a refusal at the top of a form, and a call that
// moves the focus to them after each refusal. A keyboard user and a screen
// reader then land on the words of the server, as in "Add zone".
export function useRefusalFocus(): { problemId: string; refused: () => void } {
  const problemId = useId()
  const [refusals, setRefusals] = useState(0)
  useEffect(() => {
    if (refusals === 0) return
    document.getElementById(problemId)?.focus()
  }, [refusals, problemId])
  return { problemId, refused: () => setRefusals((count) => count + 1) }
}
