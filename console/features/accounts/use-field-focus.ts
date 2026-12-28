import { type RefObject, useEffect, useRef, useState } from "react"

// The ref of an input, and a call that moves the focus to it after a refusal. The input is enabled
// again only after the answer, and can come with the refusal itself, so an effect moves the focus. The
// words of the refusal are a new line under the input, and a focus alone does not scroll to them, so the
// whole field comes into view.
export function useFieldFocus(): { inputRef: RefObject<HTMLInputElement | null>; focus: () => void } {
  const inputRef = useRef<HTMLInputElement>(null)
  const [refusals, setRefusals] = useState(0)
  useEffect(() => {
    if (refusals === 0) return
    inputRef.current?.focus()
    inputRef.current?.closest('[data-slot="field"]')?.scrollIntoView({ block: "nearest" })
  }, [refusals])
  return { inputRef, focus: () => setRefusals((count) => count + 1) }
}
