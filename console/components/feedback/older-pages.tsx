import { useEffect, useRef } from "react"

import { StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import type { Loaded } from "@/lib/older-pages"

// The footer of a paged list (ADR-034): the problem of a failed older page,
// the button that loads the page below, and the line at the end of the list.
// When the button goes at the end of the list, the focus moves to that line,
// so a keyboard user does not lose it.
export function OlderFooter({
  list,
  loading,
  onMore,
  words,
}: {
  list: Loaded<unknown>
  loading: boolean
  onMore: () => void
  words: { more: string; end: string }
}) {
  const endLine = useRef<HTMLParagraphElement | null>(null)
  const asked = useRef(false)
  useEffect(() => {
    if (!list.oldest || !asked.current) return
    asked.current = false
    endLine.current?.focus()
  }, [list.oldest])
  return (
    <>
      <StaleProblem problem={list.problem} />
      {list.more ? (
        <div>
          {/* aria-disabled, not disabled: a disabled button drops the focus
              of a keyboard user while the page loads. */}
          <Button
            variant="outline"
            className="aria-disabled:opacity-50"
            aria-disabled={loading}
            onClick={() => {
              if (loading) return
              asked.current = true
              onMore()
            }}
          >
            {words.more}
          </Button>
        </div>
      ) : null}
      {list.oldest ? (
        <p ref={endLine} tabIndex={-1} className="text-muted-foreground text-sm">
          {words.end}
        </p>
      ) : null}
    </>
  )
}
