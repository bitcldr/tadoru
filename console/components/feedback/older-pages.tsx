import { useEffect, useMemo, useRef, useState } from "react"

import { StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Result } from "@/lib/api/client"
import type { Loaded, Older } from "@/lib/older-pages"

// The rules of one paged list, from lib/: the rows to show, the page below
// the rows loaded, the read of a page, and the rows after an older page. It
// keeps its identity across renders, as a constant of a module does.
export type Paging<Row, Page> = {
  loaded: (first: readonly Row[], older: Older<Row> | null) => Loaded<Row>
  next: (rows: readonly Row[]) => Page | null
  read: (page: Page, signal: AbortSignal) => Promise<Result<Row[]>>
  after: (first: readonly Row[], before: Loaded<Row>, result: Result<Row[]>) => Older<Row>
}

// The older pages of a list under its first page (ADR-034). `list` is what
// the table shows. `footer` goes under the table: the problem of a failed
// page, the button that loads the page below, and the line at the end of the
// list. Each list that the server gives in pages this way uses it.
export function useOlderPages<Row, Page>(
  first: readonly Row[] | null,
  paging: Paging<Row, Page>,
  words: { more: string; end: string },
): { list: Loaded<Row> | null; footer: React.ReactNode } {
  // The older pages belong to the first page that they were loaded under. A
  // new read of the first page starts the list again at the top, and an
  // older page that comes after it goes.
  const [older, setOlder] = useState<Older<Row> | null>(null)
  const [loading, setLoading] = useState(false)
  const list = useMemo(() => (first ? paging.loaded(first, older) : null), [first, older, paging])
  const alive = useUnmountSignal()

  // Adds the page below the smallest number loaded. Leaving the page stops
  // the read.
  const loadOlder = async () => {
    const page = list ? paging.next(list.rows) : null
    if (loading || first === null || list === null || page === null) return
    setLoading(true)
    const signal = alive()
    const result = await paging.read(page, signal)
    if (signal.aborted) return
    setOlder(paging.after(first, list, result))
    setLoading(false)
  }

  const footer =
    list === null ? null : <OlderFooter list={list} loading={loading} onMore={() => void loadOlder()} words={words} />
  return { list, footer }
}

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
