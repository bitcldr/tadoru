import { type RefCallback, useCallback, useLayoutEffect, useMemo, useRef, useState } from "react"

// The marks of the controls of a row, as EntryMenu and the "Undo" of a
// removed row set them. A selector here never holds the key of a row.
export const MENU = '[data-focus="menu"]'
export const UNDO = '[data-focus="undo"]'

// Where the focus goes after a render: the row of `key`, or its first
// control of `controls`, in that order. With no controls, the row itself
// takes the focus. `at` is the place of the page that draws the row, such as
// a tab and a page of a table, and the place of the call by default. While
// the page stays at the place of the call, the target waits. At its place,
// the row or its control takes the focus, and a row with no such control, or
// no row, gives the focus to `orElse`. A move to a third place ends the
// target with no focus.
export type Aim = {
  key: string
  controls?: readonly string[]
  at?: string
  orElse?: () => HTMLElement | null
  preventScroll?: boolean
}

export type FocusTarget = {
  // The ref of the element of the row of the key.
  rowRef: (key: string) => RefCallback<HTMLElement>
  // The first control of `controls` in the row of the key that shows now, or
  // the row itself with no controls, or null.
  control: (key: string, controls?: readonly string[]) => HTMLElement | null
  // Moves the focus to the target after the next render (Aim).
  focusLater: (aim: Aim) => void
}

// The focus of the rows of a list page (UI-9). Each row gives its element
// through `rowRef`, so the page finds a row by its key in a map and never by
// a selector of the whole document. A target of `focusLater` moves the focus
// in a layout effect after the render of the page that draws its row, with
// no wait of frames. `place` is where the page is now, such as the address
// of its tab and its page, and the page renders again as it moves. A newer
// target ends the one before it, so a row that comes late never takes the
// focus of an old target. A row that a child draws in a render of its own,
// such as a row of a virtual list, is the child's to focus (control).
export function useFocusTarget(place = ""): FocusTarget {
  const rows = useRef(new Map<string, HTMLElement>())
  // `from` is the place of the call.
  const [aim, setAim] = useState<(Aim & { at: string; from: string; seq: number }) | null>(null)
  // The seq of the last target that ended.
  const ended = useRef(0)

  useLayoutEffect(() => {
    if (aim === null || ended.current === aim.seq) return
    if (aim.at !== place && aim.from === place) return
    ended.current = aim.seq
    if (aim.at !== place) return
    const row = rows.current.get(aim.key) ?? null
    const found = row === null ? null : first(row, aim.controls)
    ;(found ?? aim.orElse?.())?.focus({ preventScroll: aim.preventScroll })
  })

  // rowRef and control stay the same from render to render, and focusLater
  // changes only with the place, so an effect can name them in its deps.
  const rowRef = useCallback(
    (key: string): RefCallback<HTMLElement> =>
      (element) => {
        if (element === null) return
        rows.current.set(key, element)
        return () => {
          if (rows.current.get(key) === element) rows.current.delete(key)
        }
      },
    [],
  )
  const control = useCallback((key: string, controls?: readonly string[]) => {
    const row = rows.current.get(key)
    return row === undefined ? null : first(row, controls)
  }, [])
  const focusLater = useCallback(
    (next: Aim) => setAim((old) => ({ ...next, at: next.at ?? place, from: place, seq: (old?.seq ?? 0) + 1 })),
    [place],
  )
  return useMemo(() => ({ rowRef, control, focusLater }), [rowRef, control, focusLater])
}

function first(row: HTMLElement, controls: readonly string[] = []): HTMLElement | null {
  if (controls.length === 0) return row
  for (const selector of controls) {
    const found = row.querySelector<HTMLElement>(selector)
    if (found !== null) return found
  }
  return null
}
