import { useCallback, useEffect, useRef } from "react"

import { MARK_MILLISECONDS } from "@/lib/found-mark"

// The element that shows the mark, and the timer that takes it away.
type Mark = { element: HTMLElement; timer: number }

// A function that marks an element for MARK_MILLISECONDS: a setting that the
// search box opens, or a panel that a link opens. The mark is the attribute
// data-found, which app/globals.css draws, so a render of the page does not
// take it away. A second mark takes the old one away, also on the same
// element, and reads the layout once, so the fade starts again. An unmount
// takes the mark away.
export function useFoundMark(): (element: HTMLElement) => void {
  const mark = useRef<Mark | null>(null)
  useEffect(
    () => () => {
      const old = mark.current
      if (old === null) return
      window.clearTimeout(old.timer)
      delete old.element.dataset.found
      mark.current = null
    },
    [],
  )
  return useCallback((element: HTMLElement) => {
    const old = mark.current
    if (old !== null) {
      window.clearTimeout(old.timer)
      delete old.element.dataset.found
      void element.offsetWidth
    }
    element.dataset.found = ""
    const timer = window.setTimeout(() => {
      delete element.dataset.found
      mark.current = null
    }, MARK_MILLISECONDS)
    mark.current = { element, timer }
  }, [])
}
