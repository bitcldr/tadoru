"use client"

import { type RefCallback, useCallback } from "react"

// A ref callback that sets the height of an element through the DOM. The
// content security policy of the server refuses a style attribute in the
// HTML, but a script may still set a style through the DOM (ADR-017). So a
// size that only the browser knows, such as a spacer row of a virtual table,
// goes through this hook and never through a style prop. A new height gives a
// new callback, and React calls it again with the element.
export function useDomHeight(height: number): RefCallback<HTMLElement> {
  return useCallback(
    (element: HTMLElement | null) => {
      if (element !== null) {
        element.style.height = `${height}px`
      }
    },
    [height],
  )
}
