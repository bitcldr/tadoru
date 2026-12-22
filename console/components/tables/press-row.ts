import type { MouseEvent } from "react"

// The class of a row that opens with a click.
export const OPEN_ROW_CLASS = "hover:bg-muted/50 cursor-pointer"

// A click on a row presses the control of the row that opens it, `data-open-row`, such as OpenRow. So
// the form gives the focus back to that control, and the keyboard and a screen reader have one way in.
// A click on another control of the row, or the end of a selection of text, opens nothing.
export function pressRow(event: MouseEvent<HTMLElement>) {
  const row = event.currentTarget
  const target = event.target as HTMLElement
  // A menu or a popup of the row draws outside it, and its clicks still come up through React.
  if (!row.contains(target) || target.closest("button, a, input, label")) return
  if (window.getSelection()?.type === "Range") return
  const control = row.querySelector<HTMLElement>("[data-open-row]")
  control?.focus()
  control?.click()
}
