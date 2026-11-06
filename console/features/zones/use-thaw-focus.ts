import { useEffect, useRef } from "react"

import type { TransfersEdit } from "@/features/zones/transfers"

// The focus of a panel of the settings of a zone. A read that freezes the
// zone, such as the read after a 409 zone-frozen, takes "Edit" away. The
// focus that it held then goes to the line "Thaw the zone first." that
// takes its place, whether the read comes before or after the drawer has
// slid out. `editButton` goes on "Edit". `finalFocus` is where the focus
// goes as the drawer closes: "Edit", or the line where a read took "Edit"
// away before the close. `focusThaw` is for the end of the slide.
//
// The page has two such panels, and one read takes both buttons away in the
// same commit. So a panel moves the focus only where its own "Edit" held it
// (ZN-A-002). Each focusin of the page tells whether that "Edit" holds the
// focus. The removal of a button fires no focusin, so the mark of the panel
// whose "Edit" held the focus stays true while the read takes it away.
export function useThawFocus(edit: TransfersEdit) {
  const thaw = useRef<HTMLParagraphElement>(null)
  const editButton = useRef<HTMLButtonElement>(null)
  const editFocused = useRef(false)
  const editShown = useRef(edit === "edit")
  const focusThaw = () => {
    const active = document.activeElement
    if (active === null || active === document.body) thaw.current?.focus()
  }
  useEffect(() => {
    const track = (event: FocusEvent) => {
      editFocused.current = editButton.current !== null && event.target === editButton.current
    }
    document.addEventListener("focusin", track)
    return () => document.removeEventListener("focusin", track)
  }, [])
  useEffect(() => {
    if (editShown.current && edit === "thawFirst" && editFocused.current) focusThaw()
    editShown.current = edit === "edit"
  }, [edit])
  const finalFocus = () => editButton.current ?? thaw.current ?? true
  return { thaw, editButton, focusThaw, finalFocus }
}
