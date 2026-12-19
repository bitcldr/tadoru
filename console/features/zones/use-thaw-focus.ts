import { useCallback, useEffect, useRef } from "react"

import { useFocusTarget } from "@/hooks/use-focus-target"
import type { TransfersEdit } from "@/features/zones/transfers/transfers"

// The keys of the two controls of a panel among its focus targets.
const EDIT = "edit"
const THAW = "thaw"

// The focus of a panel of the settings of a zone. A read that freezes the
// zone, such as the read after a 409 zone-frozen, takes "Edit" away. The
// focus that it held then goes to the line "Thaw the zone first." that
// takes its place, whether the read comes before or after the drawer has
// slid out. `editButton` goes on "Edit", and `thaw` on the line, as refs of
// useFocusTarget. `finalFocus` is where the focus goes as the drawer closes:
// "Edit", or the line where a read took "Edit" away before the close.
// `focusThaw` is for the end of the slide.
//
// The page has several such panels, and one read takes each of their buttons
// away in the same commit. So a panel moves the focus only where its own "Edit" held it.
// Each focusin of the page tells whether that "Edit" holds the
// focus. The removal of a button fires no focusin, so the mark of the panel
// whose "Edit" held the focus stays true while the read takes it away.
export function useThawFocus(edit: TransfersEdit) {
  const { rowRef, control } = useFocusTarget()
  const editFocused = useRef(false)
  const editShown = useRef(edit === "edit")
  const focusThaw = useCallback(() => {
    const active = document.activeElement
    if (active === null || active === document.body) control(THAW)?.focus()
  }, [control])
  useEffect(() => {
    const track = (event: FocusEvent) => {
      const button = control(EDIT)
      editFocused.current = button !== null && event.target === button
    }
    document.addEventListener("focusin", track)
    return () => document.removeEventListener("focusin", track)
  }, [control])
  useEffect(() => {
    if (editShown.current && edit === "thawFirst" && editFocused.current) focusThaw()
    editShown.current = edit === "edit"
  }, [edit, focusThaw])
  const finalFocus = () => control(EDIT) ?? control(THAW) ?? true
  return { thaw: rowRef(THAW), editButton: rowRef(EDIT), focusThaw, finalFocus }
}
