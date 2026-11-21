import { useRef, useState } from "react"

import { type FocusTarget, MENU, UNDO } from "@/hooks/use-focus-target"
import { draftOf, type ListsState } from "@/lib/drafts/lists-draft"
import { nextShown, type Shown } from "@/lib/form-close"

// An entry of a list of the draft: the name of its list and its key.
export type EntryPlace = { list: string; key: string }

type Options<O extends EntryPlace, D extends string> = {
  state: ListsState
  focus: FocusTarget
  // The drawers of the page, such as the form of a device and the form of a
  // group, and the drawer that shows an open form.
  drawers: readonly D[]
  drawerOf: (open: O) => D
  // A key of a form that names no entry of the draft, such as "new".
  unlisted?: (key: string) => boolean
}

const isNew = (key: string) => key === "new"

// The form of an entry and the question before a removal, as the list pages
// keep them (UI-2). `open` is the form that shows, and `editing` the entry of
// the draft that it edits. An entry that goes away, such as by a pick of its
// list, closes its form. Each drawer keeps its last form while it slides out
// (nextShown), so its title does not change. `ask` opens the question and
// names the row whose control takes the focus after it: its "Undo" after a
// removal, else its menu button (askedFocus).
export function useEntryDialog<O extends EntryPlace, D extends string, Q extends EntryPlace = EntryPlace>(
  options: Options<O, D>,
) {
  const { state, focus, drawers, drawerOf, unlisted = isNew } = options
  const [dialog, setDialog] = useState<O | null>(null)
  const listed = dialog !== null && !unlisted(dialog.key)
  const editing = listed ? (draftOf(state, dialog.list).list.find((item) => item.key === dialog.key) ?? null) : null
  if (listed && editing === null) setDialog(null)
  const open = dialog !== null && (!listed || editing !== null) ? dialog : null

  const [shown, setShown] = useState<Partial<Record<D, Shown<O>>>>({})
  let next = shown
  for (const drawer of drawers) {
    const before = shown[drawer] ?? null
    const after = nextShown(before, open !== null && drawerOf(open) === drawer ? open : null)
    if (after !== before) next = { ...next, [drawer]: after }
  }
  if (next !== shown) setShown(next)

  const [removing, setRemoving] = useState<Q | null>(null)
  const asked = useRef<string | null>(null)
  return {
    open,
    editing,
    openForm: (form: O) => setDialog(form),
    closeForm: () => setDialog(null),
    // The form that the drawer shows, also while it slides out.
    shownIn: (drawer: D): Shown<O> => shown[drawer] ?? null,
    removing,
    // `row` is the key of the row whose control takes the focus after the
    // question, the entry of the question by default.
    ask: (question: Q, row = question.key) => {
      asked.current = row
      setRemoving(question)
    },
    closeQuestion: () => setRemoving(null),
    // Names the row of a dialog that opens on its own, such as the dialog of
    // a group that devices are in.
    returnTo: (row: string) => {
      asked.current = row
    },
    // The finalFocus of the question: the "Undo" or the menu button of its
    // row, once.
    askedFocus: (): HTMLElement | true => {
      const key = asked.current
      asked.current = null
      return key === null ? true : (focus.control(key, [UNDO, MENU]) ?? true)
    },
  }
}
