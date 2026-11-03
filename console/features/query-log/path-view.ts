// What shows of the path of an answer and the name form that it opens: one
// panel at a time, never one over the other.
//
// - "none": no row is open and no form is on screen.
// - "path": the path panel shows alone.
// - "form": the name form shows alone, and the path panel is hidden. The panel
//   stays in place, so it comes back as it was, with its scroll.
//
// `formShown` is true from the click on "Allow this name" or "Block this
// name" until the form has slid out, after a Cancel, Discard changes,
// Escape, a click outside, the close button, a swipe, the back gesture, or a
// saved name. The form wins over the row: where the row closes while the form
// is still on screen (a second Escape, or a second back gesture), the sheet
// slides out hidden, and does not show under the form.
export type PathView = "none" | "path" | "form"

export function pathView(rowOpen: boolean, formShown: boolean): PathView {
  if (formShown) return "form"
  return rowOpen ? "path" : "none"
}

// True where the path panel is hidden to make room for the form.
export function pathHidden(view: PathView): boolean {
  return view === "form"
}

// What the end of the slide-out of the form decides. `formOpen` is true where
// the form opened again meanwhile, and then it stays shown. The focus goes
// back to the button only where the path shows again: with the panel closing
// (`rowOpen` false), the sheet gives the focus to its own opener.
export function slidOutStep(rowOpen: boolean, formOpen: boolean): { formShown: boolean; focusBack: boolean } {
  return { formShown: formOpen, focusBack: !formOpen && rowOpen }
}
