// The shortcut of the search box: Cmd+K on an Apple computer, and Ctrl+K on
// any other (decision 253 of the maintainer). The design is in
// docs/01-foundation/09-search.md, under "The button and the shortcut".

// The parts of a KeyboardEvent that the rule reads, so a test passes a plain
// object.
export type KeyPress = {
  key: string
  // The key on the keyboard, whatever its layout gives: "KeyK" for K.
  code: string
  metaKey: boolean
  ctrlKey: boolean
  altKey: boolean
  shiftKey: boolean
  defaultPrevented: boolean
  isComposing: boolean
  // The key is held down, and the browser repeats the press.
  repeat: boolean
}

// The parts of components/ui that are modal: a dialog, a question, a
// drawer, and the sheet of the sidebar on a phone. While one is open, the
// shortcut does not open the box over it.
export const MODAL_PARTS =
  '[data-slot="dialog-content"], [data-slot="alert-dialog-content"], [data-slot="drawer-content"], [data-slot="sheet-content"]'

// True for a Mac, an iPhone and an iPad, from navigator.platform. An iPad
// gives "MacIntel".
export function isApple(platform: string): boolean {
  return /^(Mac|iPhone|iPad|iPod)/i.test(platform)
}

// True when the press opens or closes the search box. On an Apple computer,
// Ctrl+K stays with the text field, which removes the text to the end of the
// line with it. A press that a field handled already, a press with Shift or
// Alt, a repeat, and a press inside the composition of an input method do
// not count. A layout with no Latin letters, such as a Russian one, gives
// another key, so the key K of the keyboard counts there. `modal` is true
// while another modal part is open and the box is not (MODAL_PARTS).
export function opensSearch(press: KeyPress, apple: boolean, modal = false): boolean {
  if (modal || press.defaultPrevented || press.isComposing || press.repeat) return false
  if (press.altKey || press.shiftKey) return false
  const latin = /^[a-z]$/i.test(press.key)
  if (latin ? press.key.toLowerCase() !== "k" : press.code !== "KeyK") return false
  return apple ? press.metaKey && !press.ctrlKey : press.ctrlKey && !press.metaKey
}

// The key of common.json for the keys of the shortcut on the button, and
// the value of aria-keyshortcuts.
export function shortcutOf(apple: boolean): { words: string; aria: string } {
  return apple ? { words: "searchBox.keysMac", aria: "Meta+K" } : { words: "searchBox.keys", aria: "Control+K" }
}
