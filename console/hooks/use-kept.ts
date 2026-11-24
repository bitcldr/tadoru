import { useState } from "react"

import { nextShown, type Shown } from "@/lib/form-close"

// The last value that is not null. A drawer or a dialog that closes gets null,
// but it still shows its words and its form while it slides out, so it shows
// the kept value. Until the first value comes, the hook gives null. `same`
// tells when a new value shows the same as the kept one, such as a new object
// with the same lines. Then the hook keeps the value that it has, and the
// component does not render again.
export function useKept<T>(value: T | null, same: (kept: T, value: T) => boolean = Object.is): T | null {
  const [kept, setKept] = useState(value)
  const changed = value !== null && (kept === null || !same(kept, value))
  // React drops this render and renders again at once, before the screen
  // shows anything. A set in an effect would show the old value for a frame.
  if (changed) setKept(value)
  return changed ? value : kept
}

// The item of a drawer and the count of its opens (nextShown). The drawer
// keeps the last item while it slides out, and keys its form by the count,
// so an open during the slide starts a new form.
export function useShown<T>(item: T | null): Shown<T> {
  const [shown, setShown] = useState<Shown<T>>(() => nextShown(null, item))
  const next = nextShown(shown, item)
  if (next !== shown) setShown(next)
  return next
}
