import { type RefObject, useEffect, useState } from "react"

// The most frames that wait for the control to show again.
const FOCUS_FRAMES = 30

// A call that gives the focus back to a control of a panel that was out of sight, such as behind a form
// that it opened. The panel comes back with a transition, and a control that is still out of sight takes
// no focus. So each frame tries again until the control has it, for a few frames at most.
export function useFocusBack(target: RefObject<HTMLElement | null>): () => void {
  const [back, setBack] = useState(0)
  useEffect(() => {
    if (back === 0) return
    let id = 0
    let left = FOCUS_FRAMES
    const focus = () => {
      target.current?.focus()
      left -= 1
      if (document.activeElement !== target.current && left > 0) id = requestAnimationFrame(focus)
    }
    id = requestAnimationFrame(focus)
    return () => cancelAnimationFrame(id)
  }, [back, target])
  return () => setBack((count) => count + 1)
}
