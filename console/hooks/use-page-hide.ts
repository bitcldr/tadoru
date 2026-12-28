import { useEffect, useEffectEvent } from "react"
import { flushSync } from "react-dom"

// Runs empty when the user leaves the page for another site. A browser can keep such a page in memory
// and show it again, with all that its forms hold. So a form with a password or a code empties them
// here. The state changes before the event ends, because the browser can stop the page right after it. A
// switch to another app or tab does not hide the page in this sense.
export function usePageHide(empty: () => void): void {
  const hide = useEffectEvent(() => flushSync(empty))
  useEffect(() => {
    const onHide = () => hide()
    window.addEventListener("pagehide", onHide)
    return () => window.removeEventListener("pagehide", onHide)
  }, [])
}
