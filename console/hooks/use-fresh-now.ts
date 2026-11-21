import { useEffect, useState } from "react"

import { SECOND_MS } from "@/lib/hours"

// The time of the browser, in epoch milliseconds, while `target` is not null.
// It renders again each second. Each new target starts the clock again, and
// until its first tick the hook gives null, never a time from before. So a
// countdown that starts again, such as when a hidden tab shows, never counts
// from a time that is hours old. useNow of use-now.ts keeps its last time
// instead, which suits a page that takes the later of it and a time of the
// server.
export function useFreshNow(target: number | null): number | null {
  // Each change of the target, to null too, is a new run of the clock. A
  // tick of an older run is stale.
  const [run, setRun] = useState({ target, count: 0 })
  if (run.target !== target) setRun({ target, count: run.count + 1 })
  const [tick, setTick] = useState<{ count: number; now: number } | null>(null)

  useEffect(() => {
    if (target === null) return
    const update = () => setTick({ count: run.count, now: Date.now() })
    // The first tick goes through a timer too, so the effect sets no state
    // itself.
    const first = setTimeout(update, 0)
    const timer = setInterval(update, SECOND_MS)
    return () => {
      clearTimeout(first)
      clearInterval(timer)
    }
  }, [target, run.count])

  return target !== null && tick?.count === run.count ? tick.now : null
}
