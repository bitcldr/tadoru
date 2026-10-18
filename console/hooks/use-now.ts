"use client"

import { useEffect, useState } from "react"

import { SECOND_MS } from "@/lib/hours"

// The time of the browser, in epoch milliseconds. While `active` is true, it
// renders again each second. While it is false, no timer runs, and the time
// stays at the last value, which can be hours old. The blocking switch and
// the health line of the overview use it only while a timed off runs, and
// take the later of it and the time of the last answer of the server.
export function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    if (!active) return
    const tick = () => setNow(Date.now())
    // The first tick goes through a timer too, so the time is fresh at once
    // and the effect sets no state itself.
    const first = setTimeout(tick, 0)
    const timer = setInterval(tick, SECOND_MS)
    return () => {
      clearTimeout(first)
      clearInterval(timer)
    }
  }, [active])

  return now
}
