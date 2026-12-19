import { useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { keys } from "@/lib/api/keys"
import { resumeZoneClock } from "@/lib/api/zones"
import { type ResumeLine, resumeLine } from "@/features/zones/expiry-sweep"

// "Resume the zone clock" of the page of a zone. It sends one resume, with no key and no If-Match,
// then reads the zone once, so the header shows where the removals stand. The resume changes the
// clock of this node, not one zone, and makes no revision. The line of the answer stays after that
// read, and goes with "Read again" of the page (`clear`). `resuming` is true from the click to the
// answer, so a second click sends nothing.
export function useClockResume(id: string) {
  const client = useQueryClient()
  const alive = useUnmountSignal()
  const [resuming, setResuming] = useState(false)
  const [line, setLine] = useState<ResumeLine | null>(null)
  const inFlight = useRef(false)

  async function resume() {
    if (inFlight.current) return
    inFlight.current = true
    setResuming(true)
    try {
      const result = await resumeZoneClock(alive())
      if (alive().aborted) return
      setLine(resumeLine(result))
      void client.invalidateQueries({ queryKey: keys.zone(id), exact: true })
    } finally {
      inFlight.current = false
      setResuming(false)
    }
  }

  return { resuming, line, resume, clear: () => setLine(null) }
}

export type ClockResume = ReturnType<typeof useClockResume>
