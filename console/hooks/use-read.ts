"use client"

import { type Dispatch, type SetStateAction, useEffect, useState } from "react"

import { EMPTY_PANEL, nextPanel, type Outcome, type Panel } from "@/lib/polling/panel"

// One read of a page that does not poll. It reads on mount and on each
// "Read again". A failed read keeps the data that the panel had, with its
// problem. A new read and an unmount stop the read before. `read` must keep
// its identity across renders, as a function of lib/api/ does.
export function useRead<T>(read: (signal: AbortSignal) => Promise<Outcome<T>>): {
  panel: Panel<T>
  setPanel: Dispatch<SetStateAction<Panel<T>>>
  reading: boolean
  readAgain: () => void
} {
  const [panel, setPanel] = useState<Panel<T>>(EMPTY_PANEL)
  const [reading, setReading] = useState(true)

  // "Read again" counts up, and each count reads once.
  const [round, setRound] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    void read(controller.signal).then((result) => {
      if (controller.signal.aborted) return
      setPanel((old) => nextPanel(old, result))
      setReading(false)
    })
    return () => controller.abort()
  }, [read, round])

  const readAgain = () => {
    setReading(true)
    setRound((count) => count + 1)
  }

  return { panel, setPanel, reading, readAgain }
}
