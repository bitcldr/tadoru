"use client"

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react"

import { decide } from "@/lib/polling/scheduler"

// A read of the page. It gets a signal, and stops when the signal aborts.
export type PollRead = (signal: AbortSignal) => Promise<unknown>

export type Polling = {
  lastReadAt: number | null
  reading: boolean
  paused: boolean
  pause: () => void
  resume: () => void
  readNow: () => void
}

function subscribeVisibility(onChange: () => void): () => void {
  document.addEventListener("visibilitychange", onChange)
  return () => document.removeEventListener("visibilitychange", onChange)
}

function isVisible(): boolean {
  return document.visibilityState === "visible"
}

// Reads the page again every interval while the tab is visible. The rules
// are in decide, in lib/polling/scheduler.ts. This hook only feeds it the
// visibility of the tab, the pause and the end of each read, and sets one
// timer for its answer. On unmount, the hook stops the read in flight.
export function usePolling(read: PollRead, { intervalMs = 15_000 }: { intervalMs?: number } = {}): Polling {
  const visible = useSyncExternalStore(subscribeVisibility, isVisible, () => false)
  const [paused, setPaused] = useState(false)
  const [reading, setReading] = useState(false)
  const [lastReadAt, setLastReadAt] = useState<number | null>(null)

  // The read of the last render. The page can give a new function on each
  // render, and a read always uses the newest one.
  const readRef = useRef(read)
  useEffect(() => {
    readRef.current = read
  }, [read])

  // The read in flight, so that two reads never overlap and an unmount can
  // stop it.
  const flight = useRef<AbortController | null>(null)

  const run = useCallback(() => {
    if (flight.current) return
    const controller = new AbortController()
    flight.current = controller
    setReading(true)
    // A read gives its failure to the page in its own result. A read that
    // throws must not stop the poll, so the error is dropped here.
    readRef
      .current(controller.signal)
      .catch(() => undefined)
      .finally(() => {
        if (controller.signal.aborted) return
        flight.current = null
        setReading(false)
        setLastReadAt(Date.now())
      })
  }, [])

  useEffect(() => {
    const step = decide({ visible, paused, reading, lastReadAt }, Date.now(), intervalMs)
    if (step.kind === "idle") return
    // A read also goes through the timer, so the effect sets no state
    // itself.
    const timer = setTimeout(run, step.kind === "read" ? 0 : step.ms)
    return () => clearTimeout(timer)
  }, [visible, paused, reading, lastReadAt, intervalMs, run])

  useEffect(
    () => () => {
      flight.current?.abort()
      flight.current = null
    },
    [],
  )

  const pause = useCallback(() => setPaused(true), [])
  const resume = useCallback(() => {
    setPaused(false)
    run()
  }, [run])

  return { lastReadAt, reading, paused, pause, resume, readNow: run }
}
