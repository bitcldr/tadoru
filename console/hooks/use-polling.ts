"use client"

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react"

import { createRunner, type Runner, type RunnerRead } from "@/lib/polling/runner"
import { decide } from "@/lib/polling/scheduler"

// A read of the page. It gets a signal, and stops when the signal aborts.
export type PollRead = RunnerRead

export type Polling = {
  lastReadAt: number | null
  reading: boolean
  paused: boolean
  pause: () => void
  resume: () => void
  readNow: () => void
}

// The time between the end of one read and the start of the next.
const INTERVAL_MS = 15_000

function subscribeVisibility(onChange: () => void): () => void {
  document.addEventListener("visibilitychange", onChange)
  return () => document.removeEventListener("visibilitychange", onChange)
}

function isVisible(): boolean {
  return document.visibilityState === "visible"
}

// Reads the page again every interval while the tab is visible. The rules
// are in decide, in lib/polling/scheduler.ts, and in the runner of
// lib/polling/runner.ts. This hook only feeds them the visibility of the
// tab, the pause and the end of each read, and sets one timer for the answer
// of decide. On unmount, the hook stops the read in flight. The pause is in
// memory only, so a new mount, such as a new range, resumes the poll.
export function usePolling(read: PollRead): Polling {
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

  const runner = useRef<Runner | null>(null)
  const runnerOf = useCallback((): Runner => {
    runner.current ??= createRunner({
      start: () => setReading(true),
      end: (at) => {
        setReading(false)
        setLastReadAt(at)
      },
    })
    return runner.current
  }, [])

  const run = useCallback(() => runnerOf().run((signal) => readRef.current(signal)), [runnerOf])

  useEffect(() => {
    const step = decide({ visible, paused, reading, lastReadAt }, Date.now(), INTERVAL_MS)
    if (step.kind === "idle") return
    // A read also goes through the timer, so the effect sets no state
    // itself.
    const timer = setTimeout(run, step.kind === "read" ? 0 : step.ms)
    return () => clearTimeout(timer)
  }, [visible, paused, reading, lastReadAt, run])

  useEffect(() => () => runner.current?.stop(), [])

  const pause = useCallback(() => setPaused(true), [])
  // Resume reads at once, but not in a hidden tab. There, the read runs when
  // the tab turns visible.
  const resume = useCallback(() => {
    setPaused(false)
    if (isVisible()) run()
  }, [run])

  return { lastReadAt, reading, paused, pause, resume, readNow: run }
}
