import { type QueryKey, useQueryClient } from "@tanstack/react-query"
import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react"

import { refetchActive } from "@/lib/polling/refetch"
import { nextReadOf } from "@/lib/polling/countdown"
import { createRunner, type Runner, type RunnerRead } from "@/lib/polling/runner"
import { decide } from "@/lib/polling/scheduler"

// A read of the page. It gets a signal, and stops when the signal aborts. A page that holds its
// reads in queries gives their keys instead, and each poll reads those that it watches again.
export type PollRead = RunnerRead | { keys: readonly QueryKey[] }

export type Polling = {
  lastReadAt: number | null
  // The time of the next read, or null when none is planned (nextReadOf of
  // lib/polling/countdown.ts). The poll bar counts down to it.
  nextReadAt: number | null
  intervalMs: number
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
  const client = useQueryClient()
  const visible = useSyncExternalStore(subscribeVisibility, isVisible, () => false)
  const [paused, setPaused] = useState(false)
  const [reading, setReading] = useState(false)
  const [lastReadAt, setLastReadAt] = useState<number | null>(null)

  // The read of the last render. The page can give a new function on each
  // render, and a read always uses the newest one.
  const pollRead = typeof read === "function" ? read : refetchActive(client, read.keys)
  const readRef = useRef(pollRead)
  useEffect(() => {
    readRef.current = pollRead
  }, [pollRead])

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

  const nextReadAt = nextReadOf({ visible, paused, reading, lastReadAt }, INTERVAL_MS)

  return { lastReadAt, nextReadAt, intervalMs: INTERVAL_MS, reading, paused, pause, resume, readNow: run }
}
