"use client"

import { createContext, use, useCallback, useMemo, useRef, useState } from "react"

import { usePolling } from "@/hooks/use-polling"
import { type BlockingChange, type BlockingState, readBlockingState, setBlockingState } from "@/lib/api/blocking"
import type { Result } from "@/lib/api/client"
import type { Problem } from "@/lib/api/problem"
import { countChange, takeChange, takeRead } from "@/lib/blocking/state"
import type { Switch } from "@/lib/blocking/switch"
import { EMPTY_PANEL, type Panel } from "@/lib/polling/panel"

export type Blocking = {
  // The last state that a read or a change gave, or null before the first.
  current: Switch | null
  // The problem of the last read, or null.
  problem: Problem | null
  // The time of the last answer of a read or a change, in epoch
  // milliseconds, or 0 before the first. The clock of useNow stops while no
  // timed off runs, so a component takes the later of the two.
  at: number
  reading: boolean
  readNow: () => void
  // Sends the change. The caller shows the toast of the Result.
  change: (change: BlockingChange) => Promise<Result<BlockingState>>
}

const BlockingContext = createContext<Blocking | null>(null)

// Holds the state of the blocking switch for every page. It sits in the
// dashboard layout, around the top bar and the page. It reads the state every
// 15 seconds while the tab is visible (ADR-020). The poll has no pause and no
// poll bar: the top bar has no room for one, and a paused switch shows a stale
// state of a control that changes what the server blocks. The rules of each
// step are in lib/blocking/state.ts.
export function BlockingProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const [panel, setPanel] = useState<Panel<Switch>>(EMPTY_PANEL)
  const [at, setAt] = useState(0)
  // The count of the changes that worked (countChange). A read that started
  // before a change drops its answer.
  const changes = useRef(0)

  const read = useCallback(async (signal: AbortSignal) => {
    const started = changes.current
    const result = await readBlockingState(signal)
    // A stopped read gives a problem of its own, and the provider has closed.
    if (signal.aborted) return
    const now = Date.now()
    const count = changes.current
    setPanel((old) => takeRead(old, result, now, started, count))
    setAt(now)
  }, [])
  const polling = usePolling(read)

  const change = useCallback(async (next: BlockingChange) => {
    const result = await setBlockingState(next)
    changes.current = countChange(changes.current, result)
    const now = Date.now()
    setPanel((old) => takeChange(old, result, now))
    setAt(now)
    return result
  }, [])

  const value = useMemo<Blocking>(
    () => ({
      current: panel.data,
      problem: panel.problem,
      at,
      reading: polling.reading,
      readNow: polling.readNow,
      change,
    }),
    [panel, at, polling.reading, polling.readNow, change],
  )

  return <BlockingContext value={value}>{children}</BlockingContext>
}

// The state of the blocking switch. Only a component inside BlockingProvider
// calls it.
export function useBlocking(): Blocking {
  const value = use(BlockingContext)
  if (value === null) throw new Error("useBlocking needs a BlockingProvider")
  return value
}
