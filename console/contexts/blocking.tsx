import { useMutation, useQuery } from "@tanstack/react-query"
import { createContext, use, useMemo } from "react"

import { useSession } from "@/contexts/session"
import { usePolling } from "@/hooks/use-polling"
import type { BlockingChange, BlockingState } from "@/lib/api/blocking"
import type { Result } from "@/lib/api/client"
import { keys } from "@/lib/api/keys"
import type { Problem } from "@/lib/api/problem"
import { switchChange, switchQuery } from "@/lib/blocking/state"
import type { Switch } from "@/lib/blocking/switch"
import { can } from "@/lib/session/rights"

export type Blocking = {
  // The last state that a read or a change gave, or null before the first.
  current: Switch | null
  // The problem of the last read, or null.
  problem: Problem | null
  // The time of the last answer of a read or a change, in epoch
  // milliseconds, or 0 before the first. The clock of useNow stops while no
  // timed off runs, so a component takes the later of the two.
  answeredAt: number
  readNow: () => void
  // Sends the change. The caller shows the toast of the Result.
  change: (change: BlockingChange) => Promise<Result<BlockingState>>
}

const BlockingContext = createContext<Blocking | null>(null)

// Holds the state of the blocking switch for every page. It sits in the
// dashboard layout, around the top bar and the page. It reads the state every
// 15 seconds while the tab is visible. The poll has no pause and no
// poll bar: the top bar has no room for one, and a paused switch shows a stale
// state of a control that changes what the server blocks. The query and the
// change, with the rules of each step, are in lib/blocking/state.ts. An
// account that cannot view blocking reads nothing.
export function BlockingProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const enabled = can(useSession(), "blocking", "view")
  const { data, error, dataUpdatedAt, errorUpdatedAt } = useQuery({ ...switchQuery(), enabled })
  const polling = usePolling({ keys: [keys.blockingState] })
  const { mutateAsync } = useMutation(switchChange())

  const value = useMemo<Blocking>(
    () => ({
      current: data ?? null,
      problem: error,
      answeredAt: Math.max(dataUpdatedAt, errorUpdatedAt),
      readNow: polling.readNow,
      change: mutateAsync,
    }),
    [data, error, dataUpdatedAt, errorUpdatedAt, polling.readNow, mutateAsync],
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
