import { createContext, use, useCallback, useMemo, useState } from "react"

import { useSession } from "@/contexts/session"
import { forOwner, given, type HandoffState, type RecordsHanded, released } from "@/lib/records-handoff"

export type { RecordsHanded } from "@/lib/records-handoff"

type Handoff = {
  // The lines that wait for the page of their zone, or null.
  held: RecordsHanded | null
  give: (handed: RecordsHanded) => void
  // The page of the zone is done with these lines, so they go. A newer hand-over stays.
  release: (handed: RecordsHanded) => void
}

const HandoffContext = createContext<Handoff | null>(null)

// The lines that "Add to a zone" of the DNS client hands to the page of a zone (ADR-080). They live
// in memory alone, not in the address or in storage, and only for the session that handed them:
// a log out drops them. The rules are in lib/records-handoff.ts.
export function RecordsHandoffProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const owner = useSession()?.identity.id ?? null
  const [state, setState] = useState<HandoffState>(null)
  const kept = forOwner(state, owner)
  if (kept !== state) setState(kept)
  const give = useCallback((handed: RecordsHanded) => setState(given(owner, handed)), [owner])
  const release = useCallback((handed: RecordsHanded) => setState((now) => released(now, handed)), [])
  const held = kept?.handed ?? null
  const value = useMemo(() => ({ held, give, release }), [held, give, release])
  return <HandoffContext value={value}>{children}</HandoffContext>
}

export function useRecordsHandoff(): Handoff {
  const handoff = use(HandoffContext)
  if (!handoff) throw new Error("useRecordsHandoff needs RecordsHandoffProvider")
  return handoff
}
