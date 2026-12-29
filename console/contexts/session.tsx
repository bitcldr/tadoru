import { useQueryClient } from "@tanstack/react-query"
import { createContext, use, useEffect, useSyncExternalStore } from "react"
import { flushSync } from "react-dom"

import { setForbiddenHandler, setUnauthorizedHandler } from "@/lib/api/client"
import { followTabs } from "@/lib/api/other-tabs"
import { endRefused, readRightsAgain, readSession } from "@/lib/api/session"
import * as store from "@/lib/session/store"

// The static HTML holds no session. It renders as a read that has not come
// back, so the dashboard does not open the login page before the read.
const SessionContext = createContext<store.SessionState>(store.READING)

// Gives the session store to the components. On mount, it reads the session
// of the cookie back from the server. On a 401 from the server, it clears
// the store. The dashboard layout then opens the login page, so one place
// moves the user. On a refusal for a right that the account does not have, it
// reads the rights again. It also follows the other tabs of the browser.
export function SessionProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const state = useSyncExternalStore(store.subscribe, store.state, () => store.READING)
  const client = useQueryClient()

  useEffect(() => {
    setUnauthorizedHandler(endRefused)
    setForbiddenHandler((generation, refusal) => void readRightsAgain(generation, refusal))
    const stop = followTabs(client, { apply: flushSync })
    void readSession(client)
    return () => {
      stop()
      setUnauthorizedHandler(null)
      setForbiddenHandler(null)
    }
  }, [client])

  return <SessionContext value={state}>{children}</SessionContext>
}

// The session of the user, also while the user logs out, or null when
// nobody is logged in.
export function useSession(): store.Session | null {
  const state = use(SessionContext)
  return state.kind === "active" || state.kind === "leaving" ? state.session : null
}

// The whole state of the session. Without a session, it holds the reason.
// While the read of the session runs, it is "reading".
export function useSessionState(): store.SessionState {
  return use(SessionContext)
}
