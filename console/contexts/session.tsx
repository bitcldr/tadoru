"use client"

import { createContext, use, useEffect, useSyncExternalStore } from "react"

import { setUnauthorizedHandler } from "@/lib/api/client"
import * as store from "@/lib/session/store"

const NO_SESSION: store.SessionState = { kind: "none", reason: "start" }

const SessionContext = createContext<store.SessionState>(NO_SESSION)

// Gives the session store to the components. On a 401 from the server, it
// clears the store. The dashboard layout then opens the login page, so one
// place moves the user.
export function SessionProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const state = useSyncExternalStore(store.subscribe, store.state, () => NO_SESSION)

  useEffect(() => {
    setUnauthorizedHandler(store.clear)
    return () => setUnauthorizedHandler(null)
  }, [])

  return <SessionContext value={state}>{children}</SessionContext>
}

// The session of the user, also while the user logs out, or null when
// nobody is logged in.
export function useSession(): store.Session | null {
  const state = use(SessionContext)
  return state.kind === "none" ? null : state.session
}

// The whole state of the session. Without a session, it holds the reason.
export function useSessionState(): store.SessionState {
  return use(SessionContext)
}
