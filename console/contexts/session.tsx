"use client"

import { createContext, use, useEffect, useSyncExternalStore } from "react"

import { setUnauthorizedHandler } from "@/lib/api/client"
import * as store from "@/lib/session/store"

const SessionContext = createContext<store.Session | null>(null)

// Gives the session store to the components. On a 401 from the server, it
// clears the store. The dashboard layout then opens the login page, so one
// place moves the user.
export function SessionProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const session = useSyncExternalStore(store.subscribe, store.get, () => null)

  useEffect(() => {
    setUnauthorizedHandler(store.clear)
    return () => setUnauthorizedHandler(null)
  }, [])

  return <SessionContext value={session}>{children}</SessionContext>
}

// The session of the user, or null when nobody is logged in.
export function useSession(): store.Session | null {
  return use(SessionContext)
}
