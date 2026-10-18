"use client"

import { usePathname, useRouter } from "next/navigation"
import { createContext, use, useEffect, useSyncExternalStore } from "react"

import { setUnauthorizedHandler } from "@/lib/api/client"
import { loginAddress } from "@/lib/session/login-address"
import * as store from "@/lib/session/store"

const SessionContext = createContext<store.Session | null>(null)

// Gives the session store to the components. On a 401 from the server, it
// clears the store and opens the login page, with the current page in next.
export function SessionProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const session = useSyncExternalStore(store.subscribe, store.get, () => null)
  const router = useRouter()
  const pathname = usePathname()

  useEffect(() => {
    setUnauthorizedHandler(() => {
      store.clear()
      const address = loginAddress(pathname)
      if (address) router.push(address)
    })
    return () => setUnauthorizedHandler(null)
  }, [router, pathname])

  return <SessionContext value={session}>{children}</SessionContext>
}

// The session of the user, or null when nobody is logged in.
export function useSession(): store.Session | null {
  return use(SessionContext)
}
