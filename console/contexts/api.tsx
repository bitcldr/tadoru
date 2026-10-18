"use client"

import { createContext, use, useEffect, useState } from "react"

import { useSession } from "@/contexts/session"
import { type ApiState, readOpenApi } from "@/lib/api/openapi"

const ApiContext = createContext<ApiState>({ kind: "loading" })

// Reads the OpenAPI document of the server at start, and again after each
// login or logout. So a server that was down at start gets its contract
// checked after the next login. The contract check and the capability helper
// both use this one read. It sits inside SessionProvider.
export function ApiProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const [state, setState] = useState<ApiState>({ kind: "loading" })
  const loggedIn = useSession() !== null

  useEffect(() => {
    let current = true
    readOpenApi().then((result) => {
      if (!current) return
      setState(result.ok ? { kind: "ready", spec: result.data } : { kind: "error", problem: result.problem })
    })
    return () => {
      current = false
    }
  }, [loggedIn])

  return <ApiContext value={state}>{children}</ApiContext>
}

// The OpenAPI document of the server, while it loads, or the problem.
export function useApi(): ApiState {
  return use(ApiContext)
}
