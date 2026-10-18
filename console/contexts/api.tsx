"use client"

import { createContext, use, useEffect, useState, useSyncExternalStore } from "react"

import { readOpenApi, type OpenApiDocument } from "@/lib/api/openapi"
import type { Problem } from "@/lib/api/problem"
import * as store from "@/lib/session/store"

export type ApiState =
  { kind: "loading" } | { kind: "error"; problem: Problem } | { kind: "ready"; spec: OpenApiDocument }

const ApiContext = createContext<ApiState>({ kind: "loading" })

function loggedIn(): boolean {
  return store.get() !== null
}

// Reads the OpenAPI document of the server at start, and again after each
// login or logout. So a server that was down at start gets its contract
// checked after the next login. The contract check and the capability helper
// both use this one read.
export function ApiProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const [state, setState] = useState<ApiState>({ kind: "loading" })
  const session = useSyncExternalStore(store.subscribe, loggedIn, () => false)

  useEffect(() => {
    let current = true
    readOpenApi().then((result) => {
      if (!current) return
      setState(result.ok ? { kind: "ready", spec: result.data } : { kind: "error", problem: result.problem })
    })
    return () => {
      current = false
    }
  }, [session])

  return <ApiContext value={state}>{children}</ApiContext>
}

// The OpenAPI document of the server, while it loads, or the problem.
export function useApi(): ApiState {
  return use(ApiContext)
}
