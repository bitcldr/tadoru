"use client"

import { createContext, use, useEffect, useState } from "react"

import { readOpenApi, type OpenApiDocument } from "@/lib/api/openapi"
import type { Problem } from "@/lib/api/problem"

export type ApiState =
  { kind: "loading" } | { kind: "error"; problem: Problem } | { kind: "ready"; spec: OpenApiDocument }

const ApiContext = createContext<ApiState>({ kind: "loading" })

// Reads the OpenAPI document of the server once at start. The contract
// check and the capability helper both use this one read.
export function ApiProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const [state, setState] = useState<ApiState>({ kind: "loading" })

  useEffect(() => {
    let current = true
    readOpenApi().then((result) => {
      if (!current) return
      setState(result.ok ? { kind: "ready", spec: result.data } : { kind: "error", problem: result.problem })
    })
    return () => {
      current = false
    }
  }, [])

  return <ApiContext value={state}>{children}</ApiContext>
}

// The OpenAPI document of the server, while it loads, or the problem.
export function useApi(): ApiState {
  return use(ApiContext)
}
