import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createContext, use, useEffect, useMemo } from "react"

import { type ApiState, followSession, openApiQuery } from "@/lib/api/openapi"

const ApiContext = createContext<ApiState>({ kind: "loading" })

// Reads the OpenAPI document of the server at start, as the query ["openapi"]. The end of each
// session reads it again (lib/api/end-session.ts). A session that becomes active with no
// document, such as after a reload, reads it again too (followSession). So a server that was down
// at start gets its contract checked. The contract check and the rules of the forms (rulesOf of
// lib/drafts/rules.ts) both use this one read.
export function ApiProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const client = useQueryClient()
  const { data, error } = useQuery(openApiQuery())
  useEffect(() => followSession(client), [client])
  const state = useMemo<ApiState>(() => {
    if (data) return { kind: "ready", spec: data }
    return error ? { kind: "error", problem: error } : { kind: "loading" }
  }, [data, error])

  return <ApiContext value={state}>{children}</ApiContext>
}

// The OpenAPI document of the server, while it loads, or the problem.
export function useApi(): ApiState {
  return use(ApiContext)
}
