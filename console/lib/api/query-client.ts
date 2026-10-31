// The cache of the answers of the server (ADR-046). app/main.tsx makes the one client, and the tests
// make their own. The cache lives in memory only: the console adds no persister, so no answer goes
// to web storage (ADR-003).
import { QueryClient } from "@tanstack/query-core"

import type { Problem } from "./problem.ts"

// A query function throws the Problem of a failed read, so query.error and mutation.error are a
// Problem.
declare module "@tanstack/query-core" {
  interface Register {
    defaultError: Problem
  }
}

// The defaults of 07-server-state.md, "Queries".
// - No retry of a read: a failed read shows its error and "Try again". No resend of a change: the
//   resends of a save are the rules of ADR-023.
// - No read on focus or on reconnect. A page reads on open, on "Read again" and on its poll (ADR-009).
// - networkMode "always": a read or a change while the browser says "offline" still goes out, and
//   gives the network problem, so a save never waits.
// - staleTime 0: a key that a change marks reads again at once.
// - gcTime 0: a query goes when the last component that watches it unmounts, so a page opened again
//   shows its loading state.
export function makeQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        networkMode: "always",
        staleTime: 0,
        gcTime: 0,
      },
      mutations: { retry: 0, networkMode: "always" },
    },
  })
}
