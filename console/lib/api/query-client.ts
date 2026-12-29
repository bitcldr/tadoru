// The cache of the answers of the server. app/main.tsx makes the one client, and the tests
// make their own. The cache lives in memory only: the console adds no persister, so no answer goes
// to web storage.
import { type Mutation, MutationCache, QueryClient } from "@tanstack/query-core"

import { startWork, type Work } from "../session/work.ts"
import type { Problem } from "./problem.ts"

// A query function throws the Problem of a failed read, so query.error and mutation.error are a
// Problem.
declare module "@tanstack/query-core" {
  interface Register {
    defaultError: Problem
  }
}

// The meta of a change that ends the session of the user, so its answer comes after the end, and of a change that
// gives a session, so its answer belongs to nobody who was here before.
export const ENDS_SESSION = { session: "ends" }
export const STARTS_SESSION = { session: "starts" }

// Every change of a page goes through this cache, and its answer gets to the page only while the person who sent
// it is here (work.ts). Else the change never settles: the page went away with the session, and what it would say,
// such as a toast with a name, is not for the next person.
function changesOfOnePerson(): MutationCache {
  const works = new WeakMap<object, Work>()
  const answered = (change: Mutation<unknown, unknown, unknown, unknown>) => {
    const kind = change.meta?.session
    return kind === STARTS_SESSION.session ? undefined : works.get(change)?.here(kind === ENDS_SESSION.session)
  }
  const cache = new MutationCache({
    onSuccess: (_data, _variables, _context, change) => answered(change),
    onError: (_error, _variables, _context, change) => answered(change),
  })
  // The cache adds each change in the turn of its start. A global onMutate would hold the change back for a turn.
  cache.subscribe((event) => {
    if (event.type === "added") works.set(event.mutation, startWork())
  })
  return cache
}

// The defaults of the cache of queries.
// - No retry of a read: a failed read shows its error and "Try again". No resend of a change: a
//   save makes its own resends (sendGuarded).
// - No read on focus or on reconnect. A page reads on open, on "Read again" and on its poll.
// - networkMode "always": a read or a change while the browser says "offline" still goes out, and
//   gives the network problem, so a save never waits.
// - staleTime 0: a key that a change marks reads again at once.
// - gcTime 0: a query goes when the last component that watches it unmounts, so a page opened again
//   shows its loading state.
export function makeQueryClient(): QueryClient {
  return new QueryClient({
    mutationCache: changesOfOnePerson(),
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
