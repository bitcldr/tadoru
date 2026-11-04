// The end of a session in the cache of queries (07-server-state.md, "The end of a session"). A
// login, a log out, a setup and a 401 that ends the session change the session, and the cache must
// lose every answer of the old session. No React here: a test runs it in Node.
import type { QueryClient } from "@tanstack/query-core"

import { keys } from "./keys.ts"

// The session itself, and the setup state: GET /api/setup is open, so its answer belongs to no
// session. The login page that a login leaves still watches it, and must not read it again.
const isKept = (key: readonly unknown[]) => key.length === 1 && (key[0] === keys.session[0] || key[0] === keys.setup[0])

// Drops every answer of the old session but the session and the setup state, and every change. A query that no
// component watches goes. A query that a component still watches, such as the OpenAPI document of
// ApiProvider, is reset: its old answer goes, and it reads again at once. A removed query would
// stay on its observer with no read until the component draws again, so it could stay loading.
// Every read in flight stops first, so no answer of the old session lands. A change in flight still
// answers, and applyActions of keys.ts drops its actions.
export function forgetAnswers(client: QueryClient): void {
  const old = { predicate: (query: { queryKey: readonly unknown[] }) => !isKept(query.queryKey) }
  void client.cancelQueries(old)
  client.removeQueries({ predicate: (query) => old.predicate(query) && query.getObserversCount() === 0 })
  void client.resetQueries(old)
  client.getMutationCache().clear()
}

// Ends a session that a page of the dashboard saw end, after a log out or a 401. leave moves the
// frame to the login page first, so the pages and their queries unmount. A query that a page still
// watched would be reset and read again, with no session, and get a 401. Only then are the answers
// dropped, also when the move fails.
export async function leaveSession(client: QueryClient, leave: () => Promise<unknown>): Promise<void> {
  await leave().catch(() => undefined)
  forgetAnswers(client)
}
