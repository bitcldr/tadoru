// The reads of the Accounts page and of Your account on the cache of queries (07-server-state.md,
// "Query keys"). The history is an infinite query, newest first, with `before` as the page
// parameter. Tests give their own fetch as the last parameter.
import type { QueryFunctionContext, QueryKey } from "@tanstack/query-core"

import { type AccountChangeRow, readAccountHistory, readAccounts } from "../../lib/api/accounts.ts"
import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import { readTokens } from "../../lib/api/tokens.ts"
import { pageBelow } from "../../lib/older-pages.ts"
import { FIRST_HISTORY_PAGE, HISTORY_PAGE, pagesHistory } from "./paging.ts"

// send is the fetch of a test. It does not change what a read means, so it stays out of each key.

export function accountsQuery(send?: typeof fetch) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.accounts,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readAccounts(signal, send)),
  }
}

// An admin gets the tokens of every account, and Your account keeps those of the user.
export function tokensQuery(send?: typeof fetch) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.tokens,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readTokens(signal, send)),
  }
}

export const seqOf = (change: AccountChangeRow) => change.seq

// The pages of the history. A server that sends no `seq` gives no pages.
export function accountHistoryQuery(send?: typeof fetch) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.accountHistory,
    queryFn: async ({ pageParam, signal }: QueryFunctionContext<QueryKey, number | undefined>) => {
      const page = pageParam === undefined ? FIRST_HISTORY_PAGE : { before: pageParam, limit: HISTORY_PAGE }
      return unwrap(await readAccountHistory(page, signal, send))
    },
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (_last: AccountChangeRow[], pages: AccountChangeRow[][]) =>
      pageBelow(pages, seqOf, pagesHistory(pages[0] ?? [])),
  }
}
