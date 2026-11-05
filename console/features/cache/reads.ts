// The read and the flush of the cache page, as a query and a mutation of the cache of queries
// (07-server-state.md, "What each rule of today becomes"). Tests give their own fetch as the last
// parameter.
import type { InfiniteData, MutationFunctionContext, QueryFunctionContext, QueryKey } from "@tanstack/query-core"

import { browseCache, type CacheFlushed, type CacheView, flushCache, type FlushTarget } from "../../lib/api/cache.ts"
import { type Result, unwrap } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { busyRetryMs, isBusy } from "../../lib/busy-retry.ts"
import { viewOf } from "./view.ts"

// The view of a name, with the pages of "Below this name" under its key. The first page has no
// `after`, and each next page reads after the `more` of the page before. A browse that the page
// stopped still runs on the server, so a 429 gets one more read after a second (busyRetryMs).
export function cacheQuery(name: string, send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.cacheName(name),
    queryFn: async ({ pageParam, signal }: QueryFunctionContext<QueryKey, string | undefined>) =>
      unwrap(await browseCache({ name, after: pageParam }, signal, send)),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last: CacheView) => last.more ?? undefined,
    retry: (failures: number, problem: Problem) => busyRetryMs(problem, failures) !== null,
    retryDelay: (failures: number, problem: Problem) => busyRetryMs(problem, failures) ?? 0,
    select: (data: InfiniteData<CacheView, string | undefined>) => viewOf(data.pages),
  }
}

// The flush. It keeps the session of its start, so an answer after a log out changes nothing
// (startChange). `answered` gets each answer, for its toast, also after the page closed. A 429
// changed nothing. After any other answer the cache can differ, so the page reads the name again
// from its first page. The read runs on its own, so the flush does not wait for it.
export function flushChange(answered: (result: Result<CacheFlushed>) => void, send?: typeof fetch) {
  return {
    mutationFn: (target: FlushTarget) => flushCache(target, send),
    onMutate: (_target: FlushTarget, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      result: Result<CacheFlushed>,
      _target: FlushTarget,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      answered(result)
      if (apply && (result.ok || !isBusy(result.problem))) void apply({ kind: "cache-flush" })
    },
  }
}
