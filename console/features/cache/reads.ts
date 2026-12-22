// The reads and the flush of the cache page, as queries and a mutation of the cache of queries.
// Tests give their own fetch as the last
// parameter.
import {
  hashKey,
  type InfiniteData,
  type MutationFunctionContext,
  type QueryFunctionContext,
  type QueryKey,
} from "@tanstack/query-core"

import {
  browseCache,
  type CachedNames,
  type CacheFlushed,
  type CacheView,
  findCachedNames,
  flushCache,
  type FlushTarget,
  type LabelOrder,
  type TroubleState,
} from "../../lib/api/cache.ts"
import { type Result, unwrap } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import { busyRetryMs, isBusy } from "../../lib/busy-retry.ts"

// The most labels of one read, which is the most that the server gives. A longer list says that
// it is cut, and the search finds the rest.
export const MOST_LABELS = 1000

// The longest wait for one read. The server gives up on a read before that and says so, so only a
// connection with no answer gets here.
const DEADLINE_MS = 30_000
const NO_ANSWER = consoleProblem(NETWORK_PROBLEM_TYPE, "the read of the cache got no answer in time")

// The end of the last read that the page started.
let last: Promise<unknown> = Promise.resolve()

// Runs a read after the reads before it. The server walks the cache for one request at a time and
// refuses a second one, and the page reads the list and the open name. A read that the page
// stopped ends at once, and a read with no answer ends at its deadline as a failure of the network,
// so neither holds the next one.
function inTurn<T>(
  page: AbortSignal,
  deadline: number,
  read: (signal: AbortSignal) => Promise<Result<T>>,
): Promise<Result<T>> {
  const mine = last.then(() => {
    page.throwIfAborted()
    const limit = AbortSignal.timeout(deadline)
    const ended = new Promise<Result<T>>((resolve, reject) => {
      page.addEventListener("abort", () => reject(page.reason as Error), { once: true })
      limit.addEventListener("abort", () => resolve({ ok: false, problem: NO_ANSWER }), { once: true })
    })
    return Promise.race([read(AbortSignal.any([page, limit])), ended])
  })
  last = mine.catch(() => undefined)
  return mine
}

// A browse that the page stopped still runs on the server, so a 429 gets one more read after a
// second (busyRetryMs).
const onBusy = {
  retry: (failures: number, problem: Problem) => busyRetryMs(problem, failures) !== null,
  retryDelay: (failures: number, problem: Problem) => busyRetryMs(problem, failures) ?? 0,
}

// Whether the data of a query of this page, one answer or the pages of a search, holds names.
function holdsNames(data: unknown): boolean {
  const answers = (data as InfiniteData<CachedNames> | undefined)?.pages ?? [data as CacheView | undefined]
  return answers.some((answer) => answer?.names_hidden === false)
}

// The answer of a read. Where it says that the privacy settings hide the names, they changed after
// the answers that still hold names. Those go, and the page reads them again.
function kept<T extends { names_hidden: boolean }>(answer: T, { client, queryKey }: QueryFunctionContext): T {
  if (answer.names_hidden) {
    const own = hashKey(queryKey)
    void client.resetQueries({
      queryKey: keys.cache,
      predicate: (query) => query.queryHash !== own && holdsNames(query.state.data),
    })
  }
  return answer
}

// What the cache holds at a name, with the labels directly below it. The list and the open name
// read the same query where they show the same name.
export function cacheQuery(name: string, order: LabelOrder, send?: typeof fetch, deadline = DEADLINE_MS) {
  return {
    queryKey: keys.cacheName(name, order),
    queryFn: async (context: QueryFunctionContext) =>
      kept(
        unwrap(
          await inTurn(context.signal, deadline, (stop) =>
            browseCache({ name, order, limit: MOST_LABELS }, stop, send),
          ),
        ),
        context,
      ),
    ...onBusy,
  }
}

// The names that a search finds, with its pages joined under its key.
export function searchQuery(text: string, state: TroubleState | null, send?: typeof fetch) {
  return {
    queryKey: keys.cacheSearch(text, state),
    queryFn: async (context: QueryFunctionContext<QueryKey, string | undefined>) => {
      const asked = { text: text || undefined, state: state ?? undefined, after: context.pageParam }
      const read = (stop: AbortSignal) => findCachedNames(asked, stop, send)
      return kept(unwrap(await inTurn(context.signal, DEADLINE_MS, read)), context)
    },
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (page: CachedNames) => page.more ?? undefined,
    select: (data: InfiniteData<CachedNames, string | undefined>) => joined(data.pages),
    ...onBusy,
  }
}

// The names of every page, with the counts of the newest one. A page that hides the names drops the
// names of the pages before it: the setting changed between the two.
function joined(pages: readonly CachedNames[]): CachedNames {
  return pages.reduce((all, next) => (next.names_hidden ? next : { ...next, names: [...all.names, ...next.names] }))
}

// The flush. It keeps the session of its start, so an answer after a log out changes nothing
// (startChange). `answered` gets each answer, for its toast, also after the page closed. A 429
// changed nothing. After any other answer the cache can differ, so the page reads the list and the
// name again. The reads run on their own, so the flush does not wait for them.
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
