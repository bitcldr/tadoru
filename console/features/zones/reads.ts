// The reads of the Zones page and of the page of one zone on the cache of queries
// (07-server-state.md, "Query keys"). Each read keeps its time, because the time of a freeze is
// counted from it. Tests give their own fetch and clock.
import type { MutationFunctionContext, QueryClient, QueryFunctionContext, QueryKey } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import {
  changeRecords,
  type RecordChange,
  type RecordLine,
  type RecordsChanged,
  type RecordsCursor,
  type RecordsPage,
  readRecords,
  readZone,
  readZones,
} from "../../lib/api/zones.ts"
import { sendKeyed, type SentOutcome } from "../../lib/drafts/save.ts"
import type { ReadZone } from "./change.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { firstPage, nextPage, recordsMoved } from "./paging.ts"

// send and now are the fetch and the clock of a test. They do not change what a read means, so
// they stay out of each key.

export function zonesQuery(send?: typeof fetch, now: () => number = Date.now) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.zones,
    queryFn: async ({ signal }: QueryFunctionContext) => ({ data: unwrap(await readZones(signal, send)), at: now() }),
  }
}

// One zone, with the tag of its read, which a change of the zone sends in If-Match.
export function zoneQuery(id: string, send?: typeof fetch, now: () => number = Date.now) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.zone(id),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<ReadZone> => {
      const result = await readZone(id, signal, send)
      const data = unwrap(result)
      return { data, at: now(), etag: result.ok ? result.etag : undefined }
    },
  }
}

// One page of the records, with the ETag of its read. The tag of the first page is the version of
// the records, which a change of the records sends in If-Match.
export type RecordsRead = { page: RecordsPage; etag: string | undefined }

// The records of one zone, page by page, with `{ from, version }` as the page parameter. A page
// after the first that gets a 409 makes the page reset the query (recordsMoved).
export function recordsQuery(id: string, send?: typeof fetch) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.records(id),
    queryFn: async ({ pageParam, signal }: QueryFunctionContext<QueryKey, RecordsCursor>): Promise<RecordsRead> => {
      const result = await readRecords(id, pageParam, signal, send)
      return { page: unwrap(result), etag: result.ok ? result.etag : undefined }
    },
    initialPageParam: firstPage(),
    getNextPageParam: (last: RecordsRead) => nextPage(last.page) ?? undefined,
  }
}

// What the table shows: every line loaded, whether the server holds more, the size of the page
// that came last, for "Load the next N records", and the tag of the first page.
export type RecordsView = { records: RecordLine[]; more: boolean; pageSize: number; etag: string | undefined }

export function recordsView(data: { pages: readonly RecordsRead[] } | undefined): RecordsView {
  const pages = data?.pages ?? []
  const last = pages.at(-1)
  return {
    records: pages.flatMap((read) => read.page.records),
    more: last !== undefined && nextPage(last.page) !== null,
    pageSize: last?.page.records.length ?? 0,
    etag: pages[0]?.etag,
  }
}

export const RECORDS_MOVED: Phrase = { key: "zones.recordsMoved", values: {} }

// "Load the next N records". A 409 says that the records moved since the first page: the lines
// go, and the records read again from the first page alone (a reset of the query). It then gives
// the line that says why. Any other answer gives no line, and a failed page keeps the lines.
export async function loadNextRecords(
  client: QueryClient,
  id: string,
  fetchNext: () => Promise<{ isFetchNextPageError: boolean; error: Problem | null }>,
): Promise<Phrase | null> {
  const result = await fetchNext()
  if (!result.isFetchNextPageError || !recordsMoved(result.error)) return null
  void client.resetQueries({ queryKey: keys.records(id), exact: true })
  return RECORDS_MOVED
}

// One save of the records draft (ADR-038): the body, the version in If-Match and the key of the
// draft, the signal of the page, and the step that puts the outcome into the page. The step says
// whether the zone and its records read again.
export type RecordsSend = {
  body: RecordChange
  etag: string
  key: string
  signal?: AbortSignal
  settle: (outcome: SentOutcome<RecordsChanged>) => boolean
}

// The save of the records, with the resends of a save (ADR-023), so it never throws. It keeps the
// session of its start (startChange). The page takes the outcome first. Then, where the step asks
// for it, the zone, the list and the first page of the records read again ("records" of keys.ts),
// and the draft stays. The variables hold the step and the signal of the page (gcTime 0).
export function recordsChange(id: string, send?: typeof fetch) {
  return {
    mutationFn: ({ body, etag, key, signal }: RecordsSend) =>
      sendKeyed((guard) => changeRecords(id, body, guard, send), etag, key, { signal }),
    gcTime: 0,
    onMutate: (_send: RecordsSend, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<RecordsChanged>,
      { settle }: RecordsSend,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (outcome.kind === "aborted") return
      if (settle(outcome) && apply) void apply({ kind: "records", id })
    },
  }
}
