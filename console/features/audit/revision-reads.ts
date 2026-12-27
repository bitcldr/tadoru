// The list and the rollback of the tab "Revisions" on the cache of queries. The list is an
// infinite query, newest first, with `before` as the page parameter. The rollback is a
// mutation. Tests give their own fetch as the last parameter.
import type {
  InfiniteData,
  MutationFunctionContext,
  QueryClient,
  QueryFunctionContext,
  QueryKey,
} from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import {
  type Difference,
  FIRST_PAGE,
  type MadeChange,
  readChanges,
  readDifference,
  readRevisions,
  type Revision,
  REVISIONS_PAGE,
  rollBack,
} from "../../lib/api/revisions.ts"
import type { Settled } from "../../lib/drafts/outcome.ts"
import { type SaveOutcome, sendGuarded } from "../../lib/drafts/save.ts"
import { pageBelow } from "../../lib/older-pages.ts"
import { PREVIEW_PAGE } from "./preview.ts"
import { marksRunning, type PendingRollBack } from "./revision-view.ts"

const number = (revision: Revision) => revision.revision

// The pages of the list. A server that does not mark the running row gives no pages.
export function revisionsQuery(send?: typeof fetch) {
  return {
    queryKey: keys.revisions,
    queryFn: async ({ pageParam, signal }: QueryFunctionContext<QueryKey, number | undefined>) => {
      const page = pageParam === undefined ? FIRST_PAGE : { before: pageParam, limit: REVISIONS_PAGE }
      return unwrap(await readRevisions(page, signal, send))
    },
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (_last: Revision[], pages: Revision[][]) =>
      pageBelow(pages, number, marksRunning(pages[0] ?? [])),
  }
}

export type RevisionPages = InfiniteData<Revision[], number | undefined>

// The preview of a rollback to the revision: the pages of its difference, with the `next` of a page
// as the page parameter of the next one, under `["revisions", "difference", revision]`. The key
// holds the revision as text, and the route takes it as a number.
export function differenceQuery(revision: number, send?: typeof fetch) {
  return {
    queryKey: keys.difference(String(revision)),
    queryFn: async ({ pageParam, signal }: QueryFunctionContext<QueryKey, string | undefined>) => {
      const page = pageParam === undefined ? PREVIEW_PAGE : { ...PREVIEW_PAGE, after: pageParam }
      return unwrap(await readDifference(revision, page, signal, send))
    },
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last: Difference) => last.next ?? undefined,
  }
}

// What the revision changed, with the values: the pages of its files. A revision that is kept does not
// change, so the read stays good while the page is open.
export function madeChangeQuery(revision: number, send?: typeof fetch) {
  return {
    queryKey: keys.madeChange(String(revision)),
    queryFn: async ({ pageParam, signal }: QueryFunctionContext<QueryKey, string | undefined>) => {
      const page = pageParam === undefined ? PREVIEW_PAGE : { ...PREVIEW_PAGE, after: pageParam }
      return unwrap(await readChanges(revision, page, signal, send))
    },
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last: MadeChange) => last.next ?? undefined,
  }
}

// Reads the preview again from its first page alone: on "Try again", and where a page shows that a
// change landed between two pages (previewOfPages gives "again").
export function restartPreview(client: QueryClient, revision: number): Promise<void> {
  return client.resetQueries({ queryKey: keys.difference(String(revision)), exact: true })
}

// Closing the question stops the read and drops the pages, so a new question about the same
// revision starts at its first page, with no file of the question before. The question is closed,
// so its query is not active, and the reset reads nothing.
export async function closePreview(client: QueryClient, revision: number): Promise<void> {
  const filters = { queryKey: keys.difference(String(revision)), exact: true }
  await client.cancelQueries(filters)
  await client.resetQueries(filters)
}

// One rollback: the revision, the tag of the running row in If-Match, the key of the pending
// rollback, the signal of the page, and the step that puts the outcome into the page.
export type RollBack = {
  target: number
  tag: string
  sent: PendingRollBack
  signal?: AbortSignal
  settle: (outcome: Settled) => void
}

// The rollback, with the resends of a save, so it never throws. It keeps the session of
// its start (startChange). The page takes the outcome first, except where the page closed. Then a rollback that may have applied
// marks every answer stale, and one that did not reads the list again. A page that closed gives
// aborted, and changes nothing. The variables hold the step and the signal of the page, so the
// mutation leaves the cache when it ends.
export function rollBackChange(send?: typeof fetch) {
  return {
    mutationFn: ({ target, tag, sent, signal }: RollBack) =>
      sendGuarded((guard) => rollBack(target, guard, send), tag, sent.key, { signal }),
    gcTime: 0,
    onMutate: (_rollBack: RollBack, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (outcome: SaveOutcome, { settle }: RollBack, apply: ReturnType<typeof startChange> | undefined) => {
      if (outcome.kind === "aborted") return
      settle(outcome)
      if (!apply) return
      const applied = outcome.kind === "saved" || outcome.kind === "unknown"
      void apply(applied ? { kind: "rollback" } : { kind: "rollback-failed" })
    },
  }
}
