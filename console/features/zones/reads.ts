// The reads of the page of one zone on the cache of queries.
// Each read keeps its time, because the time of a freeze is
// counted from it. Tests give their own fetch and clock. The list is zonesQuery of lib/api/zones.ts,
// because the search box of the shell reads it too.
import {
  isCancelledError,
  type MutationFunctionContext,
  type QueryClient,
  type QueryFunctionContext,
  type QueryKey,
} from "@tanstack/query-core"

import { type Result, unwrap } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { type Change, keys, startChange } from "../../lib/api/keys.ts"
import {
  changeRecords,
  type Converted,
  convertZone,
  type ConvertZone,
  exportZone,
  importRecords,
  type RecordChange,
  type RecordLine,
  type RecordsChanged,
  type RecordsCursor,
  type RecordsImported,
  type RecordsPage,
  readRecords,
  readZone,
} from "../../lib/api/zones.ts"
import {
  checkOverride,
  chooseKey,
  type OverrideAsked,
  type OverrideDone,
  type OverrideShown,
  readZoneSigning,
  type RolloverChoiceAsked,
  type RolloverSaidRow,
  type RolloverStartAsked,
  type RolloverStartedRow,
  type SigningAsked,
  signingRetryMs,
  startKeyChange,
  stateFact,
  takeOverride,
  type SigningTurnedOn,
  turnSigningOn,
  type ZoneSigning,
} from "../../lib/api/zone-signing.ts"
import type { KeyGuard } from "../../lib/api/settings.ts"
import { sendKeyed, type SentOutcome } from "../../lib/drafts/save.ts"
import type { ReadZone } from "./change.ts"
import { convertReads } from "./convert/convert.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { ZoneAction } from "./outcome.ts"
import { firstPage, nextPage, recordsMoved } from "./records/paging.ts"
import { type AfterZoneRead, afterZoneRead } from "./remove.ts"

// send and now are the fetch and the clock of a test. They do not change what a read means, so
// they stay out of each key.

// One zone, with the tag of its read, which a change of the zone sends in If-Match.
export function zoneQuery(id: string, send?: typeof fetch, now: () => number = Date.now) {
  return {
    queryKey: keys.zone(id),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<ReadZone> => {
      const result = await readZone(id, signal, send)
      const data = unwrap(result)
      return { data, at: now(), etag: result.ok ? result.etag : undefined }
    },
  }
}

// The signing of one zone, with the time of its read, because the end of a signature is compared with it.
export type SigningRead = { data: ZoneSigning; at: number }

export function signingQuery(id: string, send?: typeof fetch, now: () => number = Date.now) {
  return {
    queryKey: keys.zoneSigning(id),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<SigningRead> => ({
      data: unwrap(await readZoneSigning(id, signal, send)),
      at: now(),
    }),
    retry: (failures: number, problem: Problem) => signingRetryMs(problem, failures) !== null,
    retryDelay: (failures: number, problem: Problem) => signingRetryMs(problem, failures) ?? 0,
  }
}

// "Remove zone" on the list: the read of the zone for the tag of the question, through the query of
// one zone, so it reads at each ask. A page that closes stops the read, and gets null. A read that
// the cache cancels, such as at the end of a session, gets null too.
export async function askRemoval(
  client: QueryClient,
  id: string,
  name: string,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<AfterZoneRead | null> {
  const query = zoneQuery(id, send)
  const stop = () => void client.cancelQueries({ queryKey: query.queryKey, exact: true })
  signal?.addEventListener("abort", stop, { once: true })
  try {
    const read = await client.query(query)
    return signal?.aborted ? null : afterZoneRead({ ok: true, data: read.data, etag: read.etag }, name)
  } catch (error) {
    if (signal?.aborted || isCancelledError(error)) return null
    return afterZoneRead({ ok: false, problem: error as Problem }, name)
  } finally {
    signal?.removeEventListener("abort", stop)
  }
}

// One page of the records, with the ETag of its read. The tag of the first page is the version of
// the records, which a change of the records sends in If-Match.
export type RecordsRead = { page: RecordsPage; etag: string | undefined }

// The records of one zone, page by page, with `{ from, version }` as the page parameter. A page
// after the first that gets a 409 makes the page reset the query (recordsMoved).
export function recordsQuery(id: string, send?: typeof fetch) {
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

// One save of the records draft: the body, the version in If-Match and the key of the
// draft, the signal of the page, and the step that puts the outcome into the page. The step says
// whether the zone and its records read again.
export type RecordsSend = {
  body: RecordChange
  etag: string
  key: string
  signal?: AbortSignal
  settle: (outcome: SentOutcome<RecordsChanged>) => boolean
}

// The save of the records, with the resends of a save, so it never throws. It keeps the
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

// One send of "Sign zone": the body and the key of the pending send, the signal of the page, and the step
// that puts the outcome into the page. The step says whether the zone and its signing read again.
export type SignSend = {
  body: SigningAsked
  key: string
  signal?: AbortSignal
  settle: (outcome: SentOutcome<SigningTurnedOn>) => boolean
}

// "Sign zone", with the resends of a save and no If-Match, so it never throws. The page takes the outcome
// first, as after a save of the records.
export function signChange(id: string, send?: typeof fetch) {
  return {
    mutationFn: ({ body, key, signal }: SignSend) =>
      sendKeyed((guard) => turnSigningOn(id, body, guard, send), undefined, key, { signal }),
    gcTime: 0,
    onMutate: (_send: SignSend, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<SigningTurnedOn>,
      { settle }: SignSend,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (outcome.kind === "aborted") return
      if (settle(outcome) && apply) void apply({ kind: "zone", id })
    },
  }
}

// One send of "Change the key", as a send of "Sign zone". Each answer reads the zone again, so `settle` says only
// whether the page is still there.
export type KeyChangeSend = {
  body: RolloverStartAsked
  key: string
  signal?: AbortSignal
  settle: (outcome: SentOutcome<RolloverStartedRow>) => boolean
}

export function keyChangeStart(id: string, send?: typeof fetch) {
  return {
    mutationFn: ({ body, key, signal }: KeyChangeSend) =>
      sendKeyed((guard) => startKeyChange(id, body, guard, send), undefined, key, { signal }),
    gcTime: 0,
    onMutate: (_send: KeyChangeSend, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<RolloverStartedRow>,
      { settle }: KeyChangeSend,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (outcome.kind === "aborted") return
      if (settle(outcome) && apply) void apply({ kind: "zone", id })
    },
  }
}

// One choice or one statement in a key change, as a send of "Change the key".
export type KeySaidSend<Body> = {
  body: Body
  key: string
  signal?: AbortSignal
  settle: (outcome: SentOutcome<RolloverSaidRow>) => boolean
}

type SaidRoute<Body> = (
  id: string,
  body: Body,
  guard: KeyGuard,
  send?: typeof fetch,
) => Promise<Result<RolloverSaidRow>>

const keySaidSend =
  <Body>(route: SaidRoute<Body>) =>
  (id: string, send?: typeof fetch) => ({
    mutationFn: ({ body, key, signal }: KeySaidSend<Body>) =>
      sendKeyed((guard) => route(id, body, guard, send), undefined, key, { signal }),
    gcTime: 0,
    onMutate: (_send: KeySaidSend<Body>, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<RolloverSaidRow>,
      { settle }: KeySaidSend<Body>,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (outcome.kind === "aborted") return
      if (settle(outcome) && apply) void apply({ kind: "zone", id })
    },
  })

export const keyChoiceSend = keySaidSend<{ goal: "finish" | "cancel"; asked: RolloverChoiceAsked }>(
  (id, { goal, asked }, guard, send) => chooseKey(id, goal, asked, guard, send),
)
export const keyFactSend = keySaidSend(stateFact)

// The preview of a decision about a held or signed name, or null for a form that closed. It waits once where the
// server is busy. It stays out of the cache of the queries, because each `ask` in it is good for one request.
export async function readOverride(
  apex: string,
  signal: AbortSignal,
  send?: typeof fetch,
): Promise<Result<OverrideShown> | null> {
  for (let tries = 0; ; tries += 1) {
    const result = await checkOverride(apex, signal, send)
    if (signal.aborted) return null
    const wait = result.ok ? null : signingRetryMs(result.problem, tries)
    if (wait === null) return result
    await new Promise((done) => setTimeout(done, wait))
    if (signal.aborted) return null
  }
}

// One decision about a held or signed name: its body, the signal of the page, and the step that puts the
// outcome into the form and names what the server changed, or null for nothing.
export type DecideSend = {
  body: OverrideAsked
  signal?: AbortSignal
  settle: (outcome: SentOutcome<OverrideDone>) => Change | null
}

// The decision, with the resends of a save, so it never throws. The `ask` of the body is its key.
export function decideChange(send?: typeof fetch) {
  return {
    mutationFn: ({ body, signal }: DecideSend) =>
      sendKeyed((guard) => takeOverride(body, guard.signal, send), undefined, body.ask, { signal }),
    gcTime: 0,
    onMutate: (_send: DecideSend, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<OverrideDone>,
      { settle }: DecideSend,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (outcome.kind === "aborted") return
      const change = settle(outcome)
      if (change !== null && apply) void apply(change)
    },
  }
}

// One import of a zone file into the records: the text and the box, the version in
// If-Match and the key of the pending import, the signal of the page, and the step that puts the
// outcome into the page. The step says whether the zone and its records read again.
export type ImportSendVars = {
  text: string
  replace: boolean
  etag: string
  key: string
  signal?: AbortSignal
  settle: (outcome: SentOutcome<RecordsImported>) => boolean
}

// The import of records, with the resends of a save, so it never throws. It reads as the
// save of the draft does: the zone, the list and the first page of the records, where the step
// asks for it. The variables hold the text of the file, so the mutation leaves the cache as soon
// as no page watches it (gcTime 0), and the page lets it go after the outcome.
export function recordsImport(id: string, send?: typeof fetch) {
  return {
    mutationFn: ({ text, replace, etag, key, signal }: ImportSendVars) =>
      sendKeyed((guard) => importRecords(id, text, replace, guard, send), etag, key, { signal }),
    gcTime: 0,
    onMutate: (_send: ImportSendVars, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<RecordsImported>,
      { settle }: ImportSendVars,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (outcome.kind === "aborted") return
      if (settle(outcome) && apply) void apply({ kind: "records", id })
    },
  }
}

// One convert of a zone: the body, the tag in If-Match and the key of the
// pending send, the id that it moves the zone to or null, and the signal of
// the page.
export type ConvertSend = { body: ConvertZone; tag: string; key: string; move: string | null; signal?: AbortSignal }

// The convert of a zone, with the resends of a save, so it never throws. It keeps the session of
// its start (startChange), then reads what convertReads names: never the old id of a zone that
// may have moved.
export function convertChange(id: string, send?: typeof fetch) {
  return {
    mutationFn: ({ body, tag, key, signal }: ConvertSend) =>
      sendKeyed((guard) => convertZone(id, body, guard, send), tag, key, { signal }),
    gcTime: 0,
    onMutate: (_send: ConvertSend, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<Converted>,
      { move }: ConvertSend,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      const change = convertReads(id, move, outcome)
      if (apply && change !== null) void apply(change)
    },
  }
}

// One action of a zone: the change of keys.ts that it makes, and its send with the key of the
// action (sendKeyed), which never throws.
export type ZoneSend = { change: Change; send: () => Promise<SentOutcome<unknown>> }

// Whether an outcome reads again what the action changed: each answer but a page that closed. A
// refusal reads too, so a stale tag gets the tag of the new revision, and an answer that never
// came may have applied. A zone that is gone (404) reads the list, which drops its row, but not the
// zone, whose page goes back to the list. A member that is gone reads too: the page of its catalog
// zone stays, and lists the members again.
export function readsAfter(change: Change, outcome: SentOutcome<unknown>): boolean {
  if (outcome.kind === "aborted") return false
  if (outcome.kind === "saved" || outcome.problem.status !== 404) return true
  return change.kind === "zone-list" || change.kind === "catalog-member"
}

// The change of keys.ts of each action. An add or a removal from the list changes the list. Each
// action of the page of a zone changes the list and the zone, so a stale tag reads the zone again,
// also for a removal. A thaw loads the zone file again and a replace writes it, so both reset the
// records too.
export function changeOf(action: ZoneAction, id: string, place: "list" | "page"): Change {
  switch (action) {
    case "add":
      return { kind: "zone-list" }
    case "remove":
      return place === "list" ? { kind: "zone-list" } : { kind: "zone", id }
    case "turnOff":
    case "turnOn":
    case "freeze":
      return { kind: "zone", id }
    case "thaw":
    case "replace":
      return { kind: "zone-file", id }
  }
}

// Whether the outcome resets the records, so the page drops its line about a move of the records.
export function resetsRecords(change: Change, outcome: SentOutcome<unknown>): boolean {
  return change.kind === "zone-file" && readsAfter(change, outcome)
}

// Runs one action through the mutation, and gives its outcome as the send gave it. `reset` then
// lets the mutation go, so its variables (the text of a zone file) and its answer leave the cache.
export async function runZoneChange<T>(
  mutate: (variables: ZoneSend) => Promise<unknown>,
  change: Change,
  send: () => Promise<SentOutcome<T>>,
  reset: () => void = () => undefined,
): Promise<SentOutcome<T>> {
  let outcome: SentOutcome<T> | undefined
  await mutate({ change, send: async () => (outcome = await send()) })
  reset()
  return outcome ?? { kind: "aborted" }
}

// The mutation of the actions of a zone: add, import, remove, turn, freeze, thaw and replace. It
// keeps the session of its start (startChange), then marks the keys of its change stale once, so
// each action reads the zone and its records once. The variables can hold the text of a zone file,
// so the mutation leaves the cache as soon as no page watches it (gcTime 0).
export function zoneChange() {
  return {
    mutationFn: ({ send }: ZoneSend) => send(),
    gcTime: 0,
    onMutate: (_send: ZoneSend, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<unknown>,
      { change }: ZoneSend,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (apply && readsAfter(change, outcome)) void apply(change)
    },
  }
}

// "Download zone file": the zone as the text of a master file. It changes nothing on the server,
// so it has no action. The answer holds the whole zone, so it leaves the cache when the download
// lets it go (gcTime 0).
export function exportChange(id: string, send?: typeof fetch) {
  return { mutationFn: () => exportZone(id, undefined, send), gcTime: 0 }
}
