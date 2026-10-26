// The draft of the sources of blocking.toml on the Blocklists page, as pure
// functions: the read and its merge, an add, an edit, a move, a removal and
// its Undo, the rows with their marks, and the state around a check and a
// save. The hook keeps the state and runs the effects. The design is in
// docs/03-filter/02-blocklists.md, under "Change the sources" (ADR-040,
// ADR-041, ADR-042).

import type { SourceReport } from "../api/blocklists.ts"
import type { Result } from "../api/client.ts"
import type { Problem } from "../api/problem.ts"
import type { CheckedChange } from "../api/settings.ts"
import type { Notice } from "../feedback/toast.ts"
import { type Check, type CheckedState, checkOutcome } from "../settings/check.ts"
import { type Pending, revisionOf } from "../settings/draft.ts"
import { keyFor, pendingAfter, type Random } from "../settings/key.ts"
import {
  type Entry,
  type Keyed,
  keyedOf,
  type ListChange,
  listChanges,
  plainEntries,
  rekeyed,
  sameEntries,
} from "../settings/list-changes.ts"
import { mergeNotice } from "../settings/merge.ts"
import { entryOfProblem } from "../settings/problems.ts"
import type { SaveOutcome } from "../settings/save.ts"
import { sameValue } from "../settings/values.ts"

// A read of another list that came over the edits. The rows and the review
// keep the old base until the user picks a list (ADR-040.3).
export type Theirs = { list: readonly Entry[]; etag: string | undefined; revision: number | null }

// A refusal of a save or of a check, and the key of the entry that it names.
export type SourceRefusal = { problem: Problem; key: string | null }

export type SourcesState = {
  // The sources of the last read of the file, with their keys. Null before
  // the first read.
  base: readonly Keyed[] | null
  // The sources of the draft, in the order that the save sends.
  list: readonly Keyed[]
  // The keys that "Move up" and "Move down" moved, for the review.
  moved: readonly string[]
  // The keys of the sources that the draft added.
  added: readonly string[]
  // The tag of the read of `base`, for If-Match, and its revision.
  etag: string | undefined
  revision: number | null
  pending: Pending<SourcesBody> | null
  // A read of another list over the edits, while the user picks "Keep your
  // list" or "Take the list of revision N".
  theirs: Theirs | null
  // The last save gave no answer, and its key waits on the draft.
  unknown: boolean
  // A 409 of the last save: the page read the file again and kept the edits.
  stale: boolean
  refusal: SourceRefusal | null
  // The key and the body of the last dry run of the review. A save of the
  // same body takes its key, so the server answers the check as it answers
  // that save (ADR-036.2).
  checked: Pending<SourcesBody> | null
}

export type Mark = "new" | "changed" | "moved" | "removed"

export type SourceRow = { key: string; entry: Entry; mark: Mark | null }

export type JoinedRow = SourceRow & { origin: string; report: SourceReport | null }

// The body of the save: the list of sources alone (ADR-040).
export type SourcesBody = { source: Entry[] }

export type SourcesSave = { state: SourcesState; body: SourcesBody; key: string; etag: string }

export function initialSources(): SourcesState {
  return {
    base: null,
    list: [],
    moved: [],
    added: [],
    etag: undefined,
    revision: null,
    pending: null,
    theirs: null,
    unknown: false,
    stale: false,
    refusal: null,
    checked: null,
  }
}

// The state after a read of the file. With no edit, the draft takes the new
// list. Where the new list equals the old base by value, the keys stay and so
// do the edits. Where it equals the draft, the draft is the read, with its
// keys. Else the edits stay over the old base, and the user picks a list.
// The notice of the merge says that the edits stay on top of a newer
// revision.
export function withFileRead(
  state: SourcesState,
  read: readonly Entry[],
  etag: string | undefined,
  next: () => string,
): { state: SourcesState; conflict: boolean; notices: Notice[] } {
  const tag = etag === "" ? undefined : etag
  const revision = revisionOf(tag)
  if (!edited(state)) {
    const base = rekeyed(state.base ?? [], read, next)
    const taken = { ...state, ...CLEAN, base, list: base, etag: tag, revision }
    return { state: taken, conflict: false, notices: [] }
  }
  const moved = revision !== state.revision
  const notices = moved && revision !== null ? [mergeNotice(revision, 0)] : []
  if (state.base !== null && sameEntries(plainEntries(state.base), read)) {
    const base = rekeyed(state.base, read, next)
    return { state: { ...state, base, etag: tag, revision, theirs: null }, conflict: false, notices }
  }
  if (sameEntries(plainEntries(state.list), read)) {
    const base = read.map((entry, index) => ({ key: state.list[index]?.key ?? next(), entry }))
    const taken = { ...state, ...CLEAN, base, list: base, etag: tag, revision }
    return { state: taken, conflict: false, notices: [] }
  }
  const theirs = { list: read, etag: tag, revision }
  // The line above the table asks for the pick, so no toast says it again.
  return { state: { ...state, theirs }, conflict: true, notices: [] }
}

// "Take the list of revision N" takes the new read, with new keys. "Keep your
// list" keeps the draft over the new read. Each entry of the new read that
// equals an entry of the draft by value takes the key of that entry, each
// draft entry once and in order. An entry left takes the key of the draft
// entry with the same id, because the id never changes (ADR-040.5). The rest
// take new keys. So the review shows only what differs (ADR-042).
export function pickList(state: SourcesState, pick: "mine" | "theirs", next: () => string): SourcesState {
  const { theirs } = state
  if (theirs === null) return state
  const tagged = { ...state, etag: theirs.etag, revision: theirs.revision, theirs: null }
  if (pick === "theirs") {
    const base = keyedOf(theirs.list, next)
    return { ...tagged, ...CLEAN, base, list: base }
  }
  const free = [...state.list]
  const take = (find: (item: Keyed) => boolean): string | null => {
    const at = free.findIndex(find)
    if (at === -1) return null
    return free.splice(at, 1)[0]?.key ?? null
  }
  const byValue = theirs.list.map((entry) => take((item) => sameEntries([item.entry], [entry])))
  const keys = theirs.list.map(
    (entry, index) => byValue[index] ?? take((item) => item.entry.id === entry.id && entry.id !== undefined) ?? next(),
  )
  const base = theirs.list.map((entry, index) => ({ key: keys[index] ?? next(), entry }))
  const known = new Set(keys)
  return { ...tagged, base, added: state.list.filter((item) => !known.has(item.key)).map((item) => item.key) }
}

export function addSource(state: SourcesState, entry: Entry, next: () => string): SourcesState {
  const key = next()
  return edit(state, [...state.list, { key, entry }], { added: [...state.added, key] })
}

export function editSource(state: SourcesState, key: string, entry: Entry): SourcesState {
  return edit(
    state,
    state.list.map((item) => (item.key === key ? { key, entry } : item)),
  )
}

// A source of the read stays as a removed row with "Undo". A source that the
// draft added goes with no row.
export function removeSource(state: SourcesState, key: string): SourcesState {
  const list = state.list.filter((item) => item.key !== key)
  return edit(state, list, { added: state.added.filter((added) => added !== key) })
}

// A removed source comes back before the first source that follows it in
// the read.
export function undoRemove(state: SourcesState, key: string): SourcesState {
  const base = state.base ?? []
  const place = base.findIndex((item) => item.key === key)
  const item = base[place]
  if (item === undefined || state.list.some((entry) => entry.key === key)) return state
  const at = state.list.findIndex((entry) => placeIn(base, entry.key) > place)
  const list = [...state.list]
  list.splice(at === -1 ? list.length : at, 0, item)
  return edit(state, list)
}

// "Move up" is -1 and "Move down" is +1. A move past an end does nothing.
export function moveSource(state: SourcesState, key: string, step: -1 | 1): SourcesState {
  const from = state.list.findIndex((item) => item.key === key)
  const to = from + step
  const item = state.list[from]
  if (item === undefined || to < 0 || to >= state.list.length) return state
  const list = state.list.filter((entry) => entry.key !== key)
  list.splice(to, 0, item)
  const moved = state.moved.includes(key) ? state.moved : [...state.moved, key]
  return edit(state, list, { moved })
}

export function discardSources(state: SourcesState): SourcesState {
  return {
    ...state,
    list: state.base ?? [],
    moved: [],
    added: [],
    pending: null,
    theirs: null,
    unknown: false,
    stale: false,
    refusal: null,
    checked: null,
  }
}

// The lines of the review.
export function sourceChanges(state: SourcesState): ListChange[] {
  if (state.base === null) return []
  return listChanges(state.base, state.list, new Set(state.moved), (entry) => String(entry.id ?? ""))
}

// The rows of the table: the sources of the draft, and each removed source
// of the read at its place, each with its mark.
export function rowsOf(state: SourcesState): SourceRow[] {
  const base = state.base ?? []
  const marks = new Map<string, Mark>()
  for (const line of sourceChanges(state)) {
    const mark: Mark =
      line.kind === "add" ? "new" : line.kind === "change" ? "changed" : line.kind === "move" ? "moved" : "removed"
    if (marks.get(line.key) !== "changed") marks.set(line.key, mark)
  }
  const rows: SourceRow[] = state.list.map((item) => ({ ...item, mark: marks.get(item.key) ?? null }))
  base.forEach((item, place) => {
    if (marks.get(item.key) !== "removed") return
    const at = rows.findIndex((row) => placeIn(base, row.key) > place)
    rows.splice(at === -1 ? rows.length : at, 0, { ...item, mark: "removed" })
  })
  return rows
}

// Each row with the report of its id, or null where the server has none yet
// or the read of the state failed.
export function joinRows(rows: readonly SourceRow[], reports: readonly SourceReport[] | null): JoinedRow[] {
  const byId = new Map((reports ?? []).map((report) => [report.id, report]))
  return rows.map((row) => {
    const { url, path } = row.entry
    const origin = typeof path === "string" ? path : typeof url === "string" ? url : ""
    return { ...row, origin, report: byId.get(String(row.entry.id)) ?? null }
  })
}

// The ids that a new or edited source cannot take: each source of the draft
// and each removed source, apart from the one that the dialog edits.
export function takenIds(state: SourcesState, key: string | null): string[] {
  return rowsOf(state)
    .filter((row) => row.key !== key)
    .map((row) => String(row.entry.id ?? ""))
}

// The save that "Save changes" starts, or null where the draft cannot save:
// no change, no tag, or a conflict that waits for a pick. The body holds the
// list of sources alone (ADR-040).
export function startSourcesSave(state: SourcesState, random?: Random): SourcesSave | null {
  const request = requestOf(state, random)
  if (request === null) return null
  const { body, key, etag } = request
  return { state: { ...state, pending: { key, body }, refusal: null, stale: false }, body, key, etag }
}

// The dry run that the review sends as it opens: the body, the key and the
// tag that the save sends then (ADR-036). It keeps its key in `checked`, and
// never in `pending`. Its answer takes the place of an older refusal.
export function startSourcesCheck(state: SourcesState, random?: Random): SourcesSave | null {
  const request = requestOf(state, random)
  if (request === null) return null
  const { body, key, etag } = request
  return { state: { ...state, checked: { key, body }, refusal: null, stale: false }, body, key, etag }
}

// The answer of the check, with the key of the entry that a refusal names by
// its place in the sent list, or null. A 404 or a 405 means that the server
// has no dry run, and gives no check (ADR-036.6).
export function sourcesCheckOf(
  check: SourcesSave,
  result: Result<CheckedChange>,
): { check: CheckedState | null; key: string | null } {
  const outcome = checkOutcome("blocking", result)
  if (outcome?.kind !== "refused" || result.ok) return { check: outcome, key: null }
  const entry = entryOfProblem(result.problem, { source: sentList(check) })
  return { check: outcome, key: entry?.key ?? null }
}

// The state after the review closed with no save. A refusal of the check
// that names an entry becomes the refusal of the page, so the row of that
// entry shows the words of the server (ADR-040.6).
export function afterCheckClosed(
  state: SourcesState,
  check: { check: Check; key: string | null } | null,
): SourcesState {
  // The stale line belongs to the review, so it goes with it.
  const closed = { ...state, stale: false }
  if (check?.check.kind !== "refused" || check.key === null) return closed
  return { ...closed, refusal: { problem: check.check.problem, key: check.key } }
}

// The state after the outcome of a save, the notices, and whether the page
// reads again. It starts from the state that the save sent.
export function afterSourcesSave(
  state: SourcesState,
  save: SourcesSave,
  outcome: SaveOutcome,
): { state: SourcesState; notices: Notice[]; reload: boolean } {
  const pending = pendingAfter(outcome, state.pending)
  // Each outcome of a save removes the check (ADR-036.2).
  const known = { ...state, pending, unknown: false, checked: null }
  switch (outcome.kind) {
    case "saved": {
      // The saved list is the new base, so the read again shows no change.
      const saved = { ...known, base: state.list, moved: [], added: [], etag: undefined, revision: outcome.revision }
      const phrase = { key: "settings.savedAs", values: { revision: outcome.revision } }
      return { state: saved, notices: [{ kind: "saved", phrase, revision: outcome.revision }], reload: true }
    }
    case "conflict":
      return { state: { ...known, stale: true }, notices: [], reload: true }
    case "refused": {
      // A replay holds the first refusal in its detail, and names no place.
      const entry = outcome.replay ? null : entryOfProblem(outcome.problem, { source: sentList(save) })
      return {
        state: { ...known, refusal: { problem: outcome.problem, key: entry?.key ?? null } },
        notices: [],
        reload: false,
      }
    }
    case "unknown":
      return { state: { ...state, pending, unknown: true, checked: null }, notices: [], reload: false }
    case "failed":
      // A body over the limit of the route shows above the table, and the
      // review stays open (ADR-040).
      if (outcome.problem.status === 413) {
        return {
          state: { ...state, pending, checked: null, refusal: { problem: outcome.problem, key: null } },
          notices: [],
          reload: false,
        }
      }
      return {
        state: { ...state, pending, checked: null },
        notices: [{ kind: "failed", problem: outcome.problem }],
        reload: false,
      }
    case "aborted":
      return { state, notices: [], reload: false }
  }
}

// True where the refusal is about clients.toml, such as a group that names a
// removed source. The page then links to the Devices page.
export function aboutDevices(refusal: SourceRefusal | null): boolean {
  return refusal?.problem.file?.split("/").pop() === "clients.toml"
}

// The body, the key and the tag of a save or a check, or null where the
// draft cannot save. The key of the pending save comes first while its body
// is the same, then the key of the check, else a new key.
function requestOf(state: SourcesState, random?: Random): { body: SourcesBody; key: string; etag: string } | null {
  if (state.etag === undefined || state.theirs !== null || sourceChanges(state).length === 0) return null
  const body = { source: plainEntries(state.list) }
  const checked = state.checked !== null && sameValue(state.checked.body, body) ? state.checked.key : null
  const pending = state.pending !== null && sameValue(state.pending.body, body) ? state.pending.key : null
  return { body, key: pending ?? checked ?? keyFor(null, body, random), etag: state.etag }
}

// An edit of the list. The refusal goes, because it was about the body that
// the save sent.
// An edit that leaves no change ends a conflict too, because nothing waits
// for a pick.
function edit(state: SourcesState, list: readonly Keyed[], more: Partial<SourcesState> = {}): SourcesState {
  const next = { ...state, ...more, list, refusal: null }
  return edited(next) ? next : { ...next, theirs: null }
}

// The state of a draft that a read or a pick left with no edit: the lines of
// the last save and of the check go with the edits.
const CLEAN = {
  moved: [],
  added: [],
  theirs: null,
  pending: null,
  unknown: false,
  stale: false,
  refusal: null,
  checked: null,
} satisfies Partial<SourcesState>

// The keyed list that the save or the check sent: the entries of the draft
// when it started, in the order of the body.
function sentList(save: SourcesSave): Keyed[] {
  return save.body.source.map((entry, index) => ({ key: save.state.list[index]?.key ?? "", entry }))
}

function edited(state: SourcesState): boolean {
  return state.base !== null && sourceChanges(state).length > 0
}

function placeIn(base: readonly Keyed[], key: string): number {
  const place = base.findIndex((item) => item.key === key)
  return place === -1 ? Number.POSITIVE_INFINITY : place
}

// A read counts only where no save and no pick came after its start, so an
// old read never swaps the tag and the base under a shown answer. `started`
// and `now` count the saves and the picks (ADR-036.9).
export function readCounts(started: number, now: number): boolean {
  return started === now
}

// A read that lands while the review is open runs the check again, where the
// draft can save. Else the run of the check ends (ADR-036.9).
export function checkAfterRead(reviewing: boolean, state: SourcesState): boolean {
  return reviewing && requestOf(state) !== null
}
