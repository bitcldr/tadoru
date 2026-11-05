// The draft of one or more lists of tables of a settings file, as pure
// functions: the read and its merge, an add, an edit, a move, a removal and
// its Undo, the rows with their marks, and the state around a check and a
// save. All the lists share one tag, one save and one review. Each list has
// its own base, its own conflict and its own pick. A save sends only the
// lists that changed. The hook of a page keeps the state and runs the
// effects. The sources of the Blocklists page are the case of one list, and
// the Rules page has three. The devices page has the two lists of
// clients.toml (ADR-062). The design is in docs/03-filter/02-blocklists.md,
// under "Change the sources" (ADR-040, ADR-041, ADR-042).

import type { Result } from "../api/client.ts"
import type { Problem } from "../api/problem.ts"
import type { CheckedChange } from "../api/settings.ts"
import type { Notice } from "../feedback/toast.ts"
import { type Check, type CheckedState, checkOutcome } from "./check.ts"
import { type Pending, revisionOf } from "./draft.ts"
import { keyFor, pendingAfter, type Random } from "./key.ts"
import {
  type Entry,
  type Keyed,
  keyedOf,
  type ListChange,
  listChanges,
  plainEntries,
  rekeyed,
  sameEntries,
} from "./list-changes.ts"
import { mergeNotice } from "./merge.ts"
import { entryOfProblem } from "./problems.ts"
import type { SaveOutcome } from "./save.ts"
import { sameValue } from "./values.ts"

// One list of the draft. `name` is its key in the file, such as `source`.
// `nameOf` names an entry in the review. `moves` is false for a list that
// the console never reorders (ADR-041). `id` names the member that never
// changes, where the list has one, for "Keep your list" (ADR-042.3).
export type ListSpec = { name: string; nameOf: (entry: Entry) => string; moves: boolean; id?: string }

// A read of another list that came over the edits. The rows and the review
// keep the old base until the user picks a list (ADR-040.3). `keys` are the
// keys that the read takes where the conflict ends with no pick: the key of
// an equal entry of the old base, else a new key.
export type Theirs = {
  list: readonly Entry[]
  keys: readonly string[]
  etag: string | undefined
  revision: number | null
}

export type ListDraft = {
  // The entries of the last read of the file, with their keys.
  base: readonly Keyed[]
  // The entries of the draft, in the order that the save sends.
  list: readonly Keyed[]
  // The keys that "Move up" and "Move down" moved, for the review.
  moved: readonly string[]
  // The keys of the entries that the draft added.
  added: readonly string[]
  // A read of another list over the edits, while the user picks "Keep your
  // list" or "Take the list of revision N".
  theirs: Theirs | null
}

// A refusal of a save or of a check, and the key of the entry that it names.
export type ListRefusal = { problem: Problem; key: string | null }

// The body of a save: each list that changed, whole (ADR-040).
export type ListsBody = Record<string, Entry[]>

// The file of the lists: blocking.toml or clients.toml.
export type ListsFileName = "blocking" | "clients"

export type ListsState = {
  specs: readonly ListSpec[]
  // The file, for the refusals and the checks of the server.
  file: ListsFileName
  lists: Readonly<Record<string, ListDraft>>
  // The first read came.
  loaded: boolean
  // The tag of the read of the bases, for If-Match, and its revision.
  etag: string | undefined
  revision: number | null
  pending: Pending<ListsBody> | null
  // The last save gave no answer, and its key waits on the draft.
  unknown: boolean
  // A 409 of the last save: the page read the file again and kept the edits.
  stale: boolean
  refusal: ListRefusal | null
  // The key and the body of the last dry run of the review. A save of the
  // same body takes its key, so the server answers the check as it answers
  // that save (ADR-036.2).
  checked: Pending<ListsBody> | null
}

export type Mark = "new" | "changed" | "moved" | "removed"

export type Row = { key: string; entry: Entry; mark: Mark | null }

export type ListsSave = { state: ListsState; body: ListsBody; key: string; etag: string }

const EMPTY: ListDraft = { base: [], list: [], moved: [], added: [], theirs: null }

// The file is fixed for the life of the draft, and the hook gives the same file to its query.
export function initialLists(specs: readonly ListSpec[], file: ListsFileName): ListsState {
  return {
    specs,
    file,
    lists: Object.fromEntries(specs.map((spec) => [spec.name, EMPTY])),
    loaded: false,
    etag: undefined,
    revision: null,
    pending: null,
    unknown: false,
    stale: false,
    refusal: null,
    checked: null,
  }
}

// The state after a read of the file. A list with no edit takes the new
// entries. Where the new entries equal the old base by value, the keys stay
// and so do the edits. Where they equal the draft, the draft is the read,
// with its keys. Else the edits stay over the old base, and the user picks
// for that list. Until each pick, the tag of the old read stays. The notice
// of the merge says that the edits stay on top of a newer revision.
export function withListsRead(
  state: ListsState,
  read: Readonly<Record<string, readonly Entry[]>>,
  etag: string | undefined,
  next: () => string,
): { state: ListsState; conflict: boolean; notices: Notice[] } {
  const tag = etag === "" ? undefined : etag
  const revision = revisionOf(tag)
  const lists: Record<string, ListDraft> = {}
  for (const spec of state.specs) {
    const draft = state.lists[spec.name] ?? EMPTY
    const entries = read[spec.name] ?? []
    if (!listEdited(state, spec.name)) {
      const base = rekeyed(draft.base, entries, next)
      lists[spec.name] = { ...EMPTY, base, list: base }
    } else if (sameEntries(plainEntries(draft.base), entries)) {
      lists[spec.name] = { ...draft, base: rekeyed(draft.base, entries, next), theirs: null }
    } else if (sameEntries(plainEntries(draft.list), entries)) {
      const base = entries.map((entry, index) => ({ key: draft.list[index]?.key ?? next(), entry }))
      lists[spec.name] = { ...EMPTY, base, list: base }
    } else {
      const keys = keysByValue(draft.base, entries, next)
      lists[spec.name] = { ...draft, theirs: { list: entries, keys, etag: tag, revision } }
    }
  }
  const after: ListsState = { ...state, lists, loaded: true }
  // The line above the list asks for the pick, so no toast says it again.
  if (waitingLists(after).length > 0) return { state: after, conflict: true, notices: [] }
  const tagged = { ...after, etag: tag, revision }
  if (!edited(tagged)) return { state: { ...tagged, ...CLEAN }, conflict: false, notices: [] }
  const notices = revision !== state.revision && revision !== null ? [mergeNotice(revision, 0)] : []
  return { state: tagged, conflict: false, notices }
}

// The draft of one list, empty for a name that the specs do not hold.
export function draftOf(state: ListsState, name: string): ListDraft {
  return state.lists[name] ?? EMPTY
}

// The lists whose read waits for a pick.
export function waitingLists(state: ListsState): string[] {
  return state.specs.filter((spec) => state.lists[spec.name]?.theirs != null).map((spec) => spec.name)
}

// "Take the list of revision N" takes the new read, with new keys. "Keep your
// list" keeps the draft over the new read. Each entry of the new read that
// equals an entry of the draft by value takes the key of that entry, each
// draft entry once and in order. Where the list has an id, an entry left
// takes the key of the draft entry with the same id. The rest take new keys.
// So the review shows only what differs (ADR-042). The last pick brings the
// tag of the new read.
export function pickList(state: ListsState, name: string, pick: "mine" | "theirs", next: () => string): ListsState {
  const draft = state.lists[name]
  const theirs = draft?.theirs
  if (draft === undefined || theirs == null) return state
  let picked: ListDraft
  if (pick === "theirs") {
    const base = keyedOf(theirs.list, next)
    picked = { ...EMPTY, base, list: base }
  } else {
    const id = state.specs.find((spec) => spec.name === name)?.id
    const free = [...draft.list]
    const take = (find: (item: Keyed) => boolean): string | null => {
      const at = free.findIndex(find)
      if (at === -1) return null
      return free.splice(at, 1)[0]?.key ?? null
    }
    const byValue = theirs.list.map((entry) => take((item) => sameEntries([item.entry], [entry])))
    const sameId = (entry: Entry) => (item: Keyed) =>
      id !== undefined && entry[id] !== undefined && item.entry[id] === entry[id]
    const keys = theirs.list.map((entry, index) => byValue[index] ?? take(sameId(entry)) ?? next())
    const base = theirs.list.map((entry, index) => ({ key: keys[index] ?? next(), entry }))
    const known = new Set(keys)
    const added = draft.list.filter((item) => !known.has(item.key)).map((item) => item.key)
    picked = { ...draft, base, added, theirs: null }
  }
  return afterWait({ ...state, lists: { ...state.lists, [name]: picked } }, theirs)
}

export function addEntry(state: ListsState, name: string, entry: Entry, next: () => string): ListsState {
  const draft = state.lists[name] ?? EMPTY
  const key = next()
  return edit(state, name, { list: [...draft.list, { key, entry }], added: [...draft.added, key] })
}

export function editEntry(state: ListsState, name: string, key: string, entry: Entry): ListsState {
  const draft = state.lists[name] ?? EMPTY
  return edit(state, name, { list: draft.list.map((item) => (item.key === key ? { key, entry } : item)) })
}

// An entry of the read stays as a removed row with "Undo". An entry that the
// draft added goes with no row.
export function removeEntry(state: ListsState, name: string, key: string): ListsState {
  const draft = state.lists[name] ?? EMPTY
  return edit(state, name, {
    list: draft.list.filter((item) => item.key !== key),
    added: draft.added.filter((added) => added !== key),
  })
}

// A removed entry comes back before the first entry that follows it in the
// read.
export function undoRemove(state: ListsState, name: string, key: string): ListsState {
  const draft = state.lists[name] ?? EMPTY
  const place = draft.base.findIndex((item) => item.key === key)
  const item = draft.base[place]
  if (item === undefined || draft.list.some((entry) => entry.key === key)) return state
  const at = draft.list.findIndex((entry) => placeIn(draft.base, entry.key) > place)
  const list = [...draft.list]
  list.splice(at === -1 ? list.length : at, 0, item)
  return edit(state, name, { list })
}

// "Move up" is -1 and "Move down" is +1. A move past an end does nothing.
export function moveEntry(state: ListsState, name: string, key: string, step: -1 | 1): ListsState {
  const draft = state.lists[name] ?? EMPTY
  const from = draft.list.findIndex((item) => item.key === key)
  const to = from + step
  const item = draft.list[from]
  if (item === undefined || to < 0 || to >= draft.list.length) return state
  const list = draft.list.filter((entry) => entry.key !== key)
  list.splice(to, 0, item)
  const moved = draft.moved.includes(key) ? draft.moved : [...draft.moved, key]
  return edit(state, name, { list, moved })
}

// Discard during a conflict takes the read that waits, and its tag.
export function discardLists(state: ListsState): ListsState {
  const waits = Object.values(state.lists).find((draft) => draft.theirs !== null)?.theirs ?? null
  const lists = Object.fromEntries(
    Object.entries(state.lists).map(([name, draft]) => [
      name,
      draft.theirs === null ? { ...EMPTY, base: draft.base, list: draft.base } : readOf(draft.theirs),
    ]),
  )
  const tag = waits === null ? {} : { etag: waits.etag, revision: waits.revision }
  return { ...state, ...CLEAN, ...tag, lists }
}

// The lines of the review for one list.
export function entryChanges(state: ListsState, name: string): ListChange[] {
  const draft = state.lists[name]
  const spec = state.specs.find((item) => item.name === name)
  if (!state.loaded || draft === undefined || spec === undefined) return []
  return listChanges(draft.base, draft.list, new Set(draft.moved), spec.nameOf, { moves: spec.moves })
}

// The count of the lines of the review, over every list.
export function changeCount(state: ListsState): number {
  return state.specs.reduce((sum, spec) => sum + entryChanges(state, spec.name).length, 0)
}

// The rows of one list: the entries of the draft, and each removed entry of
// the read at its place, each with its mark.
export function rowsOf(state: ListsState, name: string): Row[] {
  const base = state.lists[name]?.base ?? []
  const marks = new Map<string, Mark>()
  for (const line of entryChanges(state, name)) {
    const mark: Mark =
      line.kind === "add" ? "new" : line.kind === "change" ? "changed" : line.kind === "move" ? "moved" : "removed"
    if (marks.get(line.key) !== "changed") marks.set(line.key, mark)
  }
  const list = state.lists[name]?.list ?? []
  const rows: Row[] = list.map((item) => ({ ...item, mark: marks.get(item.key) ?? null }))
  base.forEach((item, place) => {
    if (marks.get(item.key) !== "removed") return
    const at = rows.findIndex((row) => placeIn(base, row.key) > place)
    rows.splice(at === -1 ? rows.length : at, 0, { ...item, mark: "removed" })
  })
  return rows
}

// The refusal that the page shows above its lists, or null. A refusal whose
// key names a row of a list shows under that row, so it does not show above
// too. A key that names no row, such as after "Take the list of revision N"
// of its list, shows above, so the words of the server stay in view
// (ADR-040.6).
export function refusalAbove(state: ListsState): ListRefusal | null {
  const refusal = state.refusal
  if (refusal === null || refusal.key === null) return refusal
  const key = refusal.key
  const named = state.specs.some((spec) => rowsOf(state, spec.name).some((row) => row.key === key))
  return named ? null : refusal
}

// The save that "Save changes" starts, or null where the draft cannot save:
// no change, no tag, or a conflict that waits for a pick.
export function startListsSave(state: ListsState, random?: Random): ListsSave | null {
  const request = requestOf(state, random)
  if (request === null) return null
  const { body, key, etag } = request
  return { state: { ...state, pending: { key, body }, refusal: null, stale: false }, body, key, etag }
}

// The dry run that the review sends as it opens: the body, the key and the
// tag that the save sends then (ADR-036). It keeps its key in `checked`, and
// never in `pending`. Its answer takes the place of an older refusal.
export function startListsCheck(state: ListsState, random?: Random): ListsSave | null {
  const request = requestOf(state, random)
  if (request === null) return null
  const { body, key, etag } = request
  return { state: { ...state, checked: { key, body }, refusal: null, stale: false }, body, key, etag }
}

// The answer of the check, with the key of the entry that a refusal names by
// its place in a sent list, or null. A 404 or a 405 means that the server has
// no dry run, and gives no check (ADR-036.6).
export function listsCheckOf(
  check: ListsSave,
  result: Result<CheckedChange>,
): { check: CheckedState | null; key: string | null } {
  const { file } = check.state
  // A field is a single setting of blocking.toml, and clients.toml has none.
  const checked = checkOutcome("blocking", result)
  const outcome = file === "clients" && checked?.kind === "refused" ? { ...checked, field: null } : checked
  if (outcome?.kind !== "refused" || result.ok) return { check: outcome, key: null }
  return { check: outcome, key: entryOfProblem(result.problem, sentLists(check), `${file}.toml`)?.key ?? null }
}

// The state after the review closed with no save. A refusal of the check
// that names an entry becomes the refusal of the page, so the row of that
// entry shows the words of the server (ADR-040.6).
export function afterCheckClosed(state: ListsState, check: { check: Check; key: string | null } | null): ListsState {
  // The stale line belongs to the review, so it goes with it.
  const closed = { ...state, stale: false }
  if (check?.check.kind !== "refused" || check.key === null) return closed
  return { ...closed, refusal: { problem: check.check.problem, key: check.key } }
}

// The state after the outcome of a save, and the notices. It starts from the
// state that the save sent. What reads again is the mutation's (lists-save.ts).
export function afterListsSave(
  state: ListsState,
  save: ListsSave,
  outcome: SaveOutcome,
): { state: ListsState; notices: Notice[] } {
  const pending = pendingAfter(outcome, state.pending)
  // Each outcome of a save removes the check (ADR-036.2).
  const known = { ...state, pending, unknown: false, checked: null }
  switch (outcome.kind) {
    case "saved": {
      // The saved lists are the new bases, so the read again shows no change.
      const lists = Object.fromEntries(
        Object.entries(state.lists).map(([name, draft]) => [name, { ...EMPTY, base: draft.list, list: draft.list }]),
      )
      const saved = { ...known, lists, etag: undefined, revision: outcome.revision }
      const phrase = { key: "settings.savedAs", values: { revision: outcome.revision } }
      return { state: saved, notices: [{ kind: "saved", phrase, revision: outcome.revision }] }
    }
    case "conflict":
      return { state: { ...known, stale: true }, notices: [] }
    case "refused": {
      // A replay holds the first refusal in its detail, and names no place.
      const entry = outcome.replay ? null : entryOfProblem(outcome.problem, sentLists(save), `${state.file}.toml`)
      return {
        state: { ...known, refusal: { problem: outcome.problem, key: entry?.key ?? null } },
        notices: [],
      }
    }
    case "unknown":
      return { state: { ...state, pending, unknown: true, checked: null }, notices: [] }
    case "failed":
      // A body over the limit of the route shows above the list, and the
      // review stays open (ADR-040).
      if (outcome.problem.status === 413) {
        return {
          state: { ...state, pending, checked: null, refusal: { problem: outcome.problem, key: null } },
          notices: [],
        }
      }
      return {
        state: { ...state, pending, checked: null },
        notices: [{ kind: "failed", problem: outcome.problem }],
      }
    case "aborted":
      return { state, notices: [] }
  }
}

// A read that lands while the review is open runs the check again, where the
// draft can save. Else the run of the check ends (ADR-036.9).
export function checkAfterRead(reviewing: boolean, state: ListsState): boolean {
  return reviewing && requestOf(state) !== null
}

// The body, the key and the tag of a save or a check, or null where the
// draft cannot save. The key of the pending save comes first while its body
// is the same, then the key of the check, else a new key.
function requestOf(state: ListsState, random?: Random): { body: ListsBody; key: string; etag: string } | null {
  if (state.etag === undefined || waitingLists(state).length > 0) return null
  const body: ListsBody = {}
  for (const spec of state.specs) {
    if (entryChanges(state, spec.name).length > 0) body[spec.name] = plainEntries(state.lists[spec.name]?.list ?? [])
  }
  if (Object.keys(body).length === 0) return null
  const checked = state.checked !== null && sameValue(state.checked.body, body) ? state.checked.key : null
  const pending = state.pending !== null && sameValue(state.pending.body, body) ? state.pending.key : null
  return { body, key: pending ?? checked ?? keyFor(null, body, random), etag: state.etag }
}

// An edit of one list. The refusal goes, because it was about the body that
// the save sent. An edit that leaves the list with no change ends its
// conflict too, because nothing waits for a pick: the list takes the read
// that waited (ADR-043).
function edit(state: ListsState, name: string, change: Partial<ListDraft>): ListsState {
  const draft = { ...(state.lists[name] ?? EMPTY), ...change }
  const next = { ...state, lists: { ...state.lists, [name]: draft }, refusal: null }
  if (listEdited(next, name) || draft.theirs === null) return next
  return afterWait({ ...next, lists: { ...next.lists, [name]: readOf(draft.theirs) } }, draft.theirs)
}

// The state after the conflict of a list ended. Where no list waits any
// more, the tag of the read comes with it (ADR-043).
function afterWait(state: ListsState, theirs: Theirs): ListsState {
  if (waitingLists(state).length > 0) return state
  const tagged = { ...state, etag: theirs.etag, revision: theirs.revision }
  return edited(tagged) ? tagged : { ...tagged, ...CLEAN }
}

// A list that takes the read that waited, with the keys of that read.
function readOf(theirs: Theirs): ListDraft {
  const base = theirs.list.map((entry, index) => ({ key: theirs.keys[index] ?? "", entry }))
  return { ...EMPTY, base, list: base }
}

// The keys of a read: each entry that equals an entry of the old base by
// value takes its key, each base entry once and in order. The rest take new
// keys.
function keysByValue(base: readonly Keyed[], read: readonly Entry[], next: () => string): string[] {
  const free = [...base]
  return read.map((entry) => {
    const at = free.findIndex((item) => sameEntries([item.entry], [entry]))
    return at === -1 ? next() : (free.splice(at, 1)[0]?.key ?? next())
  })
}

// The state of a draft that a read or a pick left with no edit: the lines of
// the last save and of the check go with the edits.
const CLEAN = {
  pending: null,
  unknown: false,
  stale: false,
  refusal: null,
  checked: null,
} satisfies Partial<ListsState>

// The keyed lists that the save or the check sent: the entries of the draft
// when it started, in the order of the body.
function sentLists(save: ListsSave): Record<string, Keyed[]> {
  return Object.fromEntries(
    Object.entries(save.body).map(([name, entries]) => {
      const list = save.state.lists[name]?.list ?? []
      return [name, entries.map((entry, index) => ({ key: list[index]?.key ?? "", entry }))]
    }),
  )
}

function listEdited(state: ListsState, name: string): boolean {
  return entryChanges(state, name).length > 0
}

function edited(state: ListsState): boolean {
  return state.specs.some((spec) => listEdited(state, spec.name))
}

function placeIn(base: readonly Keyed[], key: string): number {
  const place = base.findIndex((item) => item.key === key)
  return place === -1 ? Number.POSITIVE_INFINITY : place
}
