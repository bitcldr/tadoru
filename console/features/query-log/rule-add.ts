// "Allow this name" and "Block this name" in the path panel: which row offers
// which, and the save of the one name. The save goes through the draft of the
// lists of blocking.toml (lib/drafts/lists-draft.ts) and the mutation of
// lib/drafts/lists-save.ts, so the tag, the key and the outcomes are those of
// the Rules page. The design is in docs/02-monitor/03-query-log.md.

import type { Problem } from "../../lib/api/problem.ts"
import type { Query } from "../../lib/api/queries.ts"
import type { Pending } from "../../lib/drafts/draft.ts"
import type { Random } from "../../lib/drafts/key.ts"
import { type Entry, keyMaker } from "../../lib/drafts/list-changes.ts"
import { listsOfRead } from "../../lib/drafts/lists-read.ts"
import {
  addEntry,
  afterListsSave,
  initialLists,
  type ListSpec,
  type ListsBody,
  type ListsSave,
  startListsSave,
  withListsRead,
} from "../../lib/drafts/lists-draft.ts"
import type { SaveOutcome } from "../../lib/drafts/save.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import { takesDone } from "../../lib/form-close.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { present } from "../../lib/query-rows.ts"
import { canWrite, type Role } from "../../lib/session/store.ts"

export type RuleList = "block" | "allow"

export type RuleAction = { list: RuleList; name: string }

// The two lists of names of blocking.toml. A save sends only the list that
// changed.
const SPECS: readonly ListSpec[] = (["block", "allow"] as const).map((name) => ({
  name,
  nameOf: (entry: Entry) => nameOf(entry),
  moves: false,
}))

// The rule that a row offers to the role of the session, or none. Only a
// role that may write gets one (ADR-007). A blocked row offers to allow the
// name that matched. In an alias chain, the dialog takes the name that
// matched, because allowing the name that was asked for does not clear a
// block further along the chain. A built-in answer of the server, such as the
// canary name, has no rule to cancel. Any other query that blocking tested
// offers to block its name. An update, a row with no name, the root name, and
// a query that blocking skipped (bypassed, disabled or group-off) offer
// nothing.
export function ruleActionOf(row: Query, role: Role | null): RuleAction | null {
  if (role === null || !canWrite(role) || row.kind === "update" || !named(row.name)) return null
  if (row.source !== "blocked") return SKIPPED.has(row.policy) ? null : { list: "block", name: row.name }
  if (row.block_origin === "canary" || row.block_origin === "private-relay") return null
  const name = present(row.block_name) ? row.block_name : row.name
  return named(name) ? { list: "allow", name } : null
}

// The policies under which blocking tested nothing, so a block rule would
// not have changed this answer.
const SKIPPED: ReadonlySet<string> = new Set(["bypassed", "disabled", "group-off"])

function named(name: string | null | undefined): name is string {
  return present(name) && name !== "."
}

// What the query of blocking.toml gives the dialog. `floor` is the time of
// the open, or of the last conflict: only a read at or after it counts, so the
// tag is never one that another page left in the cache, or one that a
// conflict proved old. A read that runs waits. A failed read shows its
// problem, also where an older read is in the cache. With no read that counts
// and none running, the next click reads again.
export type RuleRead<T> =
  { kind: "ready"; read: T } | { kind: "waiting" } | { kind: "failed"; problem: Problem } | { kind: "missing" }

export function ruleRead<T>(
  query: { data: T | undefined; dataUpdatedAt: number; error: Problem | null; isFetching: boolean },
  floor: number,
): RuleRead<T> {
  if (query.isFetching) return { kind: "waiting" }
  if (query.error !== null) return { kind: "failed", problem: query.error }
  if (query.data !== undefined && query.dataUpdatedAt >= floor) return { kind: "ready", read: query.data }
  return { kind: "missing" }
}

// What a click on "Add" does. `openedAt` is the time of the open of the
// form, or null while it is closed or slides out. A click while the form is
// closed does nothing. Without a read that counts, the click reads again.
// Else it sends the name.
export function ruleAddStep(openedAt: number | null, read: RuleRead<unknown>): "ignore" | "readAgain" | "send" {
  if (!takesDone(openedAt !== null)) return "ignore"
  return read.kind === "ready" ? "send" : "readAgain"
}

// The stamp of the next open of the form, after the stamp of the last one.
// It is a count that only grows, not the time, so two opens in the same
// millisecond get two stamps, and a save of the first never counts as a save
// of the second.
// The time of the clock in milliseconds, for the floor of a read. It sits
// outside the component, so the time is read in an event handler only.
export function clockNow(): number {
  return Date.now()
}

export function nextOpen(last: number): number {
  return last + 1
}

// True where the outcome of a save changes the form: the save started in
// the open that is still on screen. A save of an earlier open, or one that
// ends after a close, only shows its toast.
export function settlesHere(sentIn: number | null, current: number | null): boolean {
  return sentIn !== null && sentIn === current
}

// True while the save of this open runs, so nothing closes the form. A save
// that an earlier open started (`sentFor`) does not hold a new open: the back
// gesture of a phone closes a form even during its save, and the user can
// open it again.
export function ruleSending(saving: boolean, sentFor: number | null, openedAt: number | null): boolean {
  return saving && openedAt !== null && sentFor === openedAt
}

// The names that the dialog cannot take, and those of the other list, from
// the settings of a read of blocking.toml.
export function ruleNames(
  settings: Readonly<Record<string, unknown>>,
  list: RuleList,
): { taken: string[]; other: string[] } {
  const lists = listsOfRead(SPECS, settings)
  const other = list === "block" ? "allow" : "block"
  return { taken: (lists[list] ?? []).map(nameOf), other: (lists[other] ?? []).map(nameOf) }
}

// The save of one name: the list of the read with the name at its end, the
// tag of the read, and the key of the pending save where the body is the
// same (ADR-023). Null where the read gave no tag.
export function startRuleAdd(
  read: { settings: Readonly<Record<string, unknown>>; etag: string | undefined },
  list: RuleList,
  entry: Entry,
  pending: Pending<ListsBody> | null,
  random?: Random,
): ListsSave | null {
  const next = keyMaker("name")
  const state = withListsRead(initialLists(SPECS, "blocking"), listsOfRead(SPECS, read.settings), read.etag, next).state
  return startListsSave({ ...addEntry(state, list, entry, next), pending }, random)
}

// What the dialog does after the outcome of a save. `pending` is the save
// whose key the next save of the same body takes. `line` and `refusal` show
// in the dialog. A conflict reads the file again (`readAgain`): the dialog
// raises its floor to the time of the conflict, and the next "Add" sends the
// name on top of the new read.
export type RuleStep = {
  close: boolean
  readAgain: boolean
  pending: Pending<ListsBody> | null
  line: Phrase | null
  refusal: Problem | null
  notices: Notice[]
}

export function afterRuleAdd(start: ListsSave, outcome: SaveOutcome, list: RuleList, name: string): RuleStep {
  const after = afterListsSave(start.state, start, outcome)
  const step: RuleStep = {
    close: false,
    readAgain: false,
    pending: after.state.pending,
    line: null,
    refusal: null,
    notices: [],
  }
  switch (outcome.kind) {
    case "saved": {
      const phrase = { key: `queries.rule.saved.${list}`, values: { name, revision: outcome.revision } }
      return { ...step, close: true, notices: [{ kind: "saved", phrase, revision: outcome.revision }] }
    }
    case "conflict":
      return { ...step, readAgain: true, line: { key: "queries.rule.line.stale", values: {} } }
    case "unknown":
      return { ...step, line: { key: `queries.rule.unknown.${list}`, values: {} } }
    case "refused":
    case "failed":
      return { ...step, refusal: after.state.refusal?.problem ?? null, notices: after.notices }
    case "aborted":
      return step
  }
}

function nameOf(entry: Entry): string {
  return typeof entry.name === "string" ? entry.name : ""
}
