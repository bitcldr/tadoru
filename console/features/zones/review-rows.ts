// The rows of the review of a records draft: one row for each change, with
// its verb, the record relative to the apex, and what an edit changes. The
// design is in docs/06-serve/01-zones.md, under "Change the records". The
// component calls `t` with the verb, so this file gives no English.
import { editedData, editId, type RecordsDraft, setKey, ttlId } from "./records-draft.ts"
import { type RecordParts, relativeOwner, splitRecord } from "../../lib/record-line.ts"

export type ReviewRow = {
  id: string
  verb: string
  // The record as the user knows it, in parts that each take a label: the
  // name relative to the apex, the TTL where the line has one, the type and
  // the data. A set has no TTL and no data here.
  record: RecordParts
  // What an edit changes, or null where it stays.
  data: string | null
  ttl: number | null
}

const VERBS = {
  add: "zones.edit.reviewAdd",
  remove: "zones.edit.reviewRemove",
  turnOff: "zones.edit.reviewTurnOff",
  turnOn: "zones.edit.reviewTurnOn",
  edit: "zones.edit.reviewChange",
} as const

// A set in the words of the table: the name www and the type A.
export function shownSet(set: { owner: string; type: string }, apex: string): RecordParts {
  return { owner: relativeOwner(set.owner, apex), ttl: "", type: set.type, data: "" }
}

// One row for each change of a record, then one row for the new TTL of each
// set, as the body sends them.
export function reviewRows(draft: RecordsDraft, apex: string): ReviewRow[] {
  const records = draft.edits.map((edit) => {
    const base = { id: editId(edit), verb: VERBS[edit.kind], data: null, ttl: null }
    if (edit.kind === "add") return { ...base, record: splitRecord(edit.line, null) }
    if (edit.kind !== "edit") return { ...base, record: splitRecord(edit.line, apex) }
    return { ...base, record: splitRecord(edit.old, apex), data: editedData(edit) }
  })
  const sets = draft.ttls.map((entry) => ({
    id: ttlId(setKey(entry.owner, entry.type)),
    verb: "zones.edit.reviewSetTtl",
    record: shownSet(entry, apex),
    data: null,
    ttl: entry.ttl,
  }))
  return [...records, ...sets]
}
