// The rows of the review of a records draft: one row for each change, with
// its verb, the record relative to the apex, and what an edit changes. The
// design is in docs/06-serve/01-zones.md, under "Change the records". The
// component calls `t` with the verb, so this file gives no English.
import { editedParts, editId, type RecordsDraft } from "./records-draft.ts"
import { relativeOwner } from "./view.ts"

export type ReviewRow = {
  id: string
  verb: string
  // The record as the user knows it: the name relative to the apex, the TTL
  // where the line has one, the type and the data.
  record: string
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

// owner, an optional TTL, class, type and data. A new record can have no TTL.
const LINE = /^(\S+)\s+(?:(\d+)\s+)?(\S+)\s+(\S+)\s+(\S.*?)\s*$/s

// The record of a line in the words of the table: "www 300 A 192.168.1.10".
// A line that does not read stays as it is.
export function shownRecord(line: string, apex: string): string {
  const match = LINE.exec(line)
  if (match === null) return line
  const [, owner = "", ttl, recordClass = "", type = "", data = ""] = match
  const shownType = recordClass.toUpperCase() === "IN" ? type : `${recordClass} ${type}`
  return [relativeOwner(owner, apex), ...(ttl === undefined ? [] : [ttl]), shownType, data].join(" ")
}

export function reviewRows(draft: RecordsDraft, apex: string): ReviewRow[] {
  return draft.edits.map((edit) => {
    const base = { id: editId(edit), verb: VERBS[edit.kind], data: null, ttl: null }
    if (edit.kind !== "edit") return { ...base, record: shownRecord(edit.line, apex) }
    return { ...base, record: shownRecord(edit.old, apex), ...editedParts(edit) }
  })
}
