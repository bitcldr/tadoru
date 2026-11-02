// The rows of the review of a records draft: one row for each change, with
// its verb, the record relative to the apex, and what an edit changes. The
// design is in docs/06-serve/01-zones.md, under "Change the records". The
// component calls `t` with the verb, so this file gives no English.
import { editedData, editId, type RecordsDraft, setKey, ttlId } from "./records-draft.ts"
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
// With `absolute`, the name stays whole, so a new record shows the name that
// the server gets. A line that does not read stays as it is.
export function shownRecord(line: string, apex: string, absolute = false): string {
  const match = LINE.exec(line)
  if (match === null) return line
  const [, owner = "", ttl, recordClass = "", type = "", data = ""] = match
  const shownType = recordClass.toUpperCase() === "IN" ? type : `${recordClass} ${type}`
  return [absolute ? owner : relativeOwner(owner, apex), ...(ttl === undefined ? [] : [ttl]), shownType, data].join(" ")
}

// A set in the words of the table: "www A".
export function shownSet(set: { owner: string; type: string }, apex: string): string {
  return `${relativeOwner(set.owner, apex)} ${set.type}`
}

// One row for each change of a record, then one row for the new TTL of each
// set, as the body sends them.
export function reviewRows(draft: RecordsDraft, apex: string): ReviewRow[] {
  const records = draft.edits.map((edit) => {
    const base = { id: editId(edit), verb: VERBS[edit.kind], data: null, ttl: null }
    if (edit.kind === "add") return { ...base, record: shownRecord(edit.line, apex, true) }
    if (edit.kind !== "edit") return { ...base, record: shownRecord(edit.line, apex) }
    return { ...base, record: shownRecord(edit.old, apex), data: editedData(edit) }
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

// The flags of the footer of the review in the form drawer. The review opens
// from the save bar and holds no change of its own, so it is never edited:
// "Back" and each close by the user close it at once, and the draft stays on
// the page. While the save sends, nothing closes it.
export function reviewFooter(saving: boolean): { edited: false; sending: boolean } {
  return { edited: false, sending: saving }
}
