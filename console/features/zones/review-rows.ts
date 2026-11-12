// The rows of the review of a records draft: one row for each change, with
// its verb, the record relative to the apex, and what an edit changes. The
// design is in docs/06-serve/01-zones.md, under "Change the records". The
// component calls `t` with the verb, so this file gives no English.
import {
  addNames,
  editedData,
  editId,
  replacedLines,
  replaceId,
  replaceWhole,
  type RecordsDraft,
  type RecordsRead,
  setKey,
  setOfLine,
  ttlId,
} from "./records-draft.ts"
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
  // A replace: the loaded records that leave, relative to the apex, and the
  // lines under them. Where none leaves, `note` is `none` where the zone
  // serves no other record of the set, and `noneLoaded` where the records of
  // the set stay by changes of their own. `more` says that the set can run on
  // to a page that is not loaded, whose records can leave too.
  replace?: { leaves: RecordParts[]; note: "none" | "noneLoaded" | null; more: boolean }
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
// set, then one row for each replace of a set, as the body sends them.
// `read` is the latest read of the records, for the records that a replace
// removes (docs/06-serve/05-replace-and-notes.md).
export function reviewRows(draft: RecordsDraft, apex: string, read: RecordsRead | null = null): ReviewRow[] {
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
  const leaving = replacedLines(draft, read)
  const replaces = draft.replaces.map((entry): ReviewRow => {
    const set = setKey(entry.owner, entry.type)
    const leaves = leaving.filter((line) => setOfLine(line.record) === set)
    const whole = read !== null && replaceWhole(read, set)
    // The served lines of the set that no add keeps: rows with a change of
    // their own, such as a removal, are served until the save.
    const others = (read?.lines ?? []).filter(
      (line) => !line.off && setOfLine(line.record) === set && !addNames(draft, line.record),
    )
    return {
      id: replaceId(set),
      verb: "zones.replaceSet.reviewVerb",
      record: shownSet(entry, apex),
      data: null,
      ttl: null,
      replace: {
        leaves: leaves.map((line) => splitRecord(line.record, apex)),
        note: leaves.length > 0 ? null : whole && others.length === 0 ? "none" : "noneLoaded",
        more: !whole,
      },
    }
  })
  return [...records, ...sets, ...replaces]
}
