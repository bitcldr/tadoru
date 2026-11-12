// The rows of the review of a records draft: one row for each change, with
// its verb, the record relative to the apex, and what an edit changes. The
// design is in docs/06-serve/01-zones.md, under "Change the records". The
// component calls `t` with the verb, so this file gives no English.
import { notesAfter, notesOfLine } from "./notes.ts"
import {
  addNames,
  editedData,
  sameRecord,
  editId,
  type NoteChange,
  notesOfEdit,
  type RecordEdit,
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
  // The comment and the expiry time that the change gives its record, where
  // they change: a value, or null for a clear. Absent where they stay.
  notes?: { comment?: string | null; expiresAt?: number | null }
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

// The verb of a change of the notes alone, by what it changes.
function notesVerb(notes: NoteChange): string {
  if (notes.comment !== undefined && notes.expires_at !== undefined) return "zones.notes.reviewBoth"
  return notes.comment !== undefined ? "zones.notes.reviewComment" : "zones.notes.reviewExpiry"
}

// The notes that the review shows for a change: those that differ from the
// read. An add shows each of its own. An edit of data carries the notes of
// the old record, so it shows only those that the user changed.
function shownNotes(edit: RecordEdit, read: RecordsRead | null): ReviewRow["notes"] {
  const notes = notesOfEdit(edit)
  if (edit.kind !== "edit") return notes === undefined ? undefined : { ...notesShown(notes) }
  // New data that another served record has: that record keeps its notes.
  const onto = (read?.lines ?? []).some(
    (line) => !line.off && line.record !== edit.old && sameRecord(edit.line, line.record),
  )
  if (onto) return undefined
  // An edit of data with no notes gives the new line none, so a comment of
  // the old record shows as cleared (review RN4-A-001).
  const old = notesOfLine(read?.lines.find((line) => line.record === edit.old))
  const now = notesAfter(old, notes, true)
  const shown: ReviewRow["notes"] = {}
  if (now.comment !== old.comment) shown.comment = now.comment
  if (now.expiresAt !== old.expiresAt) shown.expiresAt = now.expiresAt
  return Object.keys(shown).length === 0 ? undefined : shown
}

function notesShown(notes: NoteChange): NonNullable<ReviewRow["notes"]> {
  const shown: NonNullable<ReviewRow["notes"]> = {}
  if (notes.comment !== undefined) shown.comment = notes.comment
  if (notes.expires_at !== undefined) shown.expiresAt = notes.expires_at
  return shown
}

// The key of the help of the review. A draft of changes of comments and
// expiry times alone keeps the serial, so its help does not say that the
// serial moves (review RN4-A-004).
export function reviewHelpKey(draft: RecordsDraft): string {
  const notesAlone =
    draft.edits.length > 0 &&
    draft.ttls.length === 0 &&
    draft.replaces.length === 0 &&
    draft.edits.every((edit) => edit.kind === "notes")
  return notesAlone ? "zones.edit.reviewHelpNotes" : "zones.edit.reviewHelp"
}

// A set in the words of the table: the name www and the type A.
export function shownSet(set: { owner: string; type: string }, apex: string): RecordParts {
  return { owner: relativeOwner(set.owner, apex), ttl: "", type: set.type, data: "" }
}

// One row for each change of a record, then one row for the new TTL of each
// set, then one row for each replace of a set, as the body sends them.
// `read` is the latest read of the records, for the records that a replace
// removes (docs/06-serve/05-replace-and-notes.md).
export function reviewRows(draft: RecordsDraft, apex: string, read: RecordsRead | null = null): ReviewRow[] {
  const records = draft.edits.map((edit): ReviewRow => {
    const verb = edit.kind === "notes" ? notesVerb(edit.notes) : VERBS[edit.kind]
    const base = { id: editId(edit), verb, data: null, ttl: null }
    const notes = shownNotes(edit, read)
    const shown = notes === undefined ? {} : { notes }
    if (edit.kind === "add") return { ...base, record: splitRecord(edit.line, null), ...shown }
    if (edit.kind !== "edit") return { ...base, record: splitRecord(edit.line, apex), ...shown }
    return { ...base, record: splitRecord(edit.old, apex), data: editedData(edit), ...shown }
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
