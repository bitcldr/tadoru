// The draft of a change of the records of a zone: what the user added,
// removed, edited, turned off and turned on, before one review sends it as
// one request. From the draft come the body of POST /api/zones/{id}/records,
// the change that a refusal names, and the key. The design is in
// docs/06-serve/01-zones.md, under "Change the records" (ADR-038), and the
// replace of a set in docs/06-serve/05-replace-and-notes.md (ADR-074).
import type { Problem } from "../../lib/api/problem.ts"
import type { NoteItem, RecordChange, RecordLine, ReplaceItem, SetTtl } from "../../lib/api/zones.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { Pending } from "../../lib/drafts/draft.ts"
import { keyFor, type Random } from "../../lib/drafts/key.ts"
import { type NoteFields, noteChange, notesOfLine } from "./notes.ts"
import { sameValue } from "../../lib/drafts/values.ts"
import { aplItemsOf } from "./record-forms.ts"
import { dataWords } from "./record-text.ts"
import { ipv6 } from "./value-checks.ts"
import { type RecordParts, relativeOwner } from "../../lib/record-line.ts"

// The comment and the expiry time that a change gives one record. A field
// that stays is absent, a cleared one is null, and a new one is its value. On
// an add and an edit of data, the notes hold each value of the new line,
// because a new line has none (ADR-074 points 3 and 4).
export type NoteChange = { comment?: string | null; expires_at?: number | null }

// One thing that the user did to one record. `line` of a row is the record
// as the server gave it, with every name absolute, so the server finds the
// record. An edit keeps the old line and the line with the new data. The TTL
// of a set is not a change of one record, so it is an entry of its own in
// `ttls` (ADR-038). The comment and the expiry time ride on the change that
// names their record, and `notes` is a change of them alone (ADR-074).
export type RecordEdit =
  | { kind: "add"; line: string; notes?: NoteChange }
  | { kind: "remove"; line: string }
  | { kind: "turnOff"; line: string; notes?: NoteChange }
  | { kind: "turnOn"; line: string; notes?: NoteChange }
  | { kind: "edit"; old: string; line: string; notes?: NoteChange }
  | { kind: "notes"; line: string; notes: NoteChange }

export type RecordsDraft = {
  edits: readonly RecordEdit[]
  // The new TTL of each set, one entry for each set, by setKey. A removal or
  // a turn off of a record of the set leaves the entry alone.
  ttls: readonly SetTtl[]
  // The sets whose served records leave, one entry for each set, by setKey.
  // Each one has at least one add of its set in `edits` (ADR-074 point 1).
  replaces: readonly ReplaceItem[]
  // The save whose outcome is not known yet. A save of the same body sends
  // the same key (ADR-023).
  pending: Pending<RecordChange> | null
}

// The fields of the Add record and Edit dialogs, as the user typed them.
export type RecordFields = { name: string; type: string; ttl: string; data: string }

export type RecordFieldErrors = Partial<Record<keyof RecordFields, Phrase>>

// The most lines and items of all seven lists that one request takes (413
// `too-many-lines`).
export const MAX_RECORD_LINES = 1000

// The longest TTL, from RFC 2181 section 8.
const MAX_TTL = 2_147_483_647

// The types that the server writes, SOA left out: a change of records refuses
// it. An ANAME changes through an edit of the zone file.
export const RECORD_TYPES = [
  "A",
  "AAAA",
  "CNAME",
  "MX",
  "TXT",
  "NS",
  "PTR",
  "SRV",
  "CAA",
  "DS",
  "DNAME",
  "HINFO",
  "RP",
  "NAPTR",
  "APL",
  "TLSA",
  "SSHFP",
  "SVCB",
  "HTTPS",
  "URI",
  "DHCID",
] as const

// The place of each name in the data of a type, by the words of the data.
// The server reads a line with no origin, so such a name needs its final dot.
const NAME_FIELDS: Readonly<Record<string, number>> = { NS: 0, CNAME: 0, DNAME: 0, PTR: 0, MX: 1, SRV: 3 }

// An example of the data of each common type, for the help text of Data.
// A name in an example is under the apex. A type with no example gets a
// help text with none.
export function dataExample(type: string, apex: string): string | null {
  const zone = apex.endsWith(".") ? apex : `${apex}.`
  switch (type) {
    case "A":
      return "192.168.1.10"
    case "AAAA":
      return "2001:db8::10"
    case "CNAME":
    case "PTR":
      return `nas.${zone}`
    case "NS":
      return `ns.${zone}`
    case "MX":
      return `10 mail.${zone}`
    case "SRV":
      return `0 5 5060 sip.${zone}`
    case "TXT":
      return '"v=spf1 -all"'
    case "CAA":
      return '0 issue "letsencrypt.org"'
    default:
      return null
  }
}

// True for a type whose data holds a name that needs its final dot.
export function holdsName(type: string): boolean {
  return NAME_FIELDS[type] !== undefined
}

// owner, TTL, class, type and data, as the server writes a line.
const LINE = /^(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S.*?)\s*$/s

// The owner and the type of a new line, which can have no TTL.
const ADD_LINE = /^(\S+)\s+(?:\d+\s+)?\S+\s+(\S+)\s/s

// The owner, the TTL where it has one, the type and the data of a new line.
const ADD_PARTS = /^(\S+)\s+(?:(\d+)\s+)?\S+\s+(\S+)\s+(\S.*?)\s*$/s

// The data of the line of an edit, which has no TTL: owner, class, type, data.
const NEW_LINE = /^\S+\s+\S+\s+\S+\s+(\S.*?)\s*$/s

export function emptyDraft(): RecordsDraft {
  return { edits: [], ttls: [], replaces: [], pending: null }
}

// The record that an edit acts on, or null for a new record.
export function targetOf(edit: RecordEdit): string | null {
  switch (edit.kind) {
    case "add":
      return null
    case "edit":
      return edit.old
    default:
      return edit.line
  }
}

// One id for each edit: a row has one edit at most, and a new record is its
// line.
export function editId(edit: RecordEdit): string {
  const target = targetOf(edit)
  return target === null ? `add ${edit.line ?? ""}` : `row ${target}`
}

// The draft with this edit. A second edit of a row takes the place of the
// first, and the same new record comes once.
// A second edit takes the place of the first in the list, so the order of the
// body stays, and the same edit again gives the same draft. A turn off or a
// turn on takes the comment and the expiry time of the change that it
// replaces, and a removal drops them, because the record leaves (ADR-074).
// A turn off or on after an edit of data drops the edit with its notes: it
// names the old record, which keeps the notes of the read.
export function withEdit(draft: RecordsDraft, edit: RecordEdit): RecordsDraft {
  const id = editId(edit)
  const at = draft.edits.findIndex((other) => editId(other) === id)
  if (at === -1) return { ...draft, edits: [...draft.edits, edit] }
  const old = draft.edits[at]
  const kept =
    (edit.kind === "turnOff" || edit.kind === "turnOn") && edit.notes === undefined && old !== undefined
      ? notesOfEdit(old)
      : undefined
  const next = kept === undefined || old?.kind === "edit" ? edit : { ...edit, notes: kept }
  if (sameValue(old, next)) return draft
  return { ...draft, edits: draft.edits.map((other, index) => (index === at ? next : other)) }
}

// The draft with an add of each line that another page handed on, such as "Add to a zone" of the
// DNS client (ADR-080). A line that the draft adds already comes once, so the same lines twice
// give the same draft. The review and the refusals of the server judge each line.
export function withAdds(draft: RecordsDraft, lines: readonly string[]): RecordsDraft {
  return lines.reduce((next, line) => withEdit(next, { kind: "add", line }), draft)
}

// The comment and the expiry time that a change gives its record.
export function notesOfEdit(edit: RecordEdit): NoteChange | undefined {
  return edit.kind === "remove" ? undefined : edit.notes
}

// The draft after "Edit comment" of a row: a change of its comment and expiry
// time alone (ADR-074 point 6). It never changes the data of the row or the
// TTL of its set, so a row that another change turned on since keeps its
// TTL. The notes ride on the change that the draft holds for the row: a turn
// on or off, an edit of data, whose notes hold each value of its new line,
// or a change of the notes alone. A removal takes none, because the record
// leaves. Notes equal to the read drop a change of the notes alone.
export function withRowNotes(draft: RecordsDraft, row: RecordLine, fields: NoteFields): RecordsDraft {
  const id = `row ${row.record}`
  const had = draft.edits.find((other) => editId(other) === id)
  if (had?.kind === "remove") return draft
  const read = notesOfLine(row)
  let next: RecordEdit | null
  if (had?.kind === "edit") {
    const full = noteChange(read, fields, true)
    next = full === undefined ? { kind: "edit", old: had.old, line: had.line } : { ...had, notes: full }
  } else {
    const change = noteChange(read, fields, false)
    if (had?.kind === "turnOn" || had?.kind === "turnOff") {
      next =
        change === undefined ? { kind: had.kind, line: had.line } : { kind: had.kind, line: had.line, notes: change }
    } else {
      next = change === undefined ? null : { kind: "notes", line: row.record, notes: change }
    }
  }
  if (next === null) return had === undefined ? draft : withoutEdit(draft, id)
  if (had === undefined) return withEdit(draft, next)
  if (sameValue(had, next)) return draft
  return { ...draft, edits: draft.edits.map((other) => (editId(other) === id ? next : other)) }
}

// The id of the entry of the TTL of a set, for "Undo" and for a refusal.
export function ttlId(set: string): string {
  return `ttl ${set}`
}

// The draft with the TTL that the Edit dialog gives the set of `line`. An
// empty TTL, or the TTL that the set has on the server, removes the entry.
// So does the TTL that the adds of a replaced set give it already, because
// the server gives the set that TTL with no entry (ADR-074).
export function withSetTtl(draft: RecordsDraft, line: string, ttl: string): RecordsDraft {
  const match = LINE.exec(line)
  if (match === null) return draft
  const [, owner = "", serverTtl = "", , type = ""] = match
  const set = setKey(owner, type)
  const at = draft.ttls.findIndex((entry) => setKey(entry.owner, entry.type) === set)
  const seconds = ttl.trim() === "" ? Number(serverTtl) : Number(ttl.trim())
  if (seconds === Number(serverTtl) || seconds === replacedTtl(draft, owner, type)) {
    return at === -1 ? draft : { ...draft, ttls: draft.ttls.filter((_, index) => index !== at) }
  }
  // A new TTL of a set takes the place of its old one, so the order of the
  // body stays, and the same TTL again gives the same draft.
  if (at === -1) return { ...draft, ttls: [...draft.ttls, { owner, type, ttl: seconds }] }
  if (draft.ttls[at]?.ttl === seconds) return draft
  const entry = { ...draft.ttls[at], owner, type, ttl: seconds }
  return { ...draft, ttls: draft.ttls.map((other, index) => (index === at ? entry : other)) }
}

// The draft after "Add to changes" in the Edit dialog of a row: the change
// of its data, its comment and expiry time, and the TTL of its set. Data that
// is the same as on the server drops an edit of the data that the row had.
// New data carries each note to the new line, because the new line has none.
// A change of the notes alone is the edit `notes`, and notes equal to the
// read drop it. `notes` is null where the dialog changes no note, as for a
// row that leaves with a replace. A record that is off has no edit, because a
// removal of its line and an add of a served line turn it on.
export function withRowDialog(
  draft: RecordsDraft,
  row: RecordLine,
  data: string,
  ttl: string,
  notes: NoteFields | null = null,
  read: RecordsRead | null = null,
): RecordsDraft {
  if (row.off) return draft
  const id = `row ${row.record}`
  const had = draft.edits.find((other) => editId(other) === id)
  const edit = editOfRow(row.record, data)
  // New data that another served record of the read has already: the add is
  // in effect, and that record keeps its own notes, so nothing is carried
  // onto it (review RN4-A-006).
  const onto = edit !== null && editOnto(edit, read?.lines ?? [])
  const next = onto && edit !== null ? edit : rowChange(row, had, edit, notes)
  let edited = draft
  if (next === null && had !== undefined) edited = withoutEdit(draft, id)
  else if (next !== null && had === undefined) edited = withEdit(draft, next)
  else if (next !== null && !sameValue(had, next)) {
    // The new change takes the place of the old one, so the order of the
    // body stays.
    edited = { ...draft, edits: draft.edits.map((other) => (editId(other) === id ? next : other)) }
  }
  return withSetTtl(edited, row.record, ttl)
}

// The change of a row after its Edit dialog, or null for none. `edit` is the
// change of its data, or null where the data stays.
function rowChange(
  row: RecordLine,
  had: RecordEdit | undefined,
  edit: RecordEdit | null,
  fields: NoteFields | null,
): RecordEdit | null {
  const read = notesOfLine(row)
  if (edit?.kind === "edit") {
    // The new line keeps each note of the old record, as the dialog shows it.
    const carried = noteChange(read, fields ?? { comment: read.comment ?? "", expiry: { kind: "keep" } }, true)
    return carried === undefined ? edit : { ...edit, notes: carried }
  }
  if (had?.kind === "remove") return had
  const change = fields === null ? (had === undefined ? undefined : notesOfEdit(had)) : noteChange(read, fields, false)
  if (had?.kind === "turnOff" || had?.kind === "turnOn") {
    return change === undefined ? { kind: had.kind, line: had.line } : { kind: had.kind, line: had.line, notes: change }
  }
  return change === undefined ? null : { kind: "notes", line: row.record, notes: change }
}

// A read of the records of a zone: its lines, and whether it holds every line
// of the zone, so no set runs past the loaded pages.
export type RecordsRead = { lines: readonly RecordLine[]; complete: boolean }

// A change that a read dropped, for the line of the review: an edit of a
// record that another change turned off, or the new TTL of a set that no
// record serves now.
export type Dropped =
  | { kind: "edit"; line: string }
  | { kind: "ttl"; set: SetTtl }
  // A change of the notes of a record that is gone from the zone (`gone`), or
  // that leaves with the replace of its set (`replaced`).
  | { kind: "note"; line: string; why: "gone" | "replaced" }

// The row as the latest read shows it. The Edit dialog opened on an older
// read, and another change can have turned the record off since.
export function currentRow(read: RecordsRead | null, row: RecordLine): RecordLine {
  const now = read?.lines.find((line) => line.record === row.record)
  return now === undefined || now.off === row.off ? row : now
}

// The draft after a read. An edit of a row that is now off goes: its removal
// and add would turn the record on. After a read of every line, a new TTL of a
// set that no record serves goes too, unless the draft adds a record to it.
export function dropStale(draft: RecordsDraft, read: RecordsRead): { draft: RecordsDraft; dropped: Dropped[] } {
  const off = new Set(read.lines.filter((line) => line.off).map((line) => line.record))
  const served = new Set(read.lines.filter((line) => !line.off).flatMap((line) => setOfLine(line.record) ?? []))
  for (const set of addedSets(draft)) served.add(set)
  // A change of the notes alone of a record that a read of every line no
  // longer holds: the server refuses it as `absent`. The notes of an add and
  // of an edit go only with their change.
  const held = new Set(read.lines.map((line) => line.record))
  const goneNote = (edit: RecordEdit) => edit.kind === "notes" && read.complete && !held.has(edit.line)
  const staleEdit = (edit: RecordEdit) => (edit.kind === "edit" && off.has(edit.old)) || goneNote(edit)
  const staleTtl = (entry: SetTtl) => read.complete && !served.has(setKey(entry.owner, entry.type))
  const dropped: Dropped[] = [
    ...draft.edits.flatMap((edit): Dropped[] =>
      edit.kind === "edit" && staleEdit(edit)
        ? [{ kind: "edit", line: edit.old }]
        : goneNote(edit)
          ? [{ kind: "note", line: edit.line, why: "gone" }]
          : [],
    ),
    ...draft.ttls.filter(staleTtl).map((set): Dropped => ({ kind: "ttl", set })),
  ]
  if (dropped.length === 0) return { draft, dropped }
  const edits = draft.edits.filter((edit) => !staleEdit(edit))
  return { draft: { ...draft, edits, ttls: draft.ttls.filter((entry) => !staleTtl(entry)) }, dropped }
}

// The sets of the new TTLs that no record keeps: after a read of every line,
// each record of the set is off or goes, and the draft adds none. The server
// refuses such a set_ttl item as `absent`. A read that can miss rows gives
// none, because the rest of the set can be on a page that is not loaded.
export function emptySets(draft: RecordsDraft, read: RecordsRead | null): string[] {
  if (read === null || !read.complete || draft.ttls.length === 0) return []
  const rows = rowEdits(draft)
  const live = addedSets(draft)
  for (const line of read.lines) {
    const set = setOfLine(line.record)
    const edit = rows.get(line.record)?.kind
    const served = line.off ? edit === "turnOn" : edit !== "remove" && edit !== "turnOff"
    if (set !== null && served) live.add(set)
  }
  return draft.ttls.map((entry) => setKey(entry.owner, entry.type)).filter((set) => !live.has(set))
}

// The sets that the new records of the draft go into.
function addedSets(draft: RecordsDraft): Set<string> {
  const sets = new Set<string>()
  for (const edit of draft.edits) {
    const match = edit.kind === "add" ? ADD_LINE.exec(edit.line) : null
    if (match !== null) sets.add(setKey(match[1] ?? "", match[2] ?? ""))
  }
  return sets
}

// The count of changes: each edit of a record, each new TTL of a set and each
// replace of a set. An add with a replace is two changes, because each has
// its own "Undo" (ADR-074 point 1).
export function changeCount(draft: RecordsDraft): number {
  return draft.edits.length + draft.ttls.length + draft.replaces.length
}

// The key of a set: the owner without regard to case, and the type.
export function setKey(owner: string, type: string): string {
  return `${owner.toLowerCase()} ${type.toUpperCase()}`
}

// The set of a line of the server, or null for a line that does not read.
export function setOfLine(line: string): string | null {
  const match = LINE.exec(line)
  return match === null ? null : setKey(match[1] ?? "", match[4] ?? "")
}

// The new TTL of each set that the draft changes, by setKey, so each row of
// the set shows it.
export function setTtls(draft: RecordsDraft): ReadonlyMap<string, number> {
  return new Map(draft.ttls.map((entry) => [setKey(entry.owner, entry.type), entry.ttl]))
}

// The TTL that each row of a set takes from the draft, by setKey: the new TTL
// of the set, else, for a replaced set, the TTL that its adds state (draftTtl).
// So a row that an add of a replaced set keeps shows the TTL of the add.
export function draftTtls(draft: RecordsDraft): ReadonlyMap<string, number> {
  const ttls = new Map(setTtls(draft))
  for (const entry of draft.replaces) {
    const set = setKey(entry.owner, entry.type)
    const ttl = replacedTtl(draft, entry.owner, entry.type)
    if (!ttls.has(set) && ttl !== undefined) ttls.set(set, ttl)
  }
  return ttls
}

// The draft without the change of this id: "Undo". The id of a row undoes
// the change of that record alone, the id of a TTL the new TTL of its set,
// and the id of a replace the replace of its set. A replace goes with the
// last add of its set, so no replace removes a whole set (ADR-074 point 1).
export function withoutEdit(draft: RecordsDraft, id: string): RecordsDraft {
  const edits = draft.edits.filter((edit) => editId(edit) !== id)
  const added = addedSets({ ...draft, edits })
  return {
    ...draft,
    edits,
    ttls: draft.ttls.filter((entry) => ttlId(setKey(entry.owner, entry.type)) !== id),
    replaces: draft.replaces.filter((entry) => {
      const set = setKey(entry.owner, entry.type)
      return replaceId(set) !== id && added.has(set)
    }),
  }
}

// The draft without the change of the notes alone of each served row that a
// replace removes. A note is no line that keeps a record, so the record leaves
// and the server refuses the note as `absent` (ADR-074 point 5). Each such
// change is dropped, for the line of the review. A row that the read does not
// hold counts as served.
export function dropReplacedNotes(
  draft: RecordsDraft,
  read: RecordsRead | null,
): { draft: RecordsDraft; dropped: Dropped[] } {
  if (draft.replaces.length === 0) return { draft, dropped: [] }
  const sets = new Set(draft.replaces.map((entry) => setKey(entry.owner, entry.type)))
  const off = new Set((read?.lines ?? []).filter((line) => line.off).map((line) => line.record))
  const leaves = (edit: RecordEdit) => {
    const set = edit.kind === "notes" ? setOfLine(edit.line) : null
    return set !== null && sets.has(set) && !off.has(edit.line) && !addNames(draft, edit.line)
  }
  const dropped = draft.edits
    .filter(leaves)
    .map((edit): Dropped => ({ kind: "note", line: edit.line, why: "replaced" }))
  if (dropped.length === 0) return { draft, dropped }
  return { draft: { ...draft, edits: draft.edits.filter((edit) => !leaves(edit)) }, dropped }
}

// The id of the replace of a set, for "Undo" and for a refusal.
export function replaceId(set: string): string {
  return `replace ${set}`
}

// The draft with a replace of the set of `owner` and `type`, once. "Add
// record" adds the record of the set first: a set with no add in the draft
// gets no replace, so no replace removes a whole set (ADR-074 point 1).
export function withReplace(draft: RecordsDraft, owner: string, type: string): RecordsDraft {
  const set = setKey(owner, type)
  if (!addedSets(draft).has(set)) return draft
  if (draft.replaces.some((entry) => setKey(entry.owner, entry.type) === set)) return draft
  return { ...draft, replaces: [...draft.replaces, { owner, type }] }
}

// The lines of the read that a replace removes: served, of a replaced set,
// and named by no change of the draft. An add or the new data of an edit
// names a row where its data is the same (sameData), and the server then
// keeps that row as in effect.
export function replacedLines(draft: RecordsDraft, read: RecordsRead | null): RecordLine[] {
  if (read === null || draft.replaces.length === 0) return []
  const sets = new Set(draft.replaces.map((entry) => setKey(entry.owner, entry.type)))
  const rows = rowEdits(draft)
  return read.lines.filter((line) => {
    const set = setOfLine(line.record)
    if (line.off || set === null || !sets.has(set) || rows.has(line.record)) return false
    return !addNames(draft, line.record)
  })
}

// True where an add of the draft, or the new data of an edit, names the
// record of this line of the server, so a replace keeps it.
export function addNames(draft: RecordsDraft, record: string): boolean {
  return draft.edits.some((edit) => (edit.kind === "add" || edit.kind === "edit") && namesRow(edit.line, record))
}

// True where an edit gives a row the data of another served record of the
// lines. The add is then in effect, and that record keeps its own notes.
export function editOnto(edit: RecordEdit | undefined, lines: readonly RecordLine[]): boolean {
  if (edit?.kind !== "edit") return false
  return lines.some((line) => !line.off && line.record !== edit.old && sameRecord(edit.line, line.record))
}

// True where two lines, each with or without its TTL, name one record: the
// same owner without regard to case, the same type, and the same data.
export function sameRecord(a: string, b: string): boolean {
  const left = ADD_PARTS.exec(a)
  const right = ADD_PARTS.exec(b)
  if (left === null || right === null) return false
  const [, owner = "", , type = "", data = ""] = left
  const [, otherOwner = "", , otherType = "", otherData = ""] = right
  return setKey(owner, type) === setKey(otherOwner, otherType) && sameData(type, data, otherData)
}

// True where a new line names the record of a line of the server: the same
// owner without regard to case, the same type, and the same data.
function namesRow(added: string, row: string): boolean {
  const add = ADD_PARTS.exec(added)
  const old = LINE.exec(row)
  if (add === null || old === null) return false
  const [, owner = "", , type = "", data = ""] = add
  const [, oldOwner = "", , , oldType = "", oldData = ""] = old
  if (setKey(owner, type) !== setKey(oldOwner, oldType)) return false
  return sameData(type, data, oldData)
}

// True where the read holds the whole set: every line of the zone, or a line
// of the set with a line of another set after its last one. The server sorts
// the lines by owner, type and text, and the pages load in that order. Else
// the set can run on to a page that is not loaded.
export function replaceWhole(read: RecordsRead, set: string): boolean {
  if (read.complete) return true
  let last = -1
  read.lines.forEach((line, at) => {
    if (setOfLine(line.record) === set) last = at
  })
  return last !== -1 && last < read.lines.length - 1
}

// The TTL that the draft gives the set of `owner` and `type`: its new TTL,
// else, for a replaced set, the TTL of the first add of the set that states
// one, which the server gives the set. Undefined where the draft gives none.
export function draftTtl(draft: RecordsDraft, owner: string, type: string): number | undefined {
  const set = setKey(owner, type)
  const entry = draft.ttls.find((other) => setKey(other.owner, other.type) === set)
  return entry !== undefined ? entry.ttl : replacedTtl(draft, owner, type)
}

// The TTL that the draft gives the set of a line of the server, for the TTL
// that "Edit" of the row opens with.
export function draftTtlOfLine(draft: RecordsDraft, line: string): number | undefined {
  const match = LINE.exec(line)
  return match === null ? undefined : draftTtl(draft, match[1] ?? "", match[4] ?? "")
}

// The TTL that the first add of a replaced set states, which the server gives
// the set where no new TTL names it. Undefined for a plain set, and for a
// replaced set whose adds state none.
export function replacedTtl(draft: RecordsDraft, owner: string, type: string): number | undefined {
  return replacesSet(draft, owner, type) ? addTtl(draft, owner, type) : undefined
}

// The TTL that the first add of the set states, whether or not the draft
// replaces the set. Undefined where no add of the set states one.
function addTtl(draft: RecordsDraft, owner: string, type: string): number | undefined {
  const set = setKey(owner, type)
  for (const edit of draft.edits) {
    const match = edit.kind === "add" ? ADD_PARTS.exec(edit.line) : null
    if (match !== null && match[2] !== undefined && setKey(match[1] ?? "", match[3] ?? "") === set) {
      return Number(match[2])
    }
  }
  return undefined
}

// True where the draft replaces the set of `owner` and `type`.
export function replacesSet(draft: RecordsDraft, owner: string, type: string): boolean {
  const set = setKey(owner, type)
  return draft.replaces.some((entry) => setKey(entry.owner, entry.type) === set)
}

// The TTL that a TTL of the record dialog must have, or undefined where any
// TTL goes. The server takes one TTL for a set in one request: each add that
// states one and the new TTL of the set must agree, replaced or not, else it
// refuses them as `two-lifetimes`. "Add record" (`row` null) takes the new TTL
// of the set, else the TTL that another add of the set states. "Edit" of the
// line `row` sets the new TTL itself, so it takes the TTL that an add of the
// set states. A TTL that is empty or the TTL of the row sends no new TTL, so
// any one goes.
export function ttlCheck(
  draft: RecordsDraft,
  owner: string,
  type: string,
  row: string | null,
  ttl: string,
): number | undefined {
  if (row !== null) {
    const served = LINE.exec(row)?.[2]
    return ttl.trim() === "" || Number(ttl.trim()) === Number(served) ? undefined : addTtl(draft, owner, type)
  }
  const set = setKey(owner, type)
  return draft.ttls.find((entry) => setKey(entry.owner, entry.type) === set)?.ttl ?? addTtl(draft, owner, type)
}

// The plain adds that state a TTL the server refuses as `lifetime-differs`,
// so the page shows a line under each after the "Undo" of its replace. The
// server holds such an add to the new TTL of its set where the draft gives
// one, else to the TTL that the zone served the set with before the request.
// So a served row that the draft removes or turns off still counts. A
// replaced set takes the TTL of its adds, so it has none. Each by its edit id.
export function ttlConflicts(draft: RecordsDraft, read: RecordsRead | null): string[] {
  if (read === null) return []
  const replaced = new Set(draft.replaces.map((entry) => setKey(entry.owner, entry.type)))
  const retimed = setTtls(draft)
  const served = new Map<string, Set<number>>()
  for (const line of read.lines) {
    const match = LINE.exec(line.record)
    if (match === null || line.off) continue
    const set = setKey(match[1] ?? "", match[4] ?? "")
    served.set(set, (served.get(set) ?? new Set()).add(Number(match[2])))
  }
  return draft.edits.flatMap((edit) => {
    const match = edit.kind === "add" ? ADD_PARTS.exec(edit.line) : null
    if (match === null || match[2] === undefined) return []
    const set = setKey(match[1] ?? "", match[3] ?? "")
    const stated = Number(match[2])
    if (replaced.has(set)) return []
    const entry = retimed.get(set)
    const ttls = entry === undefined ? [...(served.get(set) ?? [])] : [entry]
    return ttls.some((ttl) => ttl !== stated) ? [editId(edit)] : []
  })
}

// The edit of each row, by its line, so the table finds the mark of a row
// with one lookup.
export function rowEdits(draft: RecordsDraft): ReadonlyMap<string, RecordEdit> {
  const rows = new Map<string, RecordEdit>()
  for (const edit of draft.edits) {
    const target = targetOf(edit)
    if (target !== null) rows.set(target, edit)
  }
  return rows
}

// The name as the server reads it: "@" is the apex, a name with a final dot
// stays, and any other name is under the apex.
export function absoluteName(name: string, apex: string): string {
  const bare = name.trim()
  const zone = apex.endsWith(".") ? apex : `${apex}.`
  if (bare === "@") return zone
  if (bare.endsWith(".")) return bare
  return `${bare}.${zone}`
}

// A name with no final dot that already ends with the apex, such as
// www.home.arpa in home.arpa, goes under the apex once more. The hint names
// the name that the server would get. The sentence of the hint ends with a
// dot, and that dot is the final dot of the name, so the name has none.
export function nameHint(name: string, apex: string): Phrase | null {
  const bare = name.trim()
  const zone = (apex.endsWith(".") ? apex.slice(0, -1) : apex).toLowerCase()
  const lower = bare.toLowerCase()
  if (bare === "" || bare === "@" || bare.endsWith(".") || zone === "") return null
  if (lower !== zone && !lower.endsWith(`.${zone}`)) return null
  return { key: "zones.form.nameDoubled", values: { name: absoluteName(bare, apex).slice(0, -1) } }
}

// The line of a new record. An empty TTL is left out, so the record takes
// the TTL of its set, or the default of the zone for a new set.
export function newRecordLine(fields: RecordFields, apex: string): string {
  const { owner, ttl, type, data } = newRecordParts(fields, apex)
  return [owner, ...(ttl === "" ? [] : [ttl]), "IN", type, data].join(" ")
}

// The parts of the line of a new record, each with its label in the record
// dialog. An empty TTL or empty data is no part.
export function newRecordParts(fields: RecordFields, apex: string): RecordParts {
  return { owner: absoluteName(fields.name, apex), ttl: fields.ttl.trim(), type: fields.type, data: fields.data.trim() }
}

// The checks that the console can make. The server checks the rest, and its
// 400 names the line. `name` is not checked in the Edit dialog, which fixes
// the name.
// `setTtl` is the new TTL that the draft gives the set of the name and the
// type. An add at another TTL is refused as `lifetime-differs`.
export function recordFieldErrors(fields: RecordFields, checkName = true, setTtl?: number): RecordFieldErrors {
  const errors: RecordFieldErrors = {}
  const name = fields.name.trim()
  if (checkName && name === "") errors.name = phrase("zones.form.nameEmpty")
  else if (checkName && /\s/.test(name)) errors.name = phrase("zones.form.nameSpace")
  const ttl = fields.ttl.trim()
  if (ttl !== "" && !validTtl(ttl)) errors.ttl = phrase("zones.form.ttlNumber")
  else if (ttl !== "" && setTtl !== undefined && Number(ttl) !== setTtl) {
    errors.ttl = { key: "zones.form.ttlSet", values: { ttl: setTtl } }
  }
  const data = fields.data.trim()
  const place = NAME_FIELDS[fields.type]
  const target = place === undefined ? undefined : data.split(/\s+/)[place]
  if (data === "") errors.data = phrase("zones.form.dataEmpty")
  else if (target !== undefined && !target.endsWith(".")) errors.data = phrase("zones.form.dataName")
  return errors
}

// The edit of the data of a row, from the line of the server and the Edit
// dialog. Name and type stay. New data is a removal of the old line and an
// add of the new one, with no TTL, so it keeps the TTL of its set. Null where
// the data is the same, or for a line that does not read.
export function editOfRow(old: string, data: string): RecordEdit | null {
  const match = LINE.exec(old)
  if (match === null) return null
  const [, owner = "", , recordClass = "", type = "", oldData = ""] = match
  const newData = data.trim()
  if (sameData(type, newData, oldData)) return null
  return { kind: "edit", old, line: `${owner} ${recordClass} ${type} ${newData}` }
}

// True where two texts of the data of a type name one record: names without
// regard to case, and an address in its canonical form. Other data must match
// as it is written.
export function sameData(type: string, a: string, b: string): boolean {
  if (a === b) return true
  const upper = type.toUpperCase()
  if (upper === "A") return ipv4(a) !== null && ipv4(a) === ipv4(b)
  if (upper === "AAAA") return ipv6(a) !== null && ipv6(a) === ipv6(b)
  if (upper === "APL") {
    // Each item by its negation, family, prefix and address bytes, in order.
    const [left, right] = [aplItemsOf(a), aplItemsOf(b)]
    return left !== null && right !== null && JSON.stringify(left) === JSON.stringify(right)
  }
  const maxes = HEX_HEADS[upper]
  if (maxes !== undefined) {
    // The numbers by their value, then the hex joined across its words and
    // without regard to case, as the server reads them. A number written as
    // a name compares as written.
    const parts = (text: string) => {
      const words = text.trim().split(/\s+/)
      const numbers = words
        .slice(0, maxes.length)
        .map((word, at) => (/^\d+$/.test(word) && Number(word) <= (maxes[at] ?? 0) ? String(Number(word)) : word))
      const hex = words.slice(maxes.length).join("")
      return /^[0-9A-Fa-f]*$/.test(hex) ? [...numbers, hex.toUpperCase()].join(" ") : null
    }
    const left = parts(a)
    return left !== null && left === parts(b)
  }
  const places = NAME_WORDS[upper]
  if (places !== undefined) {
    const paired = upper === "SVCB" || upper === "HTTPS"
    const [left, right] = [dataWords(a, paired), dataWords(b, paired)]
    if (left === null || right === null || left.length !== right.length) return false
    return left.every((word, at) => {
      const other = right[at]?.raw ?? ""
      return places.includes(at) ? word.raw.toLowerCase() === other.toLowerCase() : word.raw === other
    })
  }
  if (NAME_FIELDS[upper] === undefined) return false
  const words = (text: string) => text.toLowerCase().split(/\s+/).join(" ")
  return words(a) === words(b)
}

// The place of each name in the data of a type whose data holds strings or
// more than one name, by the words of the data. Each other word compares as
// it is written.
const NAME_WORDS: Readonly<Record<string, number[]>> = { RP: [0, 1], NAPTR: [5], SVCB: [1], HTTPS: [1] }

// The numbers before the hex of each type whose data ends in hex, each by
// the largest value that the server reads in its place.
const HEX_HEADS: Readonly<Record<string, number[]>> = {
  DS: [65535, 255, 255],
  SSHFP: [255, 255],
  TLSA: [255, 255, 255],
}

// The canonical form of an IPv4 address, or null.
export function ipv4(text: string): string | null {
  const parts = text.split(".")
  if (parts.length !== 4 || !parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)) return null
  return parts.map(Number).join(".")
}

// The fields of the Edit dialog for a row: the data of the change that the
// draft holds for the row, else of the server, and the TTL of the entry of
// its set, else of the server.
export function editFields(
  line: string,
  apex: string,
  edit: RecordEdit | undefined,
  setTtl: number | undefined,
): RecordFields {
  const match = LINE.exec(line)
  if (match === null) return { name: "", type: "", ttl: "", data: line }
  const [, owner = "", oldTtl = "", , type = "", data = ""] = match
  return {
    name: relativeOwner(owner, apex),
    type,
    ttl: String(setTtl ?? oldTtl),
    data: edit?.kind === "edit" ? editedData(edit) : data,
  }
}

// The new data of an edit, for the row of the table and the review.
export function editedData(edit: Extract<RecordEdit, { kind: "edit" }>): string {
  return NEW_LINE.exec(edit.line)?.[1] ?? edit.line
}

// Where a line of the body came from: the list, its index, and the id of its
// edit.
export type Origin = { list: keyof RecordChange; index: number; id: string }

// The body of the change, in the order of the edits, then one set_ttl item
// for each entry of a set, then one replace item for each replaced set.
// Empty lists are left out.
export function changeBody(draft: RecordsDraft): { body: RecordChange; origins: Origin[] } {
  const lists = { add: [] as string[], remove: [] as string[], turn_off: [] as string[], turn_on: [] as string[] }
  const origins: Origin[] = []
  const push = (list: keyof typeof lists, line: string, id: string) => {
    origins.push({ list, index: lists[list].length, id })
    lists[list].push(line)
  }
  for (const edit of draft.edits) {
    const id = editId(edit)
    switch (edit.kind) {
      case "add":
        push("add", edit.line, id)
        break
      case "remove":
        push("remove", edit.line, id)
        break
      case "turnOff":
        push("turn_off", edit.line, id)
        break
      case "turnOn":
        push("turn_on", edit.line, id)
        break
      case "edit":
        push("remove", edit.old, id)
        push("add", edit.line, id)
        break
    }
  }
  const body: RecordChange = {}
  for (const list of ["add", "remove", "turn_off", "turn_on"] as const) {
    if (lists[list].length > 0) body[list] = lists[list]
  }
  if (draft.ttls.length > 0) {
    body.set_ttl = [...draft.ttls]
    draft.ttls.forEach((entry, index) =>
      origins.push({ list: "set_ttl", index, id: ttlId(setKey(entry.owner, entry.type)) }),
    )
  }
  if (draft.replaces.length > 0) {
    body.replace = [...draft.replaces]
    draft.replaces.forEach((entry, index) =>
      origins.push({ list: "replace", index, id: replaceId(setKey(entry.owner, entry.type)) }),
    )
  }
  // One note for each change with a comment or an expiry time, last. It names
  // the add line of an add, the new line of an edit, and the line of the row
  // for the rest (ADR-074 point 3).
  // Two changes can name one record, such as an add that keeps a served
  // record and a change of the notes of its row. The server refuses two notes
  // of one record as `named-twice`, so they go as one item, and the later
  // change wins for each field that it sets (review RN4-A-005).
  const notes: NoteItem[] = []
  for (const edit of draft.edits) {
    const change = notesOfEdit(edit)
    if (change === undefined) continue
    const at = notes.findIndex((item) => sameRecord(item.record, edit.line))
    if (at !== -1) {
      const first = notes[at]
      if (first !== undefined) notes[at] = { ...first, ...change }
      origins.push({ list: "notes", index: at, id: editId(edit) })
      continue
    }
    origins.push({ list: "notes", index: notes.length, id: editId(edit) })
    notes.push({ record: edit.line, ...change })
  }
  if (notes.length > 0) body.notes = notes
  return { body, origins }
}

// The count of the lines and items of all seven lists, which one request
// takes up to MAX_RECORD_LINES of.
export function lineCount(body: RecordChange): number {
  const { add = [], remove = [], turn_off = [], turn_on = [], set_ttl = [], replace = [], notes = [] } = body
  return add.length + remove.length + turn_off.length + turn_on.length + set_ttl.length + replace.length + notes.length
}

// The id of the edit whose line the problem names, or null.
export function editOfProblem(origins: readonly Origin[], problem: Problem): string | null {
  const origin = origins.find((entry) => entry.list === problem.list && entry.index === problem.index)
  return origin?.id ?? null
}

// A save that can start: the draft with its pending save, the key, the body,
// the origins of its lines and the ETag of the records. Null where the draft
// holds no change, where the records have no tag yet, or where the change is
// past one request.
export type RecordsSave = {
  draft: RecordsDraft
  key: string
  body: RecordChange
  origins: Origin[]
  etag: string
}

export function recordsSave(draft: RecordsDraft, etag: string | undefined, random?: Random): RecordsSave | null {
  if (etag === undefined || etag === "" || changeCount(draft) === 0) return null
  const { body, origins } = changeBody(draft)
  if (lineCount(body) > MAX_RECORD_LINES) return null
  const key = keyFor(draft.pending, body, random)
  return { draft: { ...draft, pending: { key, body } }, key, body, origins, etag }
}

// Why the draft cannot save now, or null where it can: no change, no tag of
// the records yet, or more lines than one request takes.
// `read` is the latest read, for a new TTL of a set that no record keeps.
export function saveBlock(
  draft: RecordsDraft,
  etag: string | undefined,
  read: RecordsRead | null = null,
): "empty" | "noTag" | "tooMany" | "emptySet" | null {
  if (changeCount(draft) === 0) return "empty"
  if (etag === undefined || etag === "") return "noTag"
  if (lineCount(changeBody(draft).body) > MAX_RECORD_LINES) return "tooMany"
  return emptySets(draft, read).length > 0 ? "emptySet" : null
}

function validTtl(text: string): boolean {
  return /^\d+$/.test(text) && Number(text) <= MAX_TTL
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
