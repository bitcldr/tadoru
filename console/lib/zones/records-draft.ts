// The draft of a change of the records of a zone: what the user added,
// removed, edited, turned off and turned on, before one review sends it as
// one request. From the draft come the body of POST /api/zones/{id}/records,
// the change that a refusal names, and the key. The design is in
// docs/06-serve/01-zones.md, under "Change the records" (ADR-038).
import type { Problem } from "../api/problem.ts"
import type { RecordChange, SetTtl } from "../api/zones.ts"
import type { Phrase } from "../phrase.ts"
import type { Pending } from "../settings/draft.ts"
import { keyFor, type Random } from "../settings/key.ts"

// One thing that the user did. `line` of a row is the record as the server
// gave it, with every name absolute, so the server finds the record. An edit
// keeps the old line, the new line where the data changed, and the TTL of
// the whole set where it changed.
export type RecordEdit =
  | { kind: "add"; line: string }
  | { kind: "remove"; line: string }
  | { kind: "turnOff"; line: string }
  | { kind: "turnOn"; line: string }
  | { kind: "edit"; old: string; line: string | null; ttl: SetTtl | null }

export type RecordsDraft = {
  edits: readonly RecordEdit[]
  // The save whose outcome is not known yet. A save of the same body sends
  // the same key (ADR-023).
  pending: Pending<RecordChange> | null
}

// The fields of the Add record and Edit dialogs, as the user typed them.
export type RecordFields = { name: string; type: string; ttl: string; data: string }

export type RecordFieldErrors = Partial<Record<keyof RecordFields, Phrase>>

// The most lines and set_ttl items that one request takes (413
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

// The data of the line of an edit, which has no TTL: owner, class, type, data.
const NEW_LINE = /^\S+\s+\S+\s+\S+\s+(\S.*?)\s*$/s

export function emptyDraft(): RecordsDraft {
  return { edits: [], pending: null }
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
export function withEdit(draft: RecordsDraft, edit: RecordEdit): RecordsDraft {
  const id = editId(edit)
  const kept = draft.edits.filter((other) => editId(other) !== id)
  return { ...draft, edits: [...kept, edit] }
}

// The draft without the edit of this id: "Undo".
export function withoutEdit(draft: RecordsDraft, id: string): RecordsDraft {
  return { ...draft, edits: draft.edits.filter((edit) => editId(edit) !== id) }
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

// The line of a new record. An empty TTL is left out, so the record takes
// the TTL of its set, or the default of the zone for a new set.
export function newRecordLine(fields: RecordFields, apex: string): string {
  const ttl = fields.ttl.trim()
  const owner = absoluteName(fields.name, apex)
  return [owner, ...(ttl === "" ? [] : [ttl]), "IN", fields.type, fields.data.trim()].join(" ")
}

// The checks that the console can make. The server checks the rest, and its
// 400 names the line. `name` is not checked in the Edit dialog, which fixes
// the name.
export function recordFieldErrors(fields: RecordFields, checkName = true): RecordFieldErrors {
  const errors: RecordFieldErrors = {}
  const name = fields.name.trim()
  if (checkName && name === "") errors.name = phrase("zones.form.nameEmpty")
  else if (checkName && /\s/.test(name)) errors.name = phrase("zones.form.nameSpace")
  const ttl = fields.ttl.trim()
  if (ttl !== "" && !validTtl(ttl)) errors.ttl = phrase("zones.form.ttlNumber")
  const data = fields.data.trim()
  const place = NAME_FIELDS[fields.type]
  const target = place === undefined ? undefined : data.split(/\s+/)[place]
  if (data === "") errors.data = phrase("zones.form.dataEmpty")
  else if (target !== undefined && !target.endsWith(".")) errors.data = phrase("zones.form.dataName")
  return errors
}

// The edit of a row, from the line of the server and the Edit dialog. Name
// and type stay. New data is a removal of the old line and an add of the new
// one, with no TTL, so it keeps the TTL of its set. A new TTL sets the TTL of
// the whole set. Null where nothing changed, or for a line that does not read.
export function editOfRow(old: string, data: string, ttl: string): RecordEdit | null {
  const match = LINE.exec(old)
  if (match === null) return null
  const [, owner = "", oldTtl = "", recordClass = "", type = "", oldData = ""] = match
  const newData = data.trim()
  const line = newData === oldData ? null : `${owner} ${recordClass} ${type} ${newData}`
  const seconds = ttl.trim() === "" ? Number(oldTtl) : Number(ttl.trim())
  const setTtl = seconds === Number(oldTtl) ? null : { owner, type, ttl: seconds }
  if (line === null && setTtl === null) return null
  return { kind: "edit", old, line, ttl: setTtl }
}

// What an edit changes, for the row of the table: the new data, or null where
// it stays, and the new TTL of the set, or null where it stays.
export function editedParts(edit: Extract<RecordEdit, { kind: "edit" }>): { data: string | null; ttl: number | null } {
  const data = edit.line === null ? null : (NEW_LINE.exec(edit.line)?.[1] ?? edit.line)
  return { data, ttl: edit.ttl?.ttl ?? null }
}

// Where a line of the body came from: the list, its index, and the id of its
// edit.
export type Origin = { list: keyof RecordChange; index: number; id: string }

// The body of the change, in the order of the edits. Empty lists are left
// out. Two edits that set the TTL of one set send it once, with the TTL of the
// later edit.
export function changeBody(draft: RecordsDraft): { body: RecordChange; origins: Origin[] } {
  const lists = { add: [] as string[], remove: [] as string[], turn_off: [] as string[], turn_on: [] as string[] }
  const ttls = new Map<string, { item: SetTtl; id: string }>()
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
        if (edit.line !== null) {
          push("remove", edit.old, id)
          push("add", edit.line, id)
        }
        if (edit.ttl !== null) ttls.set(`${edit.ttl.owner.toLowerCase()} ${edit.ttl.type}`, { item: edit.ttl, id })
        break
    }
  }
  const body: RecordChange = {}
  for (const list of ["add", "remove", "turn_off", "turn_on"] as const) {
    if (lists[list].length > 0) body[list] = lists[list]
  }
  const items = [...ttls.values()]
  if (items.length > 0) {
    body.set_ttl = items.map(({ item }) => item)
    items.forEach(({ id }, index) => origins.push({ list: "set_ttl", index, id }))
  }
  return { body, origins }
}

// The count of lines and set_ttl items, which one request takes up to
// MAX_RECORD_LINES of.
export function lineCount(body: RecordChange): number {
  const { add = [], remove = [], turn_off = [], turn_on = [], set_ttl = [] } = body
  return add.length + remove.length + turn_off.length + turn_on.length + set_ttl.length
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
  if (etag === undefined || etag === "" || draft.edits.length === 0) return null
  const { body, origins } = changeBody(draft)
  if (lineCount(body) > MAX_RECORD_LINES) return null
  const key = keyFor(draft.pending, body, random)
  return { draft: { ...draft, pending: { key, body } }, key, body, origins, etag }
}

// Why the draft cannot save now, or null where it can: no change, no tag of
// the records yet, or more lines than one request takes.
export function saveBlock(draft: RecordsDraft, etag: string | undefined): "empty" | "noTag" | "tooMany" | null {
  if (draft.edits.length === 0) return "empty"
  if (etag === undefined || etag === "") return "noTag"
  return lineCount(changeBody(draft).body) > MAX_RECORD_LINES ? "tooMany" : null
}

function validTtl(text: string): boolean {
  return /^\d+$/.test(text) && Number(text) <= MAX_TTL
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
