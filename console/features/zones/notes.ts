// The comment and the expiry time of a record in the record dialog: what the
// read gives, what the dialog starts from, the change that "Add to changes"
// puts in the draft, and the checks of the server that the browser can make
// first. The design is in docs/06-serve/05-replace-and-notes.md, "The comment
// and the expiry time in the draft" and "in the dialogs" (ADR-074 points 3 to
// 5). The component calls `t`, so this file gives keys of common.json.
import { format } from "date-fns"

import type { RecordLine } from "../../lib/api/zones.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { NoteChange, RecordEdit } from "./records-draft.ts"

// The comment and the expiry time of a record, as the read gives them, or as
// a change leaves them. The expiry time is in seconds since 1970.
export type Notes = { comment: string | null; expiresAt: number | null }

// The expiry time of the dialog: the one that the record has, none, or a time
// that the user typed in the field, as the field gives its text.
export type ExpiryField = { kind: "keep" } | { kind: "clear" } | { kind: "set"; text: string }

// The two fields of the dialog, as the user left them. Comment is the text of
// its input, not trimmed yet.
export type NoteFields = { comment: string; expiry: ExpiryField }

export type NoteErrors = { comment?: Phrase; expiry?: Phrase }

// The most octets of UTF-8 that a comment holds (`comment-form`).
export const MAX_COMMENT_BYTES = 1024

// The last time that a mark of a zone file holds, 9999-12-31T23:59:59Z
// (`expiry-time`).
export const MAX_EXPIRY = 253_402_300_799

const NO_NOTES: Notes = { comment: null, expiresAt: null }

// The notes of a line of the read. A record of a zone without
// `record_expiry` has no expiry time.
export function notesOfLine(line: RecordLine | undefined): Notes {
  if (line === undefined) return NO_NOTES
  return { comment: line.comment ?? null, expiresAt: line.expires_at ?? null }
}

// The notes that a change gives its record, over the notes of the read. The
// notes of an edit of data hold every value of the new line, so an absent
// field there is none (`carried`). For the other changes, an absent field
// keeps the value of the read.
export function notesAfter(read: Notes, notes: NoteChange | undefined, carried: boolean): Notes {
  const base = carried ? NO_NOTES : read
  // An edit of data with no notes gives its new line none (review RN4-A-001).
  if (notes === undefined) return base
  return {
    comment: notes.comment === undefined ? base.comment : notes.comment,
    expiresAt: notes.expires_at === undefined ? base.expiresAt : notes.expires_at,
  }
}

// The fields that the dialog opens with: the notes of the change that the
// draft holds for the row, else the notes of the read. A time that the change
// sets and the read does not hold shows as the text of the field.
export function noteFields(read: Notes, edit: RecordEdit | undefined): NoteFields {
  const notes = edit !== undefined && edit.kind !== "remove" ? edit.notes : undefined
  const now = notesAfter(read, notes, edit?.kind === "edit")
  const expiry: ExpiryField =
    now.expiresAt === read.expiresAt
      ? { kind: "keep" }
      : now.expiresAt === null
        ? { kind: "clear" }
        : { kind: "set", text: expiryFieldText(now.expiresAt) }
  return { comment: now.comment ?? "", expiry }
}

// The text of the field of an expiry time: the local time of the browser, to
// the minute, as an input of the type datetime-local writes it.
export function expiryFieldText(seconds: number): string {
  return format(seconds * 1000, "yyyy-MM-dd'T'HH:mm")
}

// The text that the field of an expiry time shows: the time of the read
// where the dialog keeps it, the text that the user typed, or empty for none.
export function expiryValue(read: Notes, field: ExpiryField): string {
  switch (field.kind) {
    case "keep":
      return read.expiresAt === null ? "" : expiryFieldText(read.expiresAt)
    case "clear":
      return ""
    case "set":
      return field.text
  }
}

// The expiry time of the dialog after the user changes the text of the field.
// An empty field is no time: a clear where the read has one. A field that the
// browser holds as half typed (`badInput`) gives an empty text too, so it is
// a set of the text "", which noteErrors refuses. The text of the time of the
// read keeps it, to the second (expiryOf).
export function expiryFromText(read: Notes, text: string, badInput = false): ExpiryField {
  if (badInput) return { kind: "set", text: "" }
  if (text === "") return read.expiresAt === null ? { kind: "keep" } : { kind: "clear" }
  if (read.expiresAt !== null && text === expiryFieldText(read.expiresAt)) return { kind: "keep" }
  return { kind: "set", text }
}

// The seconds of the text of the field, in the local time of the browser, or
// null for a text that does not read.
export function expirySeconds(text: string): number | null {
  const match = /^(\d{4,})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(text)
  if (match === null) return null
  // By its parts, because Date reads no year past 9999 from such a text, and
  // takes a year below 100 for one of the 1900s.
  const [year, month, day, hour, minute] = match.slice(1).map(Number) as [number, number, number, number, number]
  const date = new Date(2000, 0, 1, hour, minute)
  date.setFullYear(year, month - 1, day)
  // A month or a day out of its range rolls over, such as 2026-02-30.
  if (date.getFullYear() !== year || date.getMonth() !== month - 1 || date.getDate() !== day) return null
  if (date.getHours() !== hour || date.getMinutes() !== minute) return null
  return Math.floor(date.getTime() / 1000)
}

// The expiry time that the fields give, over the read. The field shows
// minutes, and a time of the read can hold seconds. A local time can also
// come twice when the clock goes back. So a text that is the text of the read
// keeps the time of the read, to the second (review RN-A-005).
function expiryOf(read: Notes, field: ExpiryField): number | null {
  switch (field.kind) {
    case "keep":
      return read.expiresAt
    case "clear":
      return null
    case "set":
      if (read.expiresAt !== null && field.text === expiryFieldText(read.expiresAt)) return read.expiresAt
      // A text that does not read is never a clear: it keeps the time of the
      // read, and noteErrors refuses it (review RN7-A-001).
      return expirySeconds(field.text) ?? read.expiresAt
  }
}

// The change of the notes that "Add to changes" puts in the draft, or
// undefined where it has none. An add and an edit of data (`full`) give each
// value that the new line has, because a new line has no notes. The other
// changes give only what differs from the read: a field that stays is
// absent, a cleared one is null.
export function noteChange(read: Notes, fields: NoteFields, full: boolean): NoteChange | undefined {
  const comment = serverTrim(fields.comment) === "" ? null : serverTrim(fields.comment)
  const expiresAt = expiryOf(read, fields.expiry)
  const change: NoteChange = {}
  if (full) {
    if (comment !== null) change.comment = comment
    if (expiresAt !== null) change.expires_at = expiresAt
  } else {
    if (comment !== read.comment) change.comment = comment
    if (expiresAt !== read.expiresAt) change.expires_at = expiresAt
  }
  return Object.keys(change).length === 0 ? undefined : change
}

// The checks of the server that the browser makes before "Add to changes".
// They judge each value that the change sends: a new one, and each value that
// an add or an edit of data carries (`full`), because the reader of a zone
// file keeps a comment and a time that the API refuses. A value that a change
// of the notes of a row keeps goes nowhere, so it is never an error. `now` is
// the clock of the browser, in seconds since 1970.
export function noteErrors(read: Notes, fields: NoteFields, full: boolean, now: number): NoteErrors {
  const errors: NoteErrors = {}
  const change = noteChange(read, fields, full)
  if (typeof change?.comment === "string") {
    const phrase = commentError(change.comment)
    if (phrase !== null) errors.comment = phrase
  }
  const field = fields.expiry
  if (field.kind === "set" && expirySeconds(field.text) === null && !keepsRead(read, field.text)) {
    // A half-typed field gives no text, and a time that the clock of this
    // computer does not hold gives no seconds (reviews RN7-A-001, RN7-A-002).
    errors.expiry = phraseOf(field.text === "" ? "zones.notes.expiryIncomplete" : "zones.notes.expiryUnread")
  } else if (typeof change?.expires_at === "number") {
    if (change.expires_at > MAX_EXPIRY) errors.expiry = phraseOf("zones.notes.expiryFar")
    else if (change.expires_at <= now) {
      errors.expiry = phraseOf(fields.expiry.kind === "keep" ? "zones.notes.carryPast" : "zones.notes.expiryPast")
    }
  }
  return errors
}

// True where the text of the field is the text of the time of the read.
function keepsRead(read: Notes, text: string): boolean {
  return read.expiresAt !== null && text === expiryFieldText(read.expiresAt)
}

// The rule of the server for the text of a comment (`comment-form`), on the
// trimmed text: at most 1024 octets, no control character, and no word that
// starts with a mark, which the zone file reads as a time.
export function commentError(comment: string): Phrase | null {
  if (new TextEncoder().encode(comment).length > MAX_COMMENT_BYTES) return phraseOf("zones.notes.commentLong")
  if (/\p{Cc}/u.test(comment)) return phraseOf("zones.notes.commentControl")
  if (comment.split(BLANKS).some((word) => word.startsWith(";refreshed=") || word.startsWith(";expires="))) {
    return phraseOf("zones.notes.commentMark")
  }
  return null
}

// One labeled value under the data of a record: its expiry time, then its
// comment. `old` is the value of the read that a change of the draft
// replaces, struck through above the new one. It is absent where the read
// has none, or where nothing changes.
// A new value of null is a clear, which shows "No comment" or "No expiry
// time". `past` marks a time at or before the time of the read.
export type NoteLine =
  | { kind: "expiry"; at: number | null; old?: number; past: boolean; struck?: boolean }
  | { kind: "comment"; text: string | null; old?: string; struck?: boolean }

// The labeled values under the data of a row, from the read and the change
// that the draft holds for it (docs/06-serve/05-replace-and-notes.md, "The
// comment and the expiry time on the page"). A value that the change keeps
// shows once. A record with neither shows no line. `readAt` is the time of
// the read, in seconds since 1970. `gone` is a row whose notes leave with it:
// a removal, a replace, or new data that another served record has, which
// keeps its own notes. Its values of the read show struck through, and
// nothing new (reviews RN6-A-004 and RN6-A-005).
export function noteLines(read: Notes, edit: RecordEdit | undefined, readAt: number, gone = false): NoteLine[] {
  if (gone) {
    const lines: NoteLine[] = []
    if (read.expiresAt !== null) lines.push({ kind: "expiry", at: read.expiresAt, past: false, struck: true })
    if (read.comment !== null) lines.push({ kind: "comment", text: read.comment, struck: true })
    return lines
  }
  const notes = edit === undefined || edit.kind === "remove" ? undefined : edit.notes
  const now = edit === undefined || edit.kind === "remove" ? read : notesAfter(read, notes, edit.kind === "edit")
  const lines: NoteLine[] = []
  if (now.expiresAt !== read.expiresAt) {
    const at = now.expiresAt
    const past = at !== null && at <= readAt
    lines.push(
      read.expiresAt === null ? { kind: "expiry", at, past } : { kind: "expiry", at, old: read.expiresAt, past },
    )
  } else if (read.expiresAt !== null) {
    lines.push({ kind: "expiry", at: read.expiresAt, past: read.expiresAt <= readAt })
  }
  if (now.comment !== read.comment) {
    const text = now.comment
    lines.push(read.comment === null ? { kind: "comment", text } : { kind: "comment", text, old: read.comment })
  } else if (read.comment !== null) lines.push({ kind: "comment", text: read.comment })
  return lines
}

// The UTC form of a time, to the second, as the zone file writes it.
export function utcText(seconds: number): string {
  return new Date(seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z")
}

// True where the record dialog takes a comment and an expiry time. A row that
// leaves with a replace of its set takes them only with new data: the add of
// the new data keeps the new record, so its notes go with it, and each value
// is judged as any carried one (review RN4-A-002). Without new data, the row
// leaves, and a note of it would be refused as `absent`.
export function takesNotes(leaves: boolean, full: boolean): boolean {
  return !leaves || full
}

// The blanks of the server between the words of a comment: a space, a tab
// and a carriage return. Other white space, such as a no-break space, is text
// of the comment (review RN4-A-007).
const BLANKS = /[ \t\r]+/

// The comment without the spaces at its ends, which the server refuses. Other
// characters at the ends stay, so a comment that the user did not touch stays
// the comment of the read.
export function serverTrim(comment: string): string {
  return comment.replace(/^ +| +$/g, "")
}

function phraseOf(key: string): Phrase {
  return { key, values: {} }
}
