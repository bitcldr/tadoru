// The comment and the expiry time of a record in the draft and the record
// dialog.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  commentError,
  expiryFieldText,
  expiryFromText,
  expirySeconds,
  expiryValue,
  MAX_EXPIRY,
  type NoteFields,
  noteChange,
  noteErrors,
  noteFields,
  noteLines,
  notesOfLine,
  takesNotes,
  utcText,
} from "../../../../features/zones/records/notes.ts"
import {
  changeBody,
  changeCount,
  dropReplacedNotes,
  dropStale,
  emptyDraft,
  lineCount,
  type RecordEdit,
  rowEdits,
  withEdit,
  withoutEdit,
  editOnto,
  withReplace,
  withRowDialog,
  withRowNotes,
  withSetTtl,
} from "../../../../features/zones/records/records-draft.ts"
import { changedLines } from "../../../../features/zones/records/row-marks.ts"
import { reviewHelpKey, reviewRows } from "../../../../features/zones/records/review-rows.ts"
import { english, withZone } from "../../../helpers.ts"

const APEX = "home.arpa."
const WWW = "www.home.arpa. 300 IN A 192.168.1.10"
const MAIL = "mail.home.arpa. 300 IN A 192.168.1.40"
const NOW = 1_800_000_000
const LATER = NOW + 86_400
const ROW = { record: WWW, off: false, comment: "the web server", expires_at: LATER }
const BARE = { record: WWW, off: false }
const keep: NoteFields["expiry"] = { kind: "keep" }

function read(lines: { record: string; off: boolean; comment?: string; expires_at?: number }[], complete = true) {
  return { lines, complete }
}

test("notesOfLine gives the comment and the expiry time of a line, and none where it has none", () => {
  assert.deepEqual(notesOfLine(ROW), { comment: "the web server", expiresAt: LATER })
  assert.deepEqual(notesOfLine(BARE), { comment: null, expiresAt: null })
  assert.deepEqual(notesOfLine(undefined), { comment: null, expiresAt: null })
})

test("a change of the comment alone is one change of its row, and it saves", () => {
  const draft = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: "the new web server", expiry: keep })
  assert.deepEqual(draft.edits, [{ kind: "notes", line: WWW, notes: { comment: "the new web server" } }])
  assert.equal(changeCount(draft), 1)
  assert.deepEqual(changeBody(draft).body, { notes: [{ record: WWW, comment: "the new web server" }] })
  assert.deepEqual([...changedLines(draft, read([ROW]))], [WWW])
  assert.ok(rowEdits(draft).has(WWW))
})

test("notes equal to the read give no change, and take back an earlier one", () => {
  const same = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: " the web server ", expiry: keep })
  assert.deepEqual(same, emptyDraft())
  const changed = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: "x", expiry: keep })
  const back = withRowDialog(changed, ROW, "192.168.1.10", "", { comment: "the web server", expiry: keep })
  assert.deepEqual(back.edits, [])
})

test("an edit of data carries both notes to the new line, and counts as one change of three lines", () => {
  const draft = withRowDialog(emptyDraft(), ROW, "192.168.1.11", "", noteFields(notesOfLine(ROW), undefined))
  const edit = draft.edits[0]
  assert.equal(edit?.kind, "edit")
  assert.deepEqual(edit?.kind === "edit" ? edit.notes : null, { comment: "the web server", expires_at: LATER })
  assert.equal(changeCount(draft), 1)
  const { body, origins } = changeBody(draft)
  assert.deepEqual(body.notes, [
    { record: "www.home.arpa. IN A 192.168.1.11", comment: "the web server", expires_at: LATER },
  ])
  assert.equal(lineCount(body), 3)
  assert.deepEqual(origins.at(-1), { list: "notes", index: 0, id: `row ${WWW}` })
})

test("an edit of data with no dialog notes still carries the notes of the read", () => {
  const draft = withRowDialog(emptyDraft(), ROW, "192.168.1.11", "", null)
  const edit = draft.edits[0]
  assert.deepEqual(edit?.kind === "edit" ? edit.notes : null, { comment: "the web server", expires_at: LATER })
})

test("a second edit of the data keeps the notes of the first and names the newest line", () => {
  const first = withRowDialog(emptyDraft(), ROW, "192.168.1.11", "", { comment: "first", expiry: keep })
  const fields = noteFields(notesOfLine(ROW), first.edits[0])
  assert.deepEqual(fields, { comment: "first", expiry: keep })
  const second = withRowDialog(first, ROW, "192.168.1.12", "", fields)
  assert.equal(second.edits.length, 1)
  assert.deepEqual(changeBody(second).body.notes, [
    { record: "www.home.arpa. IN A 192.168.1.12", comment: "first", expires_at: LATER },
  ])
})

test("a removal drops the notes of its row, and a turn off keeps them", () => {
  const noted = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: "x", expiry: keep })
  const removed = withEdit(noted, { kind: "remove", line: WWW })
  assert.equal(changeBody(removed).body.notes, undefined)
  const off = withEdit(noted, { kind: "turnOff", line: WWW })
  assert.deepEqual(off.edits, [{ kind: "turnOff", line: WWW, notes: { comment: "x" } }])
  assert.deepEqual(changeBody(off).body.notes, [{ record: WWW, comment: "x" }])
  assert.deepEqual(withoutEdit(off, `row ${WWW}`).edits, [])
})

test("an add with a comment names its own line in its note", () => {
  const line = "nas.home.arpa. IN A 192.168.1.20"
  const notes = noteChange(notesOfLine(undefined), { comment: "the NAS", expiry: keep }, true)
  const draft = withEdit(emptyDraft(), { kind: "add", line, ...(notes ? { notes } : {}) })
  assert.deepEqual(changeBody(draft).body.notes, [{ record: line, comment: "the NAS" }])
  assert.equal(noteChange(notesOfLine(undefined), { comment: "  ", expiry: keep }, true), undefined)
})

test("dropStale keeps the notes of an add and of an edit, and drops a change of notes of a row that is gone", () => {
  const edit: RecordEdit = {
    kind: "edit",
    old: MAIL,
    line: "mail.home.arpa. IN A 192.168.1.41",
    notes: { comment: "mail" },
  }
  const add: RecordEdit = { kind: "add", line: "nas.home.arpa. IN A 192.168.1.20", notes: { comment: "nas" } }
  const notes: RecordEdit = { kind: "notes", line: WWW, notes: { comment: "gone" } }
  const draft = [edit, add, notes].reduce(withEdit, emptyDraft())
  const after = dropStale(draft, read([{ record: MAIL, off: false }]))
  assert.deepEqual(after.draft.edits, [edit, add])
  assert.deepEqual(after.dropped, [{ kind: "note", line: WWW, why: "gone" }])
  assert.deepEqual(dropStale(draft, read([{ record: MAIL, off: false }], false)).dropped, [])
})

test("a replace drops a change of the notes of a row that leaves, and keeps one of a row that stays", () => {
  const noted = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: "x", expiry: keep })
  const replaced = withReplace(
    withEdit(noted, { kind: "add", line: "www.home.arpa. IN A 192.168.1.30" }),
    "www.home.arpa.",
    "A",
  )
  const after = dropReplacedNotes(replaced, read([ROW]))
  assert.deepEqual(
    after.draft.edits.map((edit) => edit.kind),
    ["add"],
  )
  assert.deepEqual(after.dropped, [{ kind: "note", line: WWW, why: "replaced" }])
  // A row that an add names stays, so its note stays.
  const kept = withReplace(
    withEdit(noted, { kind: "add", line: "www.home.arpa. IN A 192.168.1.10" }),
    "www.home.arpa.",
    "A",
  )
  assert.deepEqual(dropReplacedNotes(kept, read([ROW])).dropped, [])
  // A row that is off stays off, so its note stays.
  assert.deepEqual(dropReplacedNotes(replaced, read([{ ...ROW, off: true }])).dropped, [])
})

test("the review shows a change of the notes alone by what changes, and an edit only the notes that the user changed", () => {
  const comment = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: "x", expiry: keep })
  const row = reviewRows(comment, APEX, read([ROW]))[0]
  assert.equal(row?.verb, "zones.notes.reviewComment")
  assert.deepEqual(row?.notes, { comment: "x" })
  const both = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: "", expiry: { kind: "clear" } })
  assert.equal(reviewRows(both, APEX, read([ROW]))[0]?.verb, "zones.notes.reviewBoth")
  assert.deepEqual(reviewRows(both, APEX, read([ROW]))[0]?.notes, { comment: null, expiresAt: null })
  const clear = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", {
    comment: "the web server",
    expiry: { kind: "clear" },
  })
  assert.equal(reviewRows(clear, APEX, read([ROW]))[0]?.verb, "zones.notes.reviewExpiry")
  const carried = withRowDialog(emptyDraft(), ROW, "192.168.1.11", "", noteFields(notesOfLine(ROW), undefined))
  assert.equal(reviewRows(carried, APEX, read([ROW]))[0]?.notes, undefined)
  const changed = withRowDialog(emptyDraft(), ROW, "192.168.1.11", "", { comment: "new", expiry: keep })
  assert.deepEqual(reviewRows(changed, APEX, read([ROW]))[0]?.notes, { comment: "new" })
})

test("noteErrors judges each carried value as a new one", () => {
  const long = "x".repeat(1025)
  const tab = { record: WWW, off: false, comment: "a\tb" }
  assert.equal(
    noteErrors(notesOfLine({ ...BARE, comment: long }), { comment: long, expiry: keep }, true, NOW).comment?.key,
    "zones.notes.commentLong",
  )
  assert.equal(
    noteErrors(notesOfLine(tab), { comment: "a\tb", expiry: keep }, true, NOW).comment?.key,
    "zones.notes.commentControl",
  )
  const marked = ";expires=2026-12-01T00:00:00Z the test page"
  assert.equal(
    noteErrors(notesOfLine({ ...BARE, comment: marked }), { comment: marked, expiry: keep }, true, NOW).comment?.key,
    "zones.notes.commentMark",
  )
  // A change of the notes alone keeps such a comment, so it is no error.
  assert.deepEqual(noteErrors(notesOfLine(tab), { comment: "a\tb", expiry: keep }, false, NOW), {})
})

test("noteErrors stops the carry of a time in the past, and a change of the notes alone keeps it", () => {
  const past = { ...BARE, expires_at: NOW - 60 }
  assert.equal(
    noteErrors(notesOfLine(past), { comment: "", expiry: keep }, true, NOW).expiry?.key,
    "zones.notes.carryPast",
  )
  assert.deepEqual(noteErrors(notesOfLine(past), { comment: "", expiry: { kind: "clear" } }, true, NOW), {})
  assert.deepEqual(noteErrors(notesOfLine(past), { comment: "x", expiry: keep }, false, NOW), {})
})

test("noteErrors judges a new time: one minute ago, past the year 9999, and one that is to come", () => {
  // The field holds a time of the browser, and the last second of 9999 is in UTC, so the
  // test sets the zone to UTC.
  withZone("UTC", () => {
    const ago = { kind: "set", text: expiryFieldText(NOW - 60) } as const
    assert.equal(
      noteErrors(notesOfLine(BARE), { comment: "", expiry: ago }, false, NOW).expiry?.key,
      "zones.notes.expiryPast",
    )
    const far = { kind: "set", text: "10000-01-01T00:00" } as const
    assert.equal(
      noteErrors(notesOfLine(BARE), { comment: "", expiry: far }, false, NOW).expiry?.key,
      "zones.notes.expiryFar",
    )
    const soon = { kind: "set", text: expiryFieldText(NOW + 3600) } as const
    assert.deepEqual(noteErrors(notesOfLine(BARE), { comment: "", expiry: soon }, false, NOW), {})
    assert.ok(MAX_EXPIRY < (expirySeconds(far.text) ?? 0))
  })
})

test("a time whose text is the text of the read keeps the read to the second", () => {
  // 00:00:30 shows as 00:00 in the field. Untouched, it sends no expires_at.
  const thirty = { ...BARE, expires_at: LATER + 30 }
  const fields: NoteFields = { comment: "", expiry: { kind: "set", text: expiryFieldText(LATER + 30) } }
  assert.equal(noteChange(notesOfLine(thirty), fields, false), undefined)
  assert.deepEqual(noteChange(notesOfLine(thirty), fields, true), { expires_at: LATER + 30 })
  // A local time that a clock change repeats reads back as one of its two
  // instants. The text of the read keeps the instant of the read.
  const text = expiryFieldText(LATER + 3600)
  assert.equal(
    noteChange(
      notesOfLine({ ...BARE, expires_at: LATER + 3600 }),
      { comment: "", expiry: { kind: "set", text } },
      false,
    ),
    undefined,
  )
})

test("commentError takes 1024 octets of UTF-8 and a word that does not start with a mark", () => {
  assert.equal(commentError("é".repeat(512)), null)
  assert.equal(commentError("é".repeat(513))?.key, "zones.notes.commentLong")
  assert.equal(commentError("a\u0085b")?.key, "zones.notes.commentControl")
  assert.equal(commentError("note ;refreshed=x")?.key, "zones.notes.commentMark")
  assert.equal(commentError("note ; expires=x"), null)
})

test("an edit of data that empties the comment and clears the time sends no note, and stays so on a reopen", () => {
  const cleared: NoteFields = { comment: "", expiry: { kind: "clear" } }
  const draft = withRowDialog(emptyDraft(), ROW, "192.168.1.11", "", cleared)
  const edit = draft.edits[0]
  assert.equal(edit?.kind, "edit")
  assert.equal(edit?.kind === "edit" ? edit.notes : "x", undefined)
  assert.deepEqual(noteFields(notesOfLine(ROW), edit), cleared)
  assert.deepEqual(reviewRows(draft, APEX, read([ROW]))[0]?.notes, { comment: null, expiresAt: null })
  const again = withRowDialog(draft, ROW, "192.168.1.11", "", noteFields(notesOfLine(ROW), edit))
  assert.equal(changeBody(again).body.notes, undefined)
})

test("two changes that name one record send one note, the later one winning for its fields", () => {
  const noted = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: "row", expiry: keep })
  const kept = withEdit(noted, {
    kind: "add",
    line: "www.home.arpa. IN A 192.168.1.10",
    notes: { expires_at: LATER + 60 },
  })
  const { body, origins } = changeBody(kept)
  assert.equal(body.notes?.length, 1)
  assert.deepEqual(body.notes?.[0], { record: WWW, comment: "row", expires_at: LATER + 60 })
  assert.deepEqual(
    origins.filter((origin) => origin.list === "notes").map((origin) => origin.index),
    [0, 0],
  )
})

test("new data that another served record has carries nothing onto it", () => {
  const other = { record: "www.home.arpa. 300 IN A 192.168.1.11", off: false, comment: "the other one" }
  const lines = read([ROW, other])
  const draft = withRowDialog(emptyDraft(), ROW, "192.168.1.11", "", noteFields(notesOfLine(ROW), undefined), lines)
  const edit = draft.edits[0]
  assert.equal(edit?.kind === "edit" ? edit.notes : "x", undefined)
  assert.equal(changeBody(draft).body.notes, undefined)
  assert.equal(reviewRows(draft, APEX, lines)[0]?.notes, undefined)
})

test("the blanks of a comment are those of the server: a no-break space is text", () => {
  assert.equal(commentError("a\u00a0;expires=x"), null)
  assert.equal(commentError("a\t;expires=x")?.key, "zones.notes.commentControl")
  assert.equal(commentError("a ;expires=x")?.key, "zones.notes.commentMark")
  const nbsp = { ...BARE, comment: "\u00a0indented" }
  assert.equal(noteChange(notesOfLine(nbsp), { comment: "\u00a0indented", expiry: keep }, false), undefined)
  assert.deepEqual(noteChange(notesOfLine(BARE), { comment: "  spaced  ", expiry: keep }, false), { comment: "spaced" })
})

test("expirySeconds reads a year below 100 as it is, and refuses a day or a month out of its range", () => {
  const early = expirySeconds("0099-01-01T00:00")
  assert.ok(early !== null && new Date(early * 1000).getFullYear() === 99)
  assert.equal(expirySeconds("2026-02-30T00:00"), null)
  assert.equal(expirySeconds("2026-13-01T00:00"), null)
  assert.equal(expirySeconds("2026-12-01T24:00"), null)
  assert.equal(expiryFieldText(expirySeconds("2026-12-01T09:30") ?? 0), "2026-12-01T09:30")
})

test("each key that noteErrors and the review of notes give has a text", () => {
  for (const key of [
    "zones.notes.commentLong",
    "zones.notes.commentControl",
    "zones.notes.commentMark",
    "zones.notes.expiryPast",
    "zones.notes.expiryFar",
    "zones.notes.carryPast",
    "zones.notes.reviewComment",
    "zones.notes.reviewExpiry",
    "zones.notes.reviewBoth",
  ]) {
    assert.equal(typeof english(key), "string", key)
  }
})

test("a row that leaves with a replace takes notes only with new data, and a past carried time then stops it", () => {
  assert.equal(takesNotes(true, false), false)
  assert.equal(takesNotes(true, true), true)
  assert.equal(takesNotes(false, false), true)
  const past = { ...BARE, comment: "a\tb", expires_at: NOW - 60 }
  const errors = noteErrors(notesOfLine(past), noteFields(notesOfLine(past), undefined), true, NOW)
  assert.equal(errors.expiry?.key, "zones.notes.carryPast")
  assert.equal(errors.comment?.key, "zones.notes.commentControl")
})

test("the help of the review does not say that the serial moves for a draft of notes alone", () => {
  const noted = withRowDialog(emptyDraft(), ROW, "192.168.1.10", "", { comment: "x", expiry: keep })
  assert.equal(reviewHelpKey(noted), "zones.edit.reviewHelpNotes")
  assert.equal(reviewHelpKey(withEdit(noted, { kind: "remove", line: MAIL })), "zones.edit.reviewHelp")
  assert.equal(reviewHelpKey(emptyDraft()), "zones.edit.reviewHelp")
  assert.equal(typeof english("zones.edit.reviewHelpNotes"), "string")
})

test("noteLines gives the expiry time and then the comment, and none for a record with neither", () => {
  assert.deepEqual(noteLines(notesOfLine(ROW), undefined, NOW), [
    { kind: "expiry", at: LATER, past: false },
    { kind: "comment", text: "the web server" },
  ])
  assert.deepEqual(noteLines(notesOfLine(BARE), undefined, NOW), [])
  assert.deepEqual(noteLines(notesOfLine({ ...BARE, expires_at: NOW }), undefined, NOW), [
    { kind: "expiry", at: NOW, past: true },
  ])
})

test("noteLines shows a change of the draft over the read, struck only where the read had a value", () => {
  const changed: RecordEdit = { kind: "notes", line: WWW, notes: { comment: null, expires_at: LATER + 60 } }
  assert.deepEqual(noteLines(notesOfLine(ROW), changed, NOW), [
    { kind: "expiry", at: LATER + 60, old: LATER, past: false },
    { kind: "comment", text: null, old: "the web server" },
  ])
  const added: RecordEdit = { kind: "notes", line: WWW, notes: { comment: "new" } }
  assert.deepEqual(noteLines(notesOfLine(BARE), added, NOW), [{ kind: "comment", text: "new" }])
  // A removal changes no note; the table passes it as gone, which strikes them.
  assert.deepEqual(
    noteLines(notesOfLine(ROW), { kind: "remove", line: WWW }, NOW),
    noteLines(notesOfLine(ROW), undefined, NOW),
  )
})

test("utcText writes a time as the zone file does", () => {
  assert.equal(utcText(1796083200), "2026-12-01T00:00:00Z")
})

test("Edit comment of a row that is off changes its notes alone, and rides on its turn on", () => {
  const off = { ...ROW, off: true }
  const noted = withRowNotes(emptyDraft(), off, { comment: "before the move", expiry: keep })
  assert.deepEqual(noted.edits, [{ kind: "notes", line: WWW, notes: { comment: "before the move" } }])
  const on = withEdit(emptyDraft(), { kind: "turnOn", line: WWW })
  const both = withRowNotes(on, off, { comment: "back", expiry: keep })
  assert.deepEqual(both.edits, [{ kind: "turnOn", line: WWW, notes: { comment: "back" } }])
  assert.equal(withRowNotes(noted, off, { comment: "the web server", expiry: keep }).edits.length, 0)
  assert.equal(
    withRowNotes(withEdit(emptyDraft(), { kind: "remove", line: WWW }), off, { comment: "x", expiry: keep }).edits[0]
      ?.kind,
    "remove",
  )
})

test("Edit comment never changes the data or the TTL, also of a row that another change turned on", () => {
  // The dialog opened on an off row; the read now shows it on, and the draft
  // has a new TTL of its set.
  const retimed = withSetTtl(emptyDraft(), WWW, "600")
  const after = withRowNotes(retimed, ROW, { comment: "x", expiry: keep })
  assert.deepEqual(after.ttls, retimed.ttls)
  assert.deepEqual(after.edits, [{ kind: "notes", line: WWW, notes: { comment: "x" } }])
  assert.ok(after.edits.every((edit) => edit.kind !== "edit"))
})

test("Edit of a row that another change turned off stays a no-op, whatever its fields", () => {
  const off = { ...ROW, off: true }
  const draft = withSetTtl(emptyDraft(), WWW, "600")
  assert.equal(withRowDialog(draft, off, "192.168.1.21", "300", { comment: "new", expiry: keep }), draft)
})

test("noteLines strikes the notes of a row that leaves, and gives nothing new for it", () => {
  assert.deepEqual(noteLines(notesOfLine(ROW), { kind: "remove", line: WWW }, NOW, true), [
    { kind: "expiry", at: LATER, past: false, struck: true },
    { kind: "comment", text: "the web server", struck: true },
  ])
  // New data that another served record has: no "No comment" under it.
  const onto: RecordEdit = { kind: "edit", old: WWW, line: "www.home.arpa. IN A 192.168.1.11" }
  const other = { record: "www.home.arpa. 300 IN A 192.168.1.11", off: false, comment: "kept" }
  assert.ok(editOnto(onto, [ROW, other]))
  const lines = noteLines(notesOfLine(ROW), onto, NOW, editOnto(onto, [ROW, other]))
  assert.ok(lines.every((line) => line.struck === true))
  assert.ok(!lines.some((line) => (line.kind === "comment" ? line.text === null : line.at === null)))
  assert.equal(editOnto(onto, [ROW]), false)
})

test("the expiry field shows the time of the read, and a new text gives the change", () => {
  const read = notesOfLine(ROW)
  assert.equal(expiryValue(read, keep), expiryFieldText(LATER))
  assert.equal(expiryValue(read, { kind: "clear" }), "")
  assert.equal(expiryValue(notesOfLine(BARE), keep), "")
  assert.equal(expiryValue(read, { kind: "set", text: "2027-01-01T00:00" }), "2027-01-01T00:00")
  assert.deepEqual(expiryFromText(read, ""), { kind: "clear" })
  assert.deepEqual(expiryFromText(notesOfLine(BARE), ""), keep)
  assert.deepEqual(expiryFromText(read, expiryFieldText(LATER)), keep)
  assert.deepEqual(expiryFromText(read, "2027-01-01T00:00"), { kind: "set", text: "2027-01-01T00:00" })
  // A new time of the field goes in the change, and an emptied field clears.
  const set = noteChange(read, { comment: "the web server", expiry: expiryFromText(read, "2027-01-01T00:00") }, false)
  assert.deepEqual(set, { expires_at: expirySeconds("2027-01-01T00:00") })
  const cleared = noteChange(read, { comment: "the web server", expiry: expiryFromText(read, "") }, false)
  assert.deepEqual(cleared, { expires_at: null })
})

test("a time that does not read is an error and never a clear", () => {
  const read = notesOfLine(ROW)
  const odd: NoteFields = { comment: "", expiry: { kind: "set", text: "2026-02-30T00:00" } }
  assert.equal(noteErrors(read, odd, true, NOW).expiry?.key, "zones.notes.expiryUnread")
  assert.notEqual(noteChange(read, odd, false)?.expires_at, null)
  assert.notEqual(noteChange(read, odd, true)?.expires_at, null)
  assert.equal(noteErrors(notesOfLine(BARE), odd, true, NOW).expiry?.key, "zones.notes.expiryUnread")
})

test("a half-typed time is an error and never a clear", () => {
  const read = notesOfLine(ROW)
  const half = expiryFromText(read, "", true)
  assert.deepEqual(half, { kind: "set", text: "" })
  const fields: NoteFields = { comment: "the web server", expiry: half }
  assert.equal(noteErrors(read, fields, false, NOW).expiry?.key, "zones.notes.expiryIncomplete")
  assert.equal(noteChange(read, fields, false), undefined)
  assert.equal(
    noteErrors(notesOfLine(BARE), { comment: "", expiry: half }, true, NOW).expiry?.key,
    "zones.notes.expiryIncomplete",
  )
  // An emptied field that the browser holds whole is a clear.
  assert.deepEqual(expiryFromText(read, "", false), { kind: "clear" })
})
