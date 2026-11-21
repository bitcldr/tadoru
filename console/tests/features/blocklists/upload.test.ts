// The pure rules of the upload of a list file (docs/07-parity/03-blocklists.md,
// "Upload a list from this computer" and "The review of a write", ADR-069).
import assert from "node:assert/strict"
import { test } from "node:test"

import { readFileSync } from "node:fs"

import { placesOf } from "../../../features/blocklists/sources.ts"
import {
  acceptAfter,
  acceptOf,
  offersUpload,
  staleLine,
  UNKNOWN_LINE,
  UPLOAD_LIMIT,
  uploadCheck,
  type UploadForm,
  uploadPhrase,
  uploadProblem,
  type UploadRequest,
  uploadReview,
  writeWaits,
} from "../../../features/blocklists/upload.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { Entry } from "../../../lib/drafts/list-changes.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { nextPending, nextSend, type PendingWrite, writeKey, writeOutcome } from "../../../lib/drafts/write.ts"
import { fileText, type FileText } from "../../../lib/file-text.ts"
import type { OpenApiDocument } from "../../../lib/api/openapi.ts"
import { english, readFixture, ROOT } from "../../helpers.ts"

// A stub of t that gives the English text, as the page does.
const t = (key: string, values?: Record<string, unknown>) =>
  String(english(key) ?? key).replace(/\{\{(\w+)[^}]*\}\}/g, (_, name: string) => String(values?.[name] ?? ""))

const OURS: Entry = { id: "ours", path: "blocklists/ours.txt" }
const WEB: Entry = { id: "web", url: "https://example.org/list.txt" }
const MINE: Entry = { id: "mine", path: "lists/mine.txt" }
const READ = { read: [OURS, WEB], draft: [OURS, WEB] }
const TEXT: FileText = { ok: true, text: "ads.example.com\n" }

function form(id: string, extra: Partial<UploadForm> = {}): UploadForm {
  return { kind: "add", id, action: "block", file: TEXT, ...extra }
}

function idError(check: ReturnType<typeof uploadCheck>): string | undefined {
  return check.kind === "errors" ? check.errors.id?.key : undefined
}

function fileError(check: ReturnType<typeof uploadCheck>): string | undefined {
  return check.kind === "errors" ? check.errors.file?.key : undefined
}

test("a new list cannot take the name of an uploaded list, of a list at a web address or of a list in the draft", () => {
  const held = { read: [OURS, WEB], draft: [OURS, WEB, MINE] }
  for (const id of ["ours", "web", "mine"]) {
    assert.equal(idError(uploadCheck(form(id), held, null)), "blocklists.dialog.idTaken", id)
  }
  // A list that the draft removed is still in the read.
  assert.equal(idError(uploadCheck(form("web"), { read: [WEB], draft: [] }, null)), "blocklists.dialog.idTaken")
  assert.deepEqual(uploadCheck(form(" fresh "), held, null), {
    kind: "ready",
    request: { id: "fresh", action: "block", text: "ads.example.com\n" },
  })
})

test("a name with an upper case letter, another sign or more than 40 letters is not a source id", () => {
  for (const id of ["Ours", "our_list", "our.list", "ours list", "a".repeat(41)]) {
    assert.equal(idError(uploadCheck(form(id), READ, null)), "blocklists.dialog.idInvalid", id)
  }
  assert.equal(uploadCheck(form("a".repeat(40)), READ, null).kind, "ready")
  assert.equal(uploadCheck(form("my-list-2"), READ, null).kind, "ready")
  assert.equal(idError(uploadCheck(form("  "), READ, null)), "settings.table.required")
})

test("a name that a pending key covers gives no idTaken, and a change of the file or the action checks it again", () => {
  const pending: PendingWrite<UploadRequest> = {
    key: "k1",
    request: { id: "ours", action: "block", text: "ads.example.com\n" },
  }
  // The upload of an unknown outcome landed, so the read holds the id now.
  assert.deepEqual(uploadCheck(form("ours"), READ, pending), { kind: "ready", request: pending.request })
  assert.equal(idError(uploadCheck(form("ours", { action: "allow" }), READ, pending)), "blocklists.dialog.idTaken")
  const other = form("ours", { file: { ok: true, text: "other.example.com\n" } })
  assert.equal(idError(uploadCheck(other, READ, pending)), "blocklists.dialog.idTaken")
  // A file that the field refuses has no request, so no pending key covers it.
  const unread = form("ours", { file: { ok: false, error: "unread" } })
  assert.equal(idError(uploadCheck(unread, READ, pending)), "blocklists.dialog.idTaken")
})

test("a large, an empty, a non-UTF-8 and an unreadable file give their own words, and no file asks for one", async () => {
  const large = await fileText(new Blob([new Uint8Array(UPLOAD_LIMIT + 1)]), UPLOAD_LIMIT)
  const empty = await fileText(new Blob([]), UPLOAD_LIMIT)
  const latin = await fileText(new Blob([new Uint8Array([0x63, 0x61, 0x66, 0xe9])]), UPLOAD_LIMIT)
  const unread = await fileText({ size: 4, arrayBuffer: () => Promise.reject(new Error("gone")) }, UPLOAD_LIMIT)
  const none = await fileText(null, UPLOAD_LIMIT)
  const cases: [FileText, string][] = [
    [large, "blocklists.dialog.fileTooLarge"],
    [empty, "blocklists.dialog.fileEmpty"],
    [latin, "blocklists.dialog.fileNotText"],
    [unread, "blocklists.dialog.fileUnread"],
    [none, "blocklists.dialog.fileNeeded"],
  ]
  for (const [file, key] of cases) {
    const check = uploadCheck(form("fresh", { file }), READ, null)
    assert.equal(fileError(check), key, key)
    assert.equal(idError(check), undefined, key)
  }
  // A file of 16 MiB passes.
  const most = await fileText(new Blob([new Uint8Array(UPLOAD_LIMIT).fill(0x61)]), UPLOAD_LIMIT)
  assert.equal(uploadCheck(form("fresh", { file: most }), READ, null).kind, "ready")
  // The name and the file each give their error at once.
  const both = uploadCheck(form("Ours", { file: empty }), READ, null)
  assert.equal(idError(both), "blocklists.dialog.idInvalid")
  assert.equal(fileError(both), "blocklists.dialog.fileEmpty")
})

test("a new version takes the name of its row, and a list that the read no longer holds as uploaded is gone", () => {
  const version = form("ours", { kind: "version", action: "allow" })
  assert.deepEqual(uploadCheck(version, READ, null), {
    kind: "ready",
    request: { id: "ours", action: "allow", text: "ads.example.com\n" },
  })
  const gone = { kind: "gone", line: { key: "blocklists.deleteGone", values: { id: "ours" } } }
  // After a 409 stale-revision, the new read lacks the list, or holds it at a web address.
  assert.deepEqual(uploadCheck(version, { read: [WEB], draft: [WEB] }, null), gone)
  const moved = { read: [{ id: "ours", url: "https://example.org/ours.txt" }], draft: [] }
  assert.deepEqual(uploadCheck(version, moved, null), gone)
})

test("after a 409 stale-revision, the check of the new read decides the line", () => {
  // The other change added the same name, so the line is under "Name".
  const added = uploadCheck(form("fresh"), { read: [{ id: "fresh", path: "blocklists/fresh.txt" }], draft: [] }, null)
  assert.equal(idError(added), "blocklists.dialog.idTaken")
  assert.equal(staleLine(added), null)
  const gone = uploadCheck(form("ours", { kind: "version" }), { read: [], draft: [] }, null)
  assert.equal(staleLine(gone), null)
  assert.deepEqual(staleLine(uploadCheck(form("fresh"), READ, null)), { key: "blocklists.upload.stale", values: {} })
})

test("an upload waits for a change in the draft first, then for Refresh all, then for a save", () => {
  assert.equal(writeWaits(false, false, false), null)
  assert.equal(writeWaits(true, false, false)?.key, "blocklists.dialog.uploadWaits")
  assert.equal(writeWaits(true, false, false, "row")?.key, "blocklists.changesFirst")
  assert.equal(writeWaits(false, true, false)?.key, "blocklists.waitsRefresh")
  assert.equal(writeWaits(false, false, true)?.key, "blocklists.waitsSave")
  assert.equal(writeWaits(true, true, true)?.key, "blocklists.dialog.uploadWaits")
  // With no tag of a read, such as after a save, the write waits for the read, last.
  assert.equal(writeWaits(false, false, false, "add", false)?.key, "blocklists.waitsRead")
  assert.equal(writeWaits(false, false, true, "add", false)?.key, "blocklists.waitsSave")
  assert.equal(writeWaits(false, false, false, "add", true), null)
  assert.equal(t("blocklists.waitsRead"), "This waits until the page reads blocking.toml again.")
  assert.equal(writeWaits(false, true, true, "row")?.key, "blocklists.waitsRefresh")
  assert.equal(writeWaits(false, false, true, "row")?.key, "blocklists.waitsSave")
})

// The line and the facts of a review as the screen shows them.
function shown(review: ReturnType<typeof uploadReview>): { line: string; facts: [string, string, boolean][] } {
  const text = (value: { key: string; values: Record<string, unknown> } | string) =>
    typeof value === "string" ? value : t(value.key, value.values)
  return {
    line: text(review.line),
    facts: review.facts.map((fact) => [text(fact.label), text(fact.value), fact.mono === true]),
  }
}

const FILE = { name: "ours.txt", size: 8397 }

test("the review of a new upload adds the list, with each fact and the size of the file", () => {
  const request: UploadRequest = { id: "ours", action: "block", text: "x" }
  assert.deepEqual(shown(uploadReview(request, FILE, null, "en", t)), {
    line: "Add ours",
    facts: [
      ["List", "ours", true],
      ["What the list does", "Block these names", false],
      ["File", "ours.txt, 8.2 KiB", false],
      ["Where", "blocklists/ours.txt", true],
    ],
  })
})

test("the review of a new version changes the file, and the action where it changes", () => {
  const block: UploadRequest = { id: "ours", action: "block", text: "x" }
  assert.deepEqual(shown(uploadReview(block, FILE, OURS, "en", t)).line, "Change ours: file")
  const allow: UploadRequest = { ...block, action: "allow" }
  assert.deepEqual(shown(uploadReview(allow, FILE, OURS, "en", t)), {
    line: "Change ours: file, action",
    facts: [
      ["List", "ours", true],
      ["What the list does", "Allow these names, in place of Block these names", false],
      ["File", "ours.txt, 8.2 KiB", false],
      ["Where", "blocklists/ours.txt", true],
    ],
  })
  // An allow list that stays an allow list changes the file alone.
  const before = { ...OURS, action: "allow", exceptions: null }
  assert.equal(shown(uploadReview(allow, FILE, before, "en", t)).line, "Change ours: file")
  assert.equal(
    shown(uploadReview(block, FILE, before, "en", t)).facts[1]?.[1],
    "Block these names, in place of Allow these names",
  )
})

test("a new version that turns a block list with exceptions to allow says that the server removes them", () => {
  const before = { ...OURS, exceptions: "global" }
  const allow: UploadRequest = { id: "ours", action: "allow", text: "x" }
  const review = shown(uploadReview(allow, { name: "big.txt", size: 20 * 1024 * 1024 + 300_000 }, before, "en", t))
  assert.equal(review.line, "Change ours: file, action, exceptions")
  assert.deepEqual(review.facts.slice(2), [
    ["File", "big.txt, 20.3 MiB", false],
    ["Where", "blocklists/ours.txt", true],
    ["Its allow rules cancel", "Removed", false],
  ])
  // A block list keeps its exceptions.
  const block = shown(uploadReview({ ...allow, action: "block" }, FILE, before, "en", t))
  assert.equal(block.line, "Change ours: file")
  assert.equal(block.facts.length, 4)
})

function problem(status: number, type: string, extra: Record<string, unknown> = {}): Problem {
  return { type: `/problems/${type}`, title: type, status, detail: `words of ${type}`, ...extra }
}

test("each refusal shows under its field or under the review", () => {
  const id = "ours"
  assert.deepEqual(uploadProblem(problem(409, "source-not-uploaded"), id, "add"), {
    field: "id",
    phrase: { key: "blocklists.upload.notUploaded", values: { id } },
    lines: [],
  })
  assert.deepEqual(uploadProblem(problem(404, "not-found"), id, "add"), { field: "id", phrase: null, lines: [] })
  assert.deepEqual(uploadProblem(problem(413, "body-too-large"), id, "add"), { field: "file", phrase: null, lines: [] })
  assert.deepEqual(uploadProblem(problem(400, "unreadable-body"), id, "add"), {
    field: "file",
    phrase: null,
    lines: [],
  })
  assert.deepEqual(uploadProblem(problem(503, "busy"), id, "add"), {
    field: null,
    phrase: { key: "blocklists.upload.busy", values: {} },
    lines: [],
  })
  // A 503 of another kind, a refused replay and any other problem give the words of the server under the review.
  for (const other of [
    problem(503, "too-many-changes"),
    problem(409, "already-refused"),
    problem(400, "bad-request"),
    problem(422, "accept-mismatch"),
  ]) {
    assert.deepEqual(uploadProblem(other, id, "add"), { field: null, phrase: null, lines: [] }, other.type)
  }
})

test("list-shared names the other list where the problem has a member source, and else says it plainly", () => {
  assert.deepEqual(uploadProblem(problem(409, "list-shared", { source: "tiny" }), "ours", "add"), {
    field: "id",
    phrase: { key: "blocklists.upload.shared", values: { other: "tiny", id: "ours" } },
    lines: [],
  })
  assert.equal(
    t("blocklists.upload.shared", { other: "tiny", id: "ours" }),
    "The list tiny reads blocklists/ours.txt too. Pick another name.",
  )
  const plain = { field: "id", phrase: { key: "blocklists.upload.sharedPlain", values: {} }, lines: [] }
  assert.deepEqual(uploadProblem(problem(409, "list-shared"), "ours", "add"), plain)
  assert.deepEqual(uploadProblem(problem(409, "list-shared", { source: 7 }), "ours", "add"), plain)
  assert.deepEqual(uploadProblem(problem(409, "list-shared", { source: "" }), "ours", "add"), plain)
})

// A new version has the fixed name of its row, so no refusal goes under "Name".
test("in a new version, list-shared and the other refusals of the name show under the review", () => {
  assert.deepEqual(uploadProblem(problem(409, "list-shared", { source: "tiny" }), "ours", "version"), {
    field: null,
    phrase: { key: "blocklists.upload.sharedPath", values: { other: "tiny" } },
    lines: [],
  })
  assert.equal(t("blocklists.upload.sharedPath", { other: "tiny" }), "Change the path of tiny first.")
  assert.deepEqual(uploadProblem(problem(409, "list-shared"), "ours", "version"), {
    field: null,
    phrase: { key: "blocklists.upload.sharedPathPlain", values: {} },
    lines: [],
  })
  for (const other of [problem(409, "source-not-uploaded"), problem(404, "not-found")]) {
    assert.deepEqual(uploadProblem(other, "ours", "version"), { field: null, phrase: null, lines: [] }, other.type)
  }
  // The refusals of the file stay under "File".
  assert.equal(uploadProblem(problem(413, "body-too-large"), "ours", "version").field, "file")
  assert.equal(uploadProblem(problem(422, "list-unusable"), "ours", "version").field, "file")
})

test("list-unusable shows under the file with the counts of the problem as lines", () => {
  const counts = {
    lines: 12,
    candidates: 10,
    ignored: 2,
    unsupported: 2,
    invalid: 9,
    unread: { modifier: 2, regex: 0, wildcard: 0, leading_dot: 0, cosmetic: 0, url: 0, other: 0 },
  }
  const refusal = uploadProblem(problem(422, "list-unusable", { gate: "not_a_list", counts }), "ours", "add")
  assert.equal(refusal.field, "file")
  assert.equal(refusal.phrase, null)
  assert.deepEqual(
    refusal.lines.map((line) => t(line.key, line.values)),
    [
      "12 lines",
      "10 lines meant as rules",
      "2 comments and blank lines",
      "2 rules in a syntax that the server cannot read",
      "9 lines with no usable name",
      "2 rules with a modifier",
    ],
  )
  // Too large has no counts, and a body that is no object gives no line.
  assert.deepEqual(uploadProblem(problem(422, "list-unusable", { gate: "too_large" }), "ours", "add").lines, [])
  assert.deepEqual(uploadProblem(problem(422, "list-unusable", { counts: [1] }), "ours", "add").lines, [])
  // The counts of the sort show where the gate came after it.
  const sorted = { ...counts, invalid: 0, duplicates: 3, cancelled: 0, cancels_unmatched: 1 }
  const keys = uploadProblem(problem(422, "list-unusable", { counts: sorted }), "ours", "add").lines.map(
    (line) => line.key,
  )
  assert.ok(keys.includes("blocklists.counts.duplicates"))
  assert.ok(keys.includes("blocklists.counts.cancelsUnmatched"))
  assert.ok(!keys.includes("blocklists.counts.invalid"))
})

test("a 200 and a keyed repeat give the saved toast with the revision of the answer", () => {
  const saved = { key: "blocklists.upload.saved", values: { id: "ours", revision: 12 }, toast: "saved" }
  assert.deepEqual(uploadPhrase({ revision: 12 }, "ours"), saved)
  const repeat = { revision: 12, command: "c1", source: "ours", repeat: true }
  assert.deepEqual(uploadPhrase(repeat, "ours"), saved)
  assert.equal(t(saved.key, saved.values), "ours is saved as revision 12. The server reads it in a moment.")
})

// Task 6: "A list shrinks".
const CHECKSUM = "b".repeat(64)

test("a 409 list-shrinks shows under the review and offers Upload it anyway with its checksum", () => {
  const shrinks = problem(409, "list-shrinks", { checksum: CHECKSUM })
  const words = { key: "blocklists.upload.shrinks", values: {} }
  for (const kind of ["add", "version"] as const) {
    assert.deepEqual(uploadProblem(shrinks, "ours", kind), { field: null, phrase: words, lines: [], accept: CHECKSUM })
  }
  assert.equal(
    t(words.key),
    "This file keeps fewer of the rules of the list before it than the list asks for, and the server asks before it serves it.",
  )
  assert.equal(english("blocklists.upload.anyway"), "Upload it anyway")
  // With no checksum to send, the line shows with no button.
  for (const checksum of [undefined, ""]) {
    const refusal = uploadProblem(problem(409, "list-shrinks", { checksum }), "ours", "add")
    assert.deepEqual(refusal, { field: null, phrase: words, lines: [] }, String(checksum))
  }
})

test("an accept is part of the request: the check carries it, and it takes its own key", () => {
  const plain: UploadRequest = { id: "fresh", action: "block", text: "ads.example.com\n" }
  const accepting: UploadRequest = { ...plain, accept: CHECKSUM }
  assert.deepEqual(uploadCheck(form("fresh", { accept: CHECKSUM }), READ, null), { kind: "ready", request: accepting })
  // The request with no accept has no key accept, as before.
  assert.deepEqual(uploadCheck(form("fresh"), READ, null), { kind: "ready", request: plain })
  // The send that the 409 list-shrinks refused settled its key, so the resend with accept takes a new key.
  const first = nextSend(null, plain, '"7"')
  const refused: SentOutcome<unknown> = {
    kind: "failed",
    problem: problem(409, "list-shrinks", { checksum: CHECKSUM }),
  }
  assert.equal(nextPending(first, first, refused), null)
  const anyway = nextSend(nextPending(first, first, refused), accepting, '"7"')
  assert.notEqual(anyway.key, first.key)
  assert.deepEqual(anyway.request, accepting)
  // A pending key of an accept covers the same request with accept, and not the request without it.
  const lost: SentOutcome<unknown> = { kind: "unknown", problem: { type: "console/network", title: "x", status: 0 } }
  const pending = nextPending(null, anyway, lost)
  assert.deepEqual(nextSend(pending, accepting, '"8"'), anyway)
  assert.notEqual(nextSend(pending, plain, '"8"').key, anyway.key)
  const after = { read: [OURS, { id: "fresh", path: "blocklists/fresh.txt" }], draft: [OURS] }
  assert.equal(uploadCheck(form("fresh", { accept: CHECKSUM }), after, pending).kind, "ready")
  assert.equal(idError(uploadCheck(form("fresh"), after, pending)), "blocklists.dialog.idTaken")
})

// UA6-A-001: after an unknown outcome of "Upload it anyway", "Back" and a new review of the same file
// take the accept of the pending upload, so the resend keeps its key.
test("a new review of the file of a pending accept takes its accept, and so its key", () => {
  const plain: UploadRequest = { id: "fresh", action: "block", text: "ads.example.com\n" }
  const accepting: UploadRequest = { ...plain, accept: CHECKSUM }
  const lost: SentOutcome<unknown> = { kind: "unknown", problem: { type: "console/network", title: "x", status: 0 } }
  const sent = nextSend(null, accepting, '"7"')
  const pending = nextPending(null, sent, lost)
  assert.equal(acceptOf(pending, plain), CHECKSUM)
  // The read again holds the list of the upload, which landed or not.
  const after = { read: [OURS, { id: "fresh", path: "blocklists/fresh.txt" }], draft: [OURS] }
  const check = uploadCheck(form("fresh", { accept: acceptOf(pending, plain) ?? undefined }), after, pending)
  assert.deepEqual(check, { kind: "ready", request: accepting })
  assert.equal(nextSend(pending, accepting, '"8"').key, sent.key)
  assert.equal(nextSend(pending, accepting, '"8"').etag, '"7"')
  // Another file, action or name, a pending upload with no accept, and no pending upload give none.
  for (const other of [
    { ...plain, text: "other.example.com\n" },
    { ...plain, action: "allow" as const },
    { ...plain, id: "x" },
  ]) {
    assert.equal(acceptOf(pending, other), null, JSON.stringify(other))
  }
  assert.equal(acceptOf(nextPending(null, nextSend(null, plain, '"7"'), lost), plain), null)
  assert.equal(acceptOf(null, plain), null)
})

// UA6-A-002: a 422 accept-mismatch drops the accept, so the next "Upload and save" sends without it
// and gets a new 409 list-shrinks with the checksum of this file.
test("a 422 accept-mismatch drops the accept, and every other refusal keeps it", () => {
  assert.equal(acceptAfter(CHECKSUM, problem(422, "accept-mismatch")), null)
  for (const other of [problem(409, "stale-revision"), problem(503, "busy"), problem(409, "list-shared")]) {
    assert.equal(acceptAfter(CHECKSUM, other), CHECKSUM, other.type)
  }
  assert.equal(acceptAfter(null, problem(409, "list-shared")), null)
})

// UA6-A-003: a keyed resend of a refused list-shrinks replays it as 409 already-refused, with no
// checksum, so no button shows. The refusal settles the key, so "Upload and save" takes a new key.
test("a replayed list-shrinks gives no Upload it anyway, and the next send takes a new key", () => {
  const replay = problem(409, "already-refused", { detail: "the list keeps 40 of the 1,000 rules" })
  assert.deepEqual(uploadProblem(replay, "ours", "add"), { field: null, phrase: null, lines: [] })
  const plain: UploadRequest = { id: "fresh", action: "block", text: "ads.example.com\n" }
  const sent = nextSend(null, plain, '"7"')
  const refused: SentOutcome<unknown> = { kind: "refused", problem: replay, replay: true }
  const pending = nextPending(sent, sent, refused)
  assert.equal(pending, null)
  assert.notEqual(nextSend(pending, plain, '"7"').key, sent.key)
})

test("an accepted list, a list that the server does not serve yet and a pass that runs give their toasts", () => {
  const base = { revision: 12, command: "c1", source: "ours" }
  const accepted = { key: "blocklists.upload.accepted", values: { id: "ours", revision: 12 }, toast: "saved" }
  assert.deepEqual(uploadPhrase({ ...base, accepted: true }, "ours"), accepted)
  assert.equal(t(accepted.key, accepted.values), "ours is saved as revision 12, and the server serves the new list.")
  const notAccepted = { key: "blocklists.upload.notAccepted", values: { id: "ours", revision: 12 }, toast: "saved" }
  assert.deepEqual(uploadPhrase({ ...base, accepted: false }, "ours"), notAccepted)
  assert.equal(
    t(notAccepted.key, notAccepted.values),
    "ours is saved as revision 12, but the server does not serve the new list yet. The row of the list says why.",
  )
  const running = { key: "blocklists.upload.running", values: { id: "ours", revision: 12 }, toast: "info" }
  assert.deepEqual(uploadPhrase({ ...base, pass_running: true }, "ours"), running)
  assert.equal(t(running.key, running.values), "ours is saved. The server still reads it. Read again in a minute.")
})

test("the line of an unknown outcome tells the user to read the list again", () => {
  assert.equal(
    t(UNKNOWN_LINE.key, UNKNOWN_LINE.values),
    "The server did not say whether the upload landed. Read the list again before you upload again.",
  )
})

// Task 5c: the third place of "Add a list", and the key on the page.
test("Add a list offers a file from this computer only where the server has the route of the upload", () => {
  const spec = readFixture()
  assert.equal(offersUpload(spec), true)
  const paths = { ...spec.paths }
  delete paths["/api/blocking/sources/{id}/list"]
  assert.equal(offersUpload({ ...spec, paths } as OpenApiDocument), false)
  assert.deepEqual(placesOf(false, true), ["url", "path", "upload"])
  assert.deepEqual(placesOf(false), ["url", "path"])
  // The form of a known list offers a web address alone, also with the route.
  assert.deepEqual(placesOf(true, true), ["url"])
})

const UNKNOWN: SentOutcome<unknown> = { kind: "unknown", problem: { type: "console/network", title: "x", status: 0 } }
const SAVED: SentOutcome<unknown> = { kind: "saved", answer: { revision: 12 } }

test("after an unknown outcome and a read that holds the id, the same request keeps its key and no idTaken", () => {
  const request: UploadRequest = { id: "fresh", action: "block", text: "ads.example.com\n" }
  const before = { read: [OURS], draft: [OURS] }
  const first = uploadCheck(form("fresh"), before, null)
  assert.equal(first.kind, "ready")
  const sent: PendingWrite<UploadRequest> = { key: writeKey(null, request), request }
  // The upload gave no answer, so the page keeps the key.
  const pending = nextPending(null, sent, UNKNOWN)
  assert.deepEqual(pending, sent)
  // The read again holds the list of the upload, which landed or not.
  const after = { read: [OURS, { id: "fresh", path: "blocklists/fresh.txt" }], draft: [OURS] }
  assert.deepEqual(uploadCheck(form("fresh"), after, pending), { kind: "ready", request })
  assert.equal(writeKey(pending, request), sent.key)
  // A new file is a new request: a new key, and the name is taken.
  const other = form("fresh", { file: { ok: true, text: "other.example.com\n" } })
  assert.equal(idError(uploadCheck(other, after, pending)), "blocklists.dialog.idTaken")
  // A known outcome settles the key of the send, and only that key.
  assert.equal(nextPending(pending, sent, SAVED), null)
  const newer = { key: "k2", request: { ...request, action: "allow" as const } }
  assert.deepEqual(nextPending(newer, sent, SAVED), newer)
})

test("nextSend keeps the key and the first tag for the request that the pending upload covers", () => {
  const request: UploadRequest = { id: "fresh", action: "block", text: "ads.example.com\n" }
  const first = nextSend(null, request, '"7"')
  assert.equal(first.etag, '"7"')
  assert.deepEqual(first.request, request)
  // The resend after an unknown outcome and a newer read keeps the key and the first tag.
  assert.deepEqual(nextSend(first, request, '"8"'), first)
  // Another file, action or name is a new upload: a new key and the tag of the last read.
  for (const other of [
    { ...request, text: "other.example.com\n" },
    { ...request, action: "allow" as const },
    { ...request, id: "other" },
  ]) {
    const next = nextSend(first, other, '"8"')
    assert.equal(next.etag, '"8"')
    assert.notEqual(next.key, first.key)
  }
})

test("writeOutcome takes a 500 as an unknown outcome and keeps every other outcome", () => {
  const internal = { type: "/problems/internal", title: "The upload did not finish", status: 500 }
  assert.deepEqual(writeOutcome({ kind: "failed", problem: internal }), { kind: "unknown", problem: internal })
  const busy = { type: "/problems/busy", title: "Busy", status: 503 }
  assert.deepEqual(writeOutcome({ kind: "failed", problem: busy }), { kind: "failed", problem: busy })
  assert.deepEqual(writeOutcome(SAVED), SAVED)
  assert.deepEqual(writeOutcome(UNKNOWN), UNKNOWN)
})

// The tests run no browser, so they read the source: the page keeps the
// pending key (use-upload.ts), not the drawer, so a close of the drawer keeps
// it. The form reads it from the page.
test("the pending key stays on the page after a close of the drawer", () => {
  const hook = readFileSync(`${ROOT}/features/blocklists/use-upload.ts`, "utf8")
  const form = readFileSync(`${ROOT}/features/blocklists/upload-form.tsx`, "utf8")
  const page = readFileSync(`${ROOT}/features/blocklists/page.tsx`, "utf8")
  assert.match(hook, /useState<PendingUpload \| null>\(null\)/)
  assert.match(page, /const uploads = useUpload\(state\.etag\)/)
  assert.doesNotMatch(form, /useState<Pending/)
  assert.match(form, /uploadCheck\([^)]*link\.pending\)/)
})

// The tests run no browser, so they read the source of the form: the line of a wait comes first,
// a refusal moves the focus to its field after "Back", a saved upload stops the check of the name,
// the help of a path names the upload only where the form offers it, and a move of the place keeps
// the focus on it (UP-A-003 to 007).
test("the form of the upload puts the wait first, and moves the focus after Back", () => {
  const form = readFileSync(`${ROOT}/features/blocklists/upload-form.tsx`, "utf8")
  const body = form.slice(form.indexOf("<FormDrawerBody>"))
  assert.ok(body.indexOf("link.waits ?") < body.indexOf("<Row"), "the wait comes before the name")
  assert.match(form, /focusAfter\.current = sent\.field/)
  assert.match(form, /const blocked = done \? null : \(link\.waits \?\? taken \?\? gone\)/)
  assert.match(form, /blocked=\{blocked\}/)
  const dialog = readFileSync(`${ROOT}/features/blocklists/source-dialog.tsx`, "utf8")
  assert.match(dialog, /where === "path" && places\.includes\("upload"\) \? "Upload" : ""/)
  // A move of the place puts the focus on the new choice box of the place (UP-A-004).
  assert.match(dialog, /if \(key === "where"\) placeMoved\.current = true/)
  assert.match(dialog, /document\.getElementById\(`\$\{id\}-where`\)\?\.focus\(\)/)
  assert.equal(
    english("blocklists.dialog.help.path"),
    "A file in the config root of the server, such as lists/mine.txt. The config root is the directory that holds the settings files of the server. The file must be there already.",
  )
})

// The tests run no browser, so they read the source of the form: a refusal with the checksum of a
// 409 list-shrinks gives "Upload it anyway" as its action. Its click keeps the checksum for the
// review and sends the check with accept. A 202 of the pass gives the info toast (task 6).
test("a 409 list-shrinks gives Upload it anyway, which sends the file again with accept", () => {
  const form = readFileSync(`${ROOT}/features/blocklists/upload-form.tsx`, "utf8")
  assert.match(form, /const \{ field, phrase, lines, accept \} = uploadProblem\(problem, request\.id, kind\)/)
  assert.match(form, /const anyway = sent\?\.kind === "refused" \? \(sent\.accept \?\? null\) : null/)
  const button = form.slice(form.indexOf("action: ("), form.indexOf('{t("blocklists.upload.anyway")}'))
  assert.match(button, /disabled=\{link\.sending \|\| blocked !== null\}/)
  assert.match(button, /setAccept\(anyway\)\s+sendOf\(check\(anyway\)\)/)
  // Each send of the review carries the accepted checksum, and a new review starts without one.
  assert.match(form, /const again = check\(accept\)/)
  assert.match(form, /onSend=\{\(\) => sendOf\(again\)\}/)
  // A new review takes the accept of a pending upload of the same file (UA6-A-001), and a refusal
  // drops it where acceptAfter says so (UA6-A-002).
  assert.match(
    form,
    /const kept = text\.ok \? acceptOf\(link\.pending, \{ id: name\.trim\(\), action: chosen, text: text\.text \}\) : null/,
  )
  assert.match(form, /setSent\(null\)\s+setAccept\(kept\)/)
  assert.match(form, /setAccept\(\(current\) => acceptAfter\(current, outcome\.problem\)\)/)
  const hook = readFileSync(`${ROOT}/features/blocklists/use-upload.ts`, "utf8")
  assert.match(hook, /if \(words\.toast === "info"\) info\(t\(words\.key, words\.values\)\)/)
})

// The tests run no browser, so they read the source: "Upload a new version" of a row opens the
// form of the upload with the kind `version`, the name of the row as text and the entry of the
// read. Its review names what it changes against the newest read, and a list that the read lost
// is never sent (task 7a).
test("Upload a new version opens the form of the upload with the fixed name of its row", () => {
  const dialog = readFileSync(`${ROOT}/features/blocklists/source-dialog.tsx`, "utf8")
  assert.match(dialog, /places = version \? \["upload"\] :/)
  assert.match(dialog, /return version \? \{ \.\.\.first, where: "upload" \} : first/)
  assert.match(dialog, /kind=\{version \? "version" : "add"\}/)
  // The edit of an uploaded list shows its place and its path as text.
  assert.match(dialog, /const fixed = inputs\.fixedOrigin === true && !version/)
  const form = readFileSync(`${ROOT}/features/blocklists/upload-form.tsx`, "utf8")
  assert.match(form, /\{kind === "version" \? \(/)
  assert.match(form, /const gone = !done && again\.kind === "gone" \? again\.line : null/)
  assert.match(form, /const summary = uploadReview\(request, reviewed\.file, read, i18n\.language, t\)/)
  const page = readFileSync(`${ROOT}/features/blocklists/page.tsx`, "utf8")
  assert.match(page, /uploadNew: \(\) => setDialog\(\{ key: row\.key, entry: row\.entry, version: true \}\)/)
  assert.match(page, /shown\.item\.version \? uploadOf\("row"\)/)
})
