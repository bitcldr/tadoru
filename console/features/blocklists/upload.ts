// The rules of "A file from this computer" and of "Upload a new version": the
// checks of the name and of the file, the wait for the draft and the runs of
// the page, the review, the place and the words of each refusal, and the
// toast. The design is in docs/07-parity/03-blocklists.md, under "Upload a
// list from this computer" and "The review of a write" (ADR-069). The
// component calls `t`, so this file gives keys of common.json and no
// English, apart from the words of the server.

import type { WriteFact } from "../../components/forms/write-review.tsx"
import type { SourceReport } from "../../lib/api/blocklists.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import type { FileText } from "../../lib/file-text.ts"
import { fileValues } from "../../lib/file-text.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"
import { pendingFor, type PendingWrite } from "../../lib/drafts/write.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { type Action, actionOf, isUploaded, uploadPlace } from "./sources.ts"
import { countParts, unreadParts } from "./view.ts"

// The most that the server takes of a list file, 16 MiB (MAX_LIST_FILE_BYTES
// of the server).
export const UPLOAD_LIMIT = 16 * 1024 * 1024

// A source id of the server: lower case letters, digits and hyphens, 1 to 40.
const SOURCE_ID = /^[a-z0-9-]{1,40}$/

// What the server names the command of an upload by, and so the pending
// identity of its key (ADR-069.3): the id of the path, the action and the
// text. Task 6 adds `accept`.
export type UploadRequest = { id: string; action: Action; text: string }

// The inputs of the form. `add` is a new list of "Add a list", and `version`
// is "Upload a new version" of a row, whose name is fixed. `file` is the
// outcome of fileText for the chosen file.
export type UploadForm = { kind: "add" | "version"; id: string; action: Action; file: FileText }

// The entries of the last read of blocking.toml and of the draft.
export type Held = { read: readonly Entry[]; draft: readonly Entry[] }

// The errors of the form, under "Name" and under "File".
export type UploadErrors = { id?: Phrase; file?: Phrase }

// `ready` gives the request to send. `errors` keeps the form, with each
// error under its field. `gone` is a new version of a list that the read no
// longer holds as an uploaded list: the line shows under the review, and
// "Upload and save" is off, so a new version never brings back a list that
// another change deleted.
export type UploadCheck =
  { kind: "ready"; request: UploadRequest } | { kind: "errors"; errors: UploadErrors } | { kind: "gone"; line: Phrase }

// The checks before any request, also again on a new read after a 409
// stale-revision. The name follows the rules of a source id. A new list
// cannot take a name that the read or the draft holds, whatever its place:
// so "Add a list" never replaces a list (decision 367). The one exception is
// a request that a pending key covers: that upload landed or not, and the
// resend with the kept key gets its first answer. A new version takes the
// name of its row, which the read must still hold as an uploaded list.
export function uploadCheck(form: UploadForm, held: Held, pending: PendingWrite<UploadRequest> | null): UploadCheck {
  const id = form.id.trim()
  const row = held.read.find((entry) => entry.id === id)
  if (form.kind === "version" && (row === undefined || !isUploaded(row))) {
    return { kind: "gone", line: phrase("blocklists.deleteGone", { id }) }
  }
  const errors: UploadErrors = {}
  const file = fileError(form.file)
  if (file !== null) errors.file = file
  const request = form.file.ok ? { id, action: form.action, text: form.file.text } : null
  if (id === "") errors.id = phrase("settings.table.required")
  else if (!SOURCE_ID.test(id)) errors.id = phrase("blocklists.dialog.idInvalid")
  else if (form.kind === "add" && taken(held, id) && !(request !== null && pendingFor(pending, request))) {
    errors.id = phrase("blocklists.dialog.idTaken")
  }
  if (errors.id !== undefined || errors.file !== undefined || request === null) return { kind: "errors", errors }
  return { kind: "ready", request }
}

function taken(held: Held, id: string): boolean {
  return [...held.read, ...held.draft].some((entry) => entry.id === id)
}

// The words of a file that the field refuses.
function fileError(file: FileText): Phrase | null {
  if (file.ok) return file.text === "" ? phrase("blocklists.dialog.fileEmpty") : null
  switch (file.error) {
    case "needed":
      return phrase("blocklists.dialog.fileNeeded")
    case "tooLarge":
      return phrase("blocklists.dialog.fileTooLarge")
    case "notText":
      return phrase("blocklists.dialog.fileNotText")
    case "unread":
      return phrase("blocklists.dialog.fileUnread")
  }
}

// Why an upload, a new version or a delete waits, or null (ADR-069.4,
// decision 366): a change in the draft first, then "Refresh all", then a
// save. The line of the draft of the form of a new list says that an upload
// saves at once. A row, for "Upload a new version" and "Delete", gives the
// short line.
export function writeWaits(
  draft: boolean,
  running: boolean,
  saving: boolean,
  from: "add" | "row" = "add",
): Phrase | null {
  if (draft) return phrase(from === "add" ? "blocklists.dialog.uploadWaits" : "blocklists.changesFirst")
  if (running) return phrase("blocklists.waitsRefresh")
  if (saving) return phrase("blocklists.waitsSave")
  return null
}

export type UploadReview = { line: Phrase; facts: WriteFact[] }

// The line and the facts of the review. `before` is the entry of the read of
// the list for a new version, and null for a new list. A new list is "Add
// ours". A new version is "Change ours: file", with "action" where it
// changes the action, and "exceptions" where it turns a list that holds
// `exceptions` to allow, because the server then takes the key out. `t`
// gives the words inside a value, such as the member "file".
export function uploadReview(
  request: UploadRequest,
  file: { name: string; size: number },
  before: Entry | null,
  lang: string,
  t: Translate,
): UploadReview {
  const { id, action } = request
  const old = before === null ? action : actionOf(before.action)
  const removes = before !== null && action === "allow" && typeof before.exceptions === "string"
  const actionWord = (word: Action) => t(`blocklists.dialog.actionOf.${word}`)
  const facts: WriteFact[] = [
    { label: phrase("blocklists.review.list"), value: id, mono: true },
    {
      label: phrase("blocklists.dialog.action"),
      value:
        old === action
          ? phrase(`blocklists.dialog.actionOf.${action}`)
          : phrase("blocklists.review.actionChange", { new: actionWord(action), old: actionWord(old) }),
    },
    {
      label: phrase("blocklists.review.file"),
      value: phrase("blocklists.review.fileValue", fileValues(file, lang, UPLOAD_LIMIT)),
    },
    { label: phrase("blocklists.review.where"), value: uploadPlace(id), mono: true },
  ]
  if (removes) facts.push({ label: phrase("blocklists.dialog.exceptions"), value: phrase("blocklists.review.removed") })
  if (before === null) return { line: phrase("settings.list.add", { entry: id }), facts }
  const members = [t("blocklists.review.fileMember")]
  if (old !== action) members.push("action")
  if (removes) members.push("exceptions")
  return { line: phrase("settings.list.change", { entry: id, members: members.join(", ") }), facts }
}

// The members of a problem of an upload that Problem of lib/api/problem.ts
// does not name yet, as the page reads them. Task 5c replaces this type:
// `counts` of 422 list-unusable comes with the generated ListUnusable
// through lib/api/blocklists.ts, after server 11.02 task 18 and pnpm
// api:types. `source` of 409 list-shared is in no plan of the server yet
// (server-requests.md), so it goes into the hand-written Problem and its
// readProblem, and stays there until the server sends it.
export type UploadProblem = Problem & { source?: unknown; counts?: unknown }

// Where a refusal shows, and its words. `field` names the field of the form
// that it shows under after "Back", or null for a refusal under the review.
// `phrase` is the line of the console, with the words of the server under
// it, or null for the words of the server alone. `lines` are the counts of a
// list that the server cannot use.
export type UploadRefusal = { field: "id" | "file" | null; phrase: Phrase | null; lines: Phrase[] }

// The place and the words of each refusal of an upload of the list `id`,
// from the form of `kind`. A new list can take another name, so a refusal of
// the name shows under "Name" and says so. A new version has the fixed name
// of its row, so the same refusal shows under the review: list-shared says
// to change the path of the other list, and the others give the words of
// the server. A 409 already-refused and any other problem show the words of
// the server under the review. The console reads no name from `detail`
// (ADR-040.6).
export function uploadProblem(problem: UploadProblem, id: string, kind: UploadForm["kind"]): UploadRefusal {
  const type = problem.type
  const add = kind === "add"
  const name = add ? "id" : null
  if (type.endsWith("/source-not-uploaded")) {
    return refusal(name, add ? phrase("blocklists.upload.notUploaded", { id }) : null)
  }
  if (type.endsWith("/list-shared")) {
    const other = typeof problem.source === "string" && problem.source !== "" ? problem.source : null
    if (!add) {
      return refusal(
        null,
        other !== null
          ? phrase("blocklists.upload.sharedPath", { other })
          : phrase("blocklists.upload.sharedPathPlain"),
      )
    }
    return refusal(
      "id",
      other !== null ? phrase("blocklists.upload.shared", { other, id }) : phrase("blocklists.upload.sharedPlain"),
    )
  }
  if (problem.status === 404) return refusal(name, null)
  if (type.endsWith("/list-unusable")) return { field: "file", phrase: null, lines: countLines(problem.counts) }
  if (problem.status === 413 || type.endsWith("/unreadable-body")) return refusal("file", null)
  if (problem.status === 503 && type.endsWith("/busy")) return refusal(null, phrase("blocklists.upload.busy"))
  return refusal(null, null)
}

function refusal(field: UploadRefusal["field"], words: Phrase | null): UploadRefusal {
  return { field, phrase: words, lines: [] }
}

type Counts = NonNullable<SourceReport["serving"]>["counts"]

// The counts of a refused list as the lines of "Details" of a row. A gate
// that refuses the list before the sort leaves three counts out, and a list
// that is too large has no counts. A count that is absent shows no line.
function countLines(value: unknown): Phrase[] {
  if (!isObject(value)) return []
  const unread = isObject(value.unread) ? value.unread : {}
  const counts: Counts = {
    lines: count(value.lines),
    candidates: count(value.candidates),
    duplicates: count(value.duplicates),
    ignored: count(value.ignored),
    unsupported: count(value.unsupported),
    invalid: count(value.invalid),
    cancelled: count(value.cancelled),
    cancels_unmatched: count(value.cancels_unmatched),
    unread: {
      modifier: count(unread.modifier),
      regex: count(unread.regex),
      wildcard: count(unread.wildcard),
      leading_dot: count(unread.leading_dot),
      cosmetic: count(unread.cosmetic),
      url: count(unread.url),
      other: count(unread.other),
    },
  }
  return [...countParts(counts), ...unreadParts(counts.unread)]
}

function count(value: unknown): number {
  return typeof value === "number" ? value : 0
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

// The line under the review after a 409 stale-revision and the new read,
// where uploadCheck of the new read gives the request. Where it does not,
// its own line shows: "Another list has this name." under "Name", or the line
// of a list that is gone.
export function staleLine(check: UploadCheck): Phrase | null {
  return check.kind === "ready" ? phrase("blocklists.upload.stale") : null
}

// The line under the review of an unknown outcome, after the resends or a
// 409 unfinished. The key stays, so a second click gets the first outcome.
export const UNKNOWN_LINE: Phrase = { key: "blocklists.upload.unknown", values: {} }

// The answer of a 200 that the toast reads: ListUploaded of the server, in
// each of its forms. It names only `revision`, because the generated types
// do not hold it yet. Task 5c replaces it with the generated ListUploaded,
// after server 11.02 task 18 lands and pnpm api:types runs.
export type UploadedAnswer = { revision: number }

// The `saved` toast of an upload of the list `id`. A keyed repeat gives the
// same toast, with the revision of its first answer.
export function uploadPhrase(answer: UploadedAnswer, id: string): Phrase & { toast: "saved" } {
  return { ...phrase("blocklists.upload.saved", { id, revision: answer.revision }), toast: "saved" }
}

function phrase(key: string, values: Phrase["values"] = {}): Phrase {
  return { key, values }
}
