// The rules of "Import records from a file" on the page of one zone: the
// bound of the file, why the import waits, the identity and the key of a
// send, the review, what the page does with each answer, and the toast. The
// design is in docs/06-serve/02-zone-files-and-stubs.md, under "Import
// records into a zone" (ADR-075). The component calls `t`, so this file gives
// keys of common.json and the problems of the server.
import type { WriteFact } from "../../components/forms/write-review.tsx"
import type { Problem } from "../../lib/api/problem.ts"
import type { RecordsImported, ZoneRow } from "../../lib/api/zones.ts"
import type { Random } from "../../lib/drafts/key.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import { pendingFor, type PendingWrite, writeKey } from "../../lib/drafts/write.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import { fileValues } from "../../lib/file-text.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { withoutFinalDot } from "../../lib/record-line.ts"
import type { Role } from "../../lib/session/store.ts"
import type { FileBound } from "./import.ts"
import { recordsPendingAfter } from "./records-outcome.ts"
import { canChangeRecords } from "../../lib/zone-rights.ts"
import { recordsOf } from "./view.ts"

// The most bytes that the route takes in a file: 1 MiB.
export const RECORDS_IMPORT_LIMIT = 1024 * 1024

export const RECORDS_FILE: FileBound = { maxBytes: RECORDS_IMPORT_LIMIT, tooLarge: "zones.importRecords.tooLarge" }

// The state of the read of the records of the page: read, still reading
// (also the read again after a 409), or failed.
export type RecordsReadState = "ready" | "reading" | "failed"

// Why the import cannot send now, or null. The merge moves the version of
// the records, so it waits for the draft of the records and its save
// (ADR-069.4). It sends the version of the records in If-Match, so it waits
// for their read too (ADR-038.2).
export function importWaits(
  count: number,
  saving: boolean,
  records: RecordsReadState,
  tag: string | undefined,
): Phrase | null {
  if (saving) return phrase("zones.importRecords.waitsSave")
  if (count > 0) return phrase("zones.importRecords.waitsDraft")
  if (records === "failed") return phrase("zones.importRecords.waitsReadFailed")
  if (records === "reading" || tag === undefined) return phrase("zones.importRecords.waitsRead")
  return null
}

// The wait line of the review. "Read again" is in the form alone, because
// the review has no slot for a button (decision 566), so the line of a
// failed read there says to go back to the form first.
export function reviewWaits(waits: Phrase | null): Phrase | null {
  if (waits?.key !== "zones.importRecords.waitsReadFailed") return waits
  return phrase("zones.importRecords.waitsReadFailedReview")
}

// Whether the drawer of the import stays open: only while the zone can take
// a change of its records. A zone that froze or went off closes it, so it
// does not open by itself after a later Thaw or Turn on.
export function importOpen(open: boolean, zone: Pick<ZoneRow, "kind" | "state" | "enabled">, role: Role | null) {
  return open && canChangeRecords(zone, role)
}

// What the server names a merge by, apart from the id of the zone: the text
// and `replace`. The page keeps a digest of the text in place of the text, so
// no text of a file stays after its drawer closes. The digest is the SHA-256
// of the text in hex. A browser on plain HTTP from another host has no
// crypto.subtle, and there the digest is a 64-bit FNV-1a of the text with
// its length. A clash of two files there fails safe: the server refuses a
// key that it knows with another body (422 key-reused).
export type ImportIdentity = { replace: boolean; digest: string }

export async function importIdentity(
  text: string,
  replace: boolean,
  subtle: Pick<SubtleCrypto, "digest"> | null = globalThis.crypto?.subtle ?? null,
): Promise<ImportIdentity> {
  const bytes = new TextEncoder().encode(text)
  if (subtle === null) return { replace, digest: `fnv1a64:${bytes.length}:${fnv1a64(bytes)}` }
  const hash = await subtle.digest("SHA-256", bytes)
  const digest = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("")
  return { replace, digest }
}

const FNV_OFFSET = 0xcbf29ce484222325n
const FNV_PRIME = 0x100000001b3n
const MASK_64 = (1n << 64n) - 1n

// The 64-bit FNV-1a hash of the bytes, in hex.
function fnv1a64(bytes: Uint8Array): string {
  let hash = FNV_OFFSET
  for (const byte of bytes) hash = ((hash ^ BigInt(byte)) * FNV_PRIME) & MASK_64
  return hash.toString(16).padStart(16, "0")
}

// An import that waits for its outcome: its key, its identity, the tag of
// the read that its first try sent in If-Match, and the serial of the zone at
// that first try, which the toast compares with the serial of the answer.
export type PendingImport = PendingWrite<ImportIdentity> & { etag: string; serial: number | null }

// The imports of the page whose outcome is not known, one for each identity.
// A send of another file never drops the key of a file sent before it.
export type PendingImports = readonly PendingImport[]

// The key, the tag and the serial of the next send. A send of the identity
// of a pending import keeps its key, its first tag and its first serial
// (ADR-072). The first try can land later, and with the box on, a new key
// with a newer tag could then remove a record that another session added
// since. With the first tag, the server gives the first outcome, or 409
// version-moved where the first try did not land. Any other send takes a new
// key, the tag of the last read and the serial of the read of the zone.
export function importSend(
  pending: PendingImports,
  identity: ImportIdentity,
  tag: string,
  serial: number | null,
  random?: Random,
): PendingImport {
  const kept = pending.find((sent) => pendingFor(sent, identity))
  if (kept !== undefined) return kept
  return { key: writeKey(null, identity, random), request: identity, etag: tag, serial }
}

// The pending imports after the outcome of `sent`. An outcome that the key
// rule of a change of records settles (ADR-038) drops it, and any other
// keeps it. The other pending imports stay as they were.
export function importsAfter(
  pending: PendingImports,
  sent: PendingImport,
  outcome: SentOutcome<unknown>,
): PendingImports {
  const others = pending.filter((other) => other.key !== sent.key)
  return recordsPendingAfter(outcome, sent) === null ? others : [...others, sent]
}

export type ImportReview = { line: Phrase; facts: WriteFact[]; notes: Phrase[] }

// The line, the facts and the two lines of the review. The review does not
// list the records of the file: only the server reads a zone file, and the
// route has no dry run.
export function importReview(
  file: { name: string; size: number },
  replace: boolean,
  zone: Pick<ZoneRow, "name" | "records" | "records_off" | "serial">,
  lang: string,
): ImportReview {
  const name = withoutFinalDot(zone.name)
  const values = fileValues(file, lang, RECORDS_IMPORT_LIMIT)
  const facts: WriteFact[] = [
    { label: phrase("zones.importRecords.file"), value: phrase("zones.importRecords.fileValue", values) },
    {
      label: phrase("zones.importRecords.same"),
      value: phrase(replace ? "zones.importRecords.sameReplace" : "zones.importRecords.sameKeep"),
    },
  ]
  const count = recordsOf(zone)
  if (count !== null) {
    facts.push({
      label: phrase("zones.importRecords.recordsNow"),
      value: typeof count === "number" ? String(count) : count,
    })
  }
  if (zone.serial !== undefined && zone.serial !== null) {
    facts.push({ label: phrase("zones.importRecords.serialNow"), value: String(zone.serial) })
  }
  const line = phrase(replace ? "zones.importRecords.reviewLineReplace" : "zones.importRecords.reviewLine", {
    file: file.name,
    name,
  })
  const notes = [
    phrase("zones.importRecords.reviewHelp"),
    phrase(replace ? "zones.importRecords.replaceHelp" : "zones.importRecords.keepHelp"),
  ]
  return { line, facts, notes }
}

// The place of a refusal in the file: the line where its record starts, and
// the text of that line where the server gives it. Null for a refusal that
// names no line of the file.
export function fileLine(problem: Problem): { line: number; excerpt: string | null } | null {
  if (problem.list !== "file" || typeof problem.line !== "number") return null
  return { line: problem.line, excerpt: problem.excerpt ?? null }
}

export type ImportStep =
  // The merge landed, or every record was in effect. The drawer closes, and
  // importPhrase gives the toast.
  | { kind: "saved"; answer: RecordsImported }
  // The review stays with the words of the server. `field` says that they
  // are about the file, so they show under the change, and "Back" puts them
  // under "Zone file".
  | { kind: "review"; problem: Problem; field: boolean }
  // The records moved since their read. The review stays with its line.
  | { kind: "stale"; problem: Problem }
  // No answer after the resends. The review stays with its line.
  | { kind: "unknown" }
  // The drawer closes with a toast.
  | { kind: "toast"; notice: Notice }
  // No zone has this id. The page shows the toast and goes back to the list.
  | { kind: "gone"; notice: Notice }
  | { kind: "aborted" }

const VERSION_MOVED = "/problems/version-moved"
const ZONE_FROZEN = "/problems/zone-frozen"
const KEY_REUSED = "/problems/key-reused"
const UNREADABLE_BODY = "/problems/unreadable-body"

// What the page does with an outcome. `open` says whether the drawer is
// still open. The back gesture of a phone can close it during the send, and
// then a row where the review stays gives a toast in its place. The
// mutation reads the zone and its records again after each outcome but an
// abort and a 404.
export function importStep(outcome: SentOutcome<RecordsImported>, name: string, open: boolean): ImportStep {
  const step = stepOf(outcome, name)
  if (open) return step
  switch (step.kind) {
    case "review":
    case "stale":
      return { kind: "toast", notice: { kind: "failed", problem: step.problem } }
    case "unknown":
      return { kind: "toast", notice: { kind: "failedPhrase", phrase: phrase("zones.importRecords.unknownClosed") } }
    default:
      return step
  }
}

function stepOf(outcome: SentOutcome<RecordsImported>, name: string): ImportStep {
  switch (outcome.kind) {
    case "saved":
      return { kind: "saved", answer: outcome.answer }
    case "aborted":
      return { kind: "aborted" }
    case "unknown":
      return { kind: "unknown" }
    case "refused":
    case "conflict":
    case "failed":
      return problemStep(outcome.problem, name)
  }
}

function problemStep(problem: Problem, name: string): ImportStep {
  const { status, type } = problem
  if (status === 404) return { kind: "gone", notice: { kind: "info", phrase: phrase("zones.gone", { name }) } }
  if (status === 409 && type === VERSION_MOVED) return { kind: "stale", problem }
  if (status === 409 && type === ZONE_FROZEN) {
    return { kind: "toast", notice: { kind: "failedPhrase", phrase: phrase("zones.thawFirst") } }
  }
  // The zone is off, at its files, or without its journal: the header shows
  // why after the read again.
  if (status === 409) return { kind: "toast", notice: { kind: "failed", problem } }
  // A 422 and a 413 are about the file, apart from a key that names another
  // request. A 400 is about the file where the body is not UTF-8.
  const file = (status === 422 && type !== KEY_REUSED) || status === 413 || (status === 400 && type === UNREADABLE_BODY)
  return { kind: "review", problem, field: file }
}

export type ImportToast = { tone: "saved" | "info"; title: Phrase; lines: Phrase[] }

// The toast of a merge of `file` into the zone `name`. `serial` is the serial
// of the read of the zone before the import. A merge that changes only
// comments and expiry times keeps the serial, as a change of notes in the
// draft does, so the title says so. The counts follow, one sentence each:
// removed only with the box on, skipped only where the server skipped one.
// A file whose records are all skipped is `unchanged` with nothing in
// effect, so its toast says only that nothing changed.
export function importPhrase(
  answer: Pick<RecordsImported, "result" | "serial" | "added" | "removed" | "in_effect" | "skipped">,
  name: string,
  file: string,
  replace: boolean,
  serial: number | null | undefined,
): ImportToast {
  const skipped = answer.skipped > 0 ? [phrase("zones.importRecords.skipped", { number: answer.skipped })] : []
  if (answer.result === "unchanged") {
    const title =
      answer.in_effect > 0
        ? phrase("zones.importRecords.unchanged", { name, file })
        : phrase("zones.importRecords.nothingChanged", { name })
    return { tone: "info", title, lines: skipped }
  }
  const same = serial !== null && serial !== undefined && answer.serial === serial
  const title = phrase(same ? "zones.importRecords.savedSameSerial" : "zones.importRecords.saved", {
    name,
    serial: answer.serial,
  })
  const lines = [phrase("zones.importRecords.added", { number: answer.added })]
  if (replace) lines.push(phrase("zones.importRecords.removed", { number: answer.removed }))
  lines.push(phrase("zones.importRecords.inEffect", { number: answer.in_effect }), ...skipped)
  return { tone: "saved", title, lines }
}

function phrase(key: string, values: Phrase["values"] = {}): Phrase {
  return { key, values }
}
