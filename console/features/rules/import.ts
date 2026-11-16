// The rules of "Import from a file" of the Rules page: the help of each list,
// the checks of the file, the wait for the draft and its save, the review,
// the place of each refusal, and the toast. The design is in
// docs/07-parity/03-blocklists.md, under "The Rules page: import and export"
// and "The review of a write" (ADR-069). The component calls `t`, so this
// file gives keys of common.json and no English, apart from the words of the
// server.

import type { MutationFunctionContext } from "@tanstack/query-core"

import type { WriteFact } from "../../components/forms/write-review.tsx"
import { hasRoute } from "../../lib/api/capabilities.ts"
import { startChange } from "../../lib/api/keys.ts"
import type { OpenApiDocument } from "../../lib/api/openapi.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { type ExportList, type ImportInto, importEntries, type ListImported } from "../../lib/api/rules.ts"
import { draftOf, type ListsState } from "../../lib/drafts/lists-draft.ts"
import { sendKeyed, type SentOutcome } from "../../lib/drafts/save.ts"
import { type PendingSend, writeOutcome } from "../../lib/drafts/write.ts"
import type { ProblemPlace } from "../../lib/drafts/problems.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import { type FileText, fileValues } from "../../lib/file-text.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The most that the server takes of a file to import, 4 MiB, the bound of
// blocking.toml.
export const IMPORT_LIMIT = 4 * 1024 * 1024

// "Import from a file" and "Export" show only where the OpenAPI document has
// their route, so an older server offers neither (ADR-007). Only an operator
// and an admin import, and every role exports.
export function offersImport(spec: OpenApiDocument): boolean {
  return hasRoute(spec, "post", "/api/blocking/import")
}

export function offersExport(spec: OpenApiDocument): boolean {
  return hasRoute(spec, "get", "/api/blocking/export")
}

// The items of the menu "Export", with the name of the file of each. The
// server exports no patterns, so the menu has no item for them.
export const EXPORTS: readonly { list: ExportList; label: string; file: string }[] = [
  { list: "block", label: "rules.export.block", file: "blocked-names.txt" },
  { list: "allow", label: "rules.export.allow", file: "allowed-names.txt" },
]

// The help of "File": what a line of the file of that list holds.
export function importHelp(into: ImportInto): Phrase {
  return phrase(into === "regex" ? "rules.import.helpPatterns" : "rules.import.helpNames")
}

// The words of a file that the field refuses, as for the upload, with the
// bound of this route. An empty file holds no entry, so the server would
// refuse it.
export function importFileError(file: FileText): Phrase | null {
  if (file.ok) return file.text === "" ? phrase("blocklists.dialog.fileEmpty") : null
  switch (file.error) {
    case "needed":
      return phrase("blocklists.dialog.fileNeeded")
    case "tooLarge":
      return phrase("rules.import.fileTooLarge")
    case "notText":
      return phrase("blocklists.dialog.fileNotText")
    case "unread":
      return phrase("blocklists.dialog.fileUnread")
  }
}

// Why the import waits, or null (ADR-069.4, decision 366): a change in the
// draft of the page first, then its save. An import saves at once, so it
// never sends while the page holds a change that it would leave behind. Last,
// the import needs the tag of a read of blocking.toml for If-Match: after a
// save, the page reads the file again, and the import waits for that read
// (`read` is false until it comes).
export function importWaits(draft: boolean, saving: boolean, read: boolean): Phrase | null {
  if (draft) return phrase("rules.import.waits")
  if (saving) return phrase("blocklists.waitsSave")
  if (!read) return phrase("blocklists.waitsRead")
  return null
}

// The white space that the reader of names trims: the ASCII white space of
// Rust, which has no vertical tab.
const NAME_SPACE = /^[\t\n\f\r ]+|[\t\n\f\r ]+$/g

// The white space that the reader of patterns trims: str::trim of Rust, the
// White_Space of Unicode.
const PATTERN_SPACE =
  /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g

// The lines of `text` that the server reads, by the rules of its import. It
// trims each line, a final \r too, and skips a blank line and a line that
// starts with #. The reader of names also skips a line that starts with ! or
// [, such as [Adblock Plus 2.0]. The count says nothing of what a line adds:
// only the server reads a hosts line, a *. name or a pattern.
export function linesToRead(text: string, into: ImportInto): number {
  const names = into !== "regex"
  let count = 0
  for (const line of text.split("\n")) {
    const trimmed = line.replace(names ? NAME_SPACE : PATTERN_SPACE, "")
    if (trimmed === "" || trimmed.startsWith("#")) continue
    if (names && (trimmed.startsWith("!") || trimmed.startsWith("["))) continue
    count += 1
  }
  return count
}

export type ImportReview = { line: Phrase; facts: WriteFact[]; notes: Phrase[] }

// The line, the facts and the note of the review: "Import blocked-names.txt
// into Blocked names", the name and the size of the file, the lines to read,
// and the entries of the list in the last read of blocking.toml. The import
// waits while the draft holds a change, so the read is the list. The page
// does not guess the count of new entries, so the note says that the answer
// gives it. `t` gives the name of the list inside the line.
export function importReview(
  into: ImportInto,
  file: { name: string; size: number },
  text: string,
  state: ListsState,
  lang: string,
  t: Translate,
): ImportReview {
  const number = new Intl.NumberFormat(lang)
  const now = draftOf(state, into).base.length
  return {
    line: phrase("rules.import.review.line", { file: file.name, list: t(`rules.import.intoOf.${into}`) }),
    facts: [
      {
        label: phrase("rules.import.file"),
        value: phrase("blocklists.review.fileValue", fileValues(file, lang, IMPORT_LIMIT)),
      },
      { label: phrase("rules.import.review.lines"), value: number.format(linesToRead(text, into)) },
      { label: phrase("rules.import.review.now"), value: number.format(now) },
    ],
    notes: [phrase("rules.import.review.serverCounts")],
  }
}

// Where a refusal shows. `field` is "file" for a refusal of the file, which
// shows under the line of the review, and under "File" after "Back", or null
// for a refusal under the review. `place` is the line of the file at fault,
// as the label "Line" and its number. The words of the server follow, and
// the console puts no line number into a sentence, because they can hold it
// too. The file and the setting that the problem names show as for every
// refusal, such as blocking.toml for a ;reply=IP rule where it names no
// address.
export type ImportRefusal = { field: "file" | null; place: ProblemPlace | null }

// The place of each refusal of an import. A 422 is about the file: a line
// that the import cannot take, a file with no entry, a list past its bound,
// or blocking.toml that the file would make invalid. A 413 is a file past the
// bound of the route. Every other problem, such as a 409 already-refused,
// shows under the review.
export function importProblem(problem: Problem): ImportRefusal {
  if (problem.status !== 422 && problem.status !== 413) return { field: null, place: null }
  const line = problem.line
  const named = typeof line === "number" && Number.isInteger(line) && line > 0
  return { field: "file", place: named ? { label: "rules.import.lineLabel", value: String(line) } : null }
}

// The line under the review after a 409 stale-revision and the new read.
export const STALE_LINE: Phrase = { key: "rules.import.stale", values: {} }

// The line under the review of an unknown outcome. The key stays, so a second
// click gets the first outcome.
export const UNKNOWN_LINE: Phrase = { key: "rules.import.unknown", values: {} }

export type ImportPhrase = Phrase & { toast: "saved" | "info"; description?: Phrase }

// The toast of an import into `into`. It counts what the file added and what
// the list held already, with the address that the added patterns answer
// with. A keyed repeat has no counts, so its toast names the revision of its
// first answer. A file that adds nothing gives the info toast, also with a
// key, where the server makes a revision all the same.
export function importPhrase(
  answer: Pick<ListImported, "revision" | "added" | "already" | "address" | "unchanged">,
  into: ImportInto,
): ImportPhrase {
  const { added } = answer
  if (answer.unchanged === true || added === 0) return { ...phrase("rules.import.unchanged"), toast: "info" }
  // A keyed repeat (`repeat: true`) is the one answer with no counts.
  if (added === undefined) return { ...phrase("rules.import.repeat", { revision: answer.revision }), toast: "saved" }
  const key = into === "regex" ? "rules.import.addedPatterns" : "rules.import.added"
  const words = { ...phrase(key, { count: added, already: answer.already ?? 0 }), toast: "saved" as const }
  const address = answer.address
  if (address === undefined || address === "") return words
  return { ...words, description: phrase("rules.import.address", { address }) }
}

function phrase(key: string, values: Phrase["values"] = {}): Phrase {
  return { key, values }
}

// What the server names the command of an import by, and so the pending
// identity of its key (ADR-069.3): the list and the text.
export type ImportRequest = { into: ImportInto; text: string }

// An import that waits for its outcome: its key, its request and the tag of
// the read of blocking.toml that its first try sent (nextSend).
export type PendingImport = PendingSend<ImportRequest>

// One send of an import. A test gives its own wait between the resends.
export type ImportSend = PendingImport & { wait?: (ms: number) => Promise<void> }

// The import, with the resends and the key rule of the upload (ADR-069.3),
// and like it with no signal of the page: a close of the drawer does not
// stop it. A 500 can name a command whose write did not end, so its outcome
// is not known (writeOutcome). An import makes a revision of blocking.toml,
// so a saved import runs the actions of the file, and the page reads the
// lists again. A 409 stale-revision marks the file stale too.
export function importChange(send?: typeof fetch) {
  return {
    mutationFn: async ({ request, key, etag, wait }: ImportSend) =>
      writeOutcome(
        await sendKeyed((guard) => importEntries(request.into, request.text, guard, send), etag, key, { wait }),
      ),
    gcTime: 0,
    onMutate: (_send: ImportSend, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<ListImported>,
      _send: ImportSend,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (!apply) return
      if (outcome.kind === "saved") void apply({ kind: "settings", file: "blocking" })
      if (outcome.kind === "conflict") void apply({ kind: "settings-conflict", file: "blocking" })
    },
  }
}
