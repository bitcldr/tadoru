// The rules of a zone file in the Add dialog. The design is in
// docs/06-serve/02-zone-files-and-stubs.md, under "A primary from a zone
// file". The component holds the file, and these functions give the bound
// and the words of a zone file to the rules of lib/file-text.ts.
import type { Problem } from "../../lib/api/problem.ts"
import { type FileError, type FileText, fileText, fileValues } from "../../lib/file-text.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The most bytes that the server takes in a zone file: 16 MiB.
export const IMPORT_LIMIT = 16 * 1024 * 1024

const INVALID_IMPORT = "/problems/invalid-import"
const ZONE_SUFFIX = ".zone"

// The apex that a file name gives: `home.arpa` for `home.arpa.zone`, which
// "Download zone file" saves. Another file name, and the name `.zone`, give
// null.
export function nameFromFile(fileName: string): string | null {
  if (!fileName.endsWith(ZONE_SUFFIX)) return null
  const name = fileName.slice(0, -ZONE_SUFFIX.length)
  return name === "" ? null : name
}

// The text to send, or the refusal of the field, within the bound of a zone
// file.
export function importText(file: Pick<Blob, "arrayBuffer" | "size"> | null): Promise<FileText> {
  return fileText(file, IMPORT_LIMIT)
}

// The bound of a field of a zone file, and the key of the words of a file
// over it. A new zone and a replace take 16 MiB. An import of records into a
// zone takes 1 MiB (features/zones/records-import.ts).
export type FileBound = { maxBytes: number; tooLarge: string }

export const ZONE_FILE: FileBound = { maxBytes: IMPORT_LIMIT, tooLarge: "zones.file.tooLarge" }

// The words of a refusal of the zone file field, with the name and the size
// of the file.
export function fileProblem(
  error: FileError,
  file: { name: string; size: number } | null,
  lang: string,
  bound: FileBound = ZONE_FILE,
): Phrase {
  const key = error === "tooLarge" ? bound.tooLarge : `zones.file.${error}`
  return { key, values: file ? fileValues(file, lang, bound.maxBytes) : {} }
}

// The problem of a refused import. The detail of an `invalid-import` gets the
// name of the file in front, as "home.arpa.zone: line 7: ...". Every other
// problem keeps its words. The line number stays inside the detail.
export function importProblem(problem: Problem, fileName: string): Problem {
  if (problem.type !== INVALID_IMPORT) return problem
  return { ...problem, detail: `${fileName}: ${problem.detail ?? problem.title}` }
}
