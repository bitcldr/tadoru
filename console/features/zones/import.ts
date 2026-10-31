// The rules of a zone file in the Add dialog. The design is in
// docs/06-serve/02-zone-files-and-stubs.md, under "A primary from a zone
// file". The component holds the file, and these functions test it and read
// it. The file API and TextDecoder are in Node too, so tests run them as they
// are.
import type { Problem } from "../../lib/api/problem.ts"

// The most bytes that the server takes in a zone file: 16 MiB.
export const IMPORT_LIMIT = 16 * 1024 * 1024

const INVALID_IMPORT = "/problems/invalid-import"
const ZONE_SUFFIX = ".zone"

// What the file field can refuse. `needed` is no file. `tooLarge` is a file
// over the limit. `notText` is a file that is not UTF-8. `unread` is a file
// that the browser cannot read.
export type FileError = "needed" | "tooLarge" | "notText" | "unread"

export type ZoneText = { ok: true; text: string } | { ok: false; error: "notText" | "unread" }

// True for a file over the limit of the server.
export function fileTooLarge(size: number): boolean {
  return size > IMPORT_LIMIT
}

// The text of the file. A byte order mark goes. Bytes that are not UTF-8 give
// `notText`, and a file that the browser cannot read gives `unread`.
export async function zoneText(file: Pick<Blob, "arrayBuffer">): Promise<ZoneText> {
  let bytes: ArrayBuffer
  try {
    bytes = await file.arrayBuffer()
  } catch {
    return { ok: false, error: "unread" }
  }
  try {
    return { ok: true, text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) }
  } catch {
    return { ok: false, error: "notText" }
  }
}

// The apex that a file name gives: `home.arpa` for `home.arpa.zone`, which
// "Download zone file" saves. Another file name, and the name `.zone`, give
// null.
export function nameFromFile(fileName: string): string | null {
  if (!fileName.endsWith(ZONE_SUFFIX)) return null
  const name = fileName.slice(0, -ZONE_SUFFIX.length)
  return name === "" ? null : name
}

// A size in KiB or MiB with one decimal at most: "12 KiB", "20.3 MiB". The
// unit is KiB while the rounded value stays below 1,024. These are the units
// of the limit of the server. With `up`, the value rounds up, so a file one
// byte over 16 MiB reads "16.1 MiB" and never "16 MiB".
export function fileSize(bytes: number, lang: string, round: "nearest" | "up" = "nearest"): string {
  const number = new Intl.NumberFormat(lang, { maximumFractionDigits: 1 })
  const tenths = (value: number) => (round === "up" ? Math.ceil(value * 10) : Math.round(value * 10)) / 10
  // A file under 1 KiB shows its bytes, so a small file never reads as 0 KiB.
  if (bytes < 1024) return `${number.format(bytes)} B`
  const kib = bytes / 1024
  if (tenths(kib) < 1024) return `${number.format(tenths(kib))} KiB`
  return `${number.format(tenths(kib / 1024))} MiB`
}

// The text to send, or the refusal of the field, in the order of the dialog:
// no file, a file over the limit, then the read.
export async function importText(
  file: Pick<Blob, "arrayBuffer" | "size"> | null,
): Promise<{ ok: true; text: string } | { ok: false; error: FileError }> {
  if (file === null) return { ok: false, error: "needed" }
  if (fileTooLarge(file.size)) return { ok: false, error: "tooLarge" }
  return zoneText(file)
}

// The problem of a refused import. The detail of an `invalid-import` gets the
// name of the file in front, as "home.arpa.zone: line 7: ...". Every other
// problem keeps its words. The line number stays inside the detail.
export function importProblem(problem: Problem, fileName: string): Problem {
  if (problem.type !== INVALID_IMPORT) return problem
  return { ...problem, detail: `${fileName}: ${problem.detail ?? problem.title}` }
}
