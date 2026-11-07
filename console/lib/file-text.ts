// The rules of a text file that the user chooses in a file field: its bound,
// its text and its size on the screen. The zone import uses them, and the
// upload and the import of the blocking lists will too (ADR-048.3). The
// caller gives the bound, because each route of the server has its own. The
// file API and TextDecoder are in Node too, so tests run them as they are.

// What the file field can refuse. `needed` is no file. `tooLarge` is a file
// over the bound. `notText` is a file that is not UTF-8. `unread` is a file
// that the browser cannot read.
export type FileError = "needed" | "tooLarge" | "notText" | "unread"

export type FileText = { ok: true; text: string } | { ok: false; error: FileError }

// True for a file over the bound of the server.
export function fileTooLarge(sizeBytes: number, maxBytes: number): boolean {
  return sizeBytes > maxBytes
}

// The text of the file, or the refusal of the field, in this order: no file,
// a file over the bound, then the read. A byte order mark goes. Bytes that
// are not UTF-8 give `notText`, and a file that the browser cannot read gives
// `unread`.
export async function fileText(file: Pick<Blob, "arrayBuffer" | "size"> | null, maxBytes: number): Promise<FileText> {
  if (file === null) return { ok: false, error: "needed" }
  if (fileTooLarge(file.size, maxBytes)) return { ok: false, error: "tooLarge" }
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

// A size in KiB or MiB with one decimal at most: "12 KiB", "20.3 MiB". The
// unit is KiB while the rounded value stays below 1,024. These are the units
// of the bounds of the server. With `up`, the value rounds up, so a file one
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

// The name and the size of a chosen file, as the values of the line under
// the field and of its errors. The size of a file over the bound rounds up,
// so it never reads as the bound itself.
export function fileValues(
  file: { name: string; size: number },
  lang: string,
  maxBytes: number,
): { file: string; size: string } {
  return { file: file.name, size: fileSize(file.size, lang, fileTooLarge(file.size, maxBytes) ? "up" : "nearest") }
}
