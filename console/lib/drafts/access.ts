// The rules of an access list, a list of addresses and subnets where an
// entry that starts with `!` is a deny entry, such as allow_recursion. The
// entry with the longest prefix decides, so the order has no meaning. The
// form shows each entry as a row with "Allow" or "Deny", and the console
// writes the `!` of a deny row: the user never types it. The input of the
// draft is the JSON text of the rows, so a row with no address stays as the
// user left it. The design is in docs/07-parity/01-new-settings.md, under
// "The access list".

import type { Phrase } from "../phrase.ts"

export type AccessRow = { deny: boolean; entry: string }

export type AccessValue = { ok: true; value: string[] } | { ok: false; problem: Phrase }

const DENY = "!"

// The rows of a value of the server. Anything that is not a list gives no
// row, and an entry that is not text becomes its text.
export function accessRows(value: unknown): AccessRow[] {
  if (!Array.isArray(value)) return []
  return value.map((item) => {
    const entry = String(item)
    return entry.startsWith(DENY) ? { deny: true, entry: entry.slice(DENY.length) } : { deny: false, entry }
  })
}

// The rows of the JSON text of an input. The component writes the text, so a
// text that does not parse gives no row, and a row of another shape takes the
// parts that it has.
export function rowsOfInput(input: string): AccessRow[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(input)
  } catch {
    return []
  }
  if (!Array.isArray(parsed)) return []
  return parsed.map((row) => {
    const { deny, entry } = (typeof row === "object" && row !== null ? row : {}) as Record<string, unknown>
    return { deny: deny === true, entry: typeof entry === "string" ? entry : "" }
  })
}

// The JSON text of the rows, the input of the draft.
export function accessInput(rows: readonly AccessRow[]): string {
  return JSON.stringify(rows.map(({ deny, entry }) => ({ deny, entry })))
}

// True when a row holds a `!` that the user typed before the address. The
// row then gets the mark of an error.
export function typedBang(row: AccessRow): boolean {
  return row.entry.trim().startsWith(DENY)
}

// The list of the PATCH: each entry trimmed, with `!` before a deny row. A
// row with no address goes out. A typed `!` gives an error and no value, so
// a row never changes its kind by itself.
export function accessValue(input: string): AccessValue {
  const value: string[] = []
  for (const row of rowsOfInput(input)) {
    if (typedBang(row)) return { ok: false, problem: { key: "settings.access.bang", values: {} } }
    const entry = row.entry.trim()
    if (entry !== "") value.push(row.deny ? `${DENY}${entry}` : entry)
  }
  return { ok: true, value }
}

// The line of one entry of the server for the review list, a field in
// conflict and a viewer: "Allow 10.0.0.0/8" or "Deny 10.1.0.0/16". The
// component puts the entry in the mono face.
export function accessLine(entry: string): Phrase {
  const [row] = accessRows([entry])
  const key = row?.deny ? "settings.access.line.deny" : "settings.access.line.allow"
  return { key, values: { entry: row?.entry ?? entry } }
}

// The place that takes the focus after a change of the rows: the input of
// the entry of a row, or the button "Add an entry".
export type AccessFocus = number | "add"

export type RowsChange = { rows: AccessRow[]; focus: AccessFocus }

// "Add an entry" adds an empty "Allow" row at the end, and the focus goes to
// its input.
export function addRow(rows: readonly AccessRow[]): RowsChange {
  return { rows: [...rows, { deny: false, entry: "" }], focus: rows.length }
}

// "Remove" takes a row out. The focus goes to the input of the next row, or
// to "Add an entry" after the last row.
export function removeRow(rows: readonly AccessRow[], index: number): RowsChange {
  const left = rows.filter((_, other) => other !== index)
  return { rows: left, focus: index < left.length ? index : "add" }
}

// The names of the three parts of a row for a screen reader, by its number
// from 1: "Entry 2, allow or deny", "Entry 2, address or subnet" and
// "Remove entry 2".
export function rowNames(index: number): { action: Phrase; entry: Phrase; remove: Phrase } {
  const values = { number: index + 1 }
  return {
    action: { key: "settings.access.action", values },
    entry: { key: "settings.access.entry", values },
    remove: { key: "settings.access.removeEntry", values },
  }
}

const PLACE = /\[(\d+)\]$/

// The row that a refusal names, such as allow_recursion[1] in `setting`. The
// index counts the entries of the sent list, and accessValue drops each row
// with no address, so the count skips those rows. A setting with no index,
// and an index past the rows, give null.
export function rowOfProblem(input: string, setting: string | undefined): number | null {
  const place = PLACE.exec(setting ?? "")
  if (place === null) return null
  let left = Number(place[1])
  const rows = rowsOfInput(input)
  for (const [index, row] of rows.entries()) {
    if (row.entry.trim() === "") continue
    if (left === 0) return index
    left -= 1
  }
  return null
}

// The rows that get the mark of an error, true for each one: a row with a
// typed !, and the rows of a refusal. A refusal that names an entry marks
// its row (rowOfProblem). The server of today names the list alone, such as
// allow_recursion, so such a refusal, and one whose index meets no row, marks
// every row. `refused` is false while no refusal of the server holds the
// field.
export function invalidRows(input: string, refused: boolean, setting: string | undefined): boolean[] {
  const named = refused ? rowOfProblem(input, setting) : null
  return rowsOfInput(input).map((row, index) => typedBang(row) || (refused && (named === null || named === index)))
}
