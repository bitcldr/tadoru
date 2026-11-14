// The lines of a path, such as the path of one answer on the query log: its
// stops, the values in the mono face, and the plain description of a record
// type. The query log and the search of the lists draw them with `Stop` and
// `Line` of components/path/stops.tsx. This file gives keys of common.json
// and no English.
import type { Phrase } from "./phrase.ts"
import { recordTypeInfoKey, typeName } from "./query-rows.ts"

export type PathValues = Phrase["values"]

// One line under a stop, such as the rule that blocked a name.
export type PathLine = Phrase

// One stop of a path. `details` holds the lines under it, in the order of
// the screen. A part that the answer does not hold gives no line.
export type PathStop = PathLine & { details: PathLine[] }

// The key of the plain description of a record type, such as "IPv6
// address" for AAAA, or null for a type with no description.
export function typeInfoKey(qtype: number): string | null {
  return recordTypeInfoKey(typeName(qtype))
}

// The values that hold a name, an address or a word of the server. A path
// shows them in the mono face, as a table shows names and addresses.
const MONO_VALUES = new Set([
  "device",
  "client",
  "address",
  "via",
  "group",
  "policy",
  "decision",
  "source",
  "upstream",
  "origin",
  "rule",
  "list",
  "name",
  "chain",
  // The servers of the path of one answer, the zones of a walk, and the words
  // of the server for a reply and a purpose that the console does not know.
  "server",
  "zone",
  "answer",
  "purpose",
])

// A character that no name, address or text holds. It closes each side of a
// marked value.
const MARK = "\u0000"

// One part of a line of a path: plain text, or a value in the mono face.
export type TextPart = { text: string; mono: boolean }

// The lines whose values are words, not names. The name of an extended DNS
// error of the query log comes from the IANA registry.
const PLAIN_LINES = new Set(["queries.path.extendedError"])

// Gives the values of a line with each mono value as its own name between two
// marks. `Line` gives these values to `t`, and then `splitMarks` finds
// each value in the text. Numbers stay as they are, so a text keeps its
// plural.
export function markValues({ key, values }: PathLine): PathValues {
  if (PLAIN_LINES.has(key)) return values
  const marked: PathValues = {}
  for (const [name, value] of Object.entries(values)) {
    marked[name] = MONO_VALUES.has(name) && typeof value === "string" ? `${MARK}${name}${MARK}` : value
  }
  return marked
}

// Splits a text that `t` gave from `markValues` into its parts. `values` are
// the values before `markValues`. A mark with no value can come only from a
// broken text, and is left out, so it never shows as "undefined".
export function splitMarks(text: string, values: PathValues): TextPart[] {
  return text
    .split(MARK)
    .map((part, index): TextPart => {
      if (index % 2 === 0) return { text: part, mono: false }
      const value = values[part]
      return { text: value === undefined ? "" : String(value), mono: true }
    })
    .filter((part) => part.text !== "")
}
