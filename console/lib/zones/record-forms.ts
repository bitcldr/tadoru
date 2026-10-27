// The fields of the data of each record type in the dialog of "Add record"
// and "Edit". A form builds the data of the line that the dialog sends, in
// the form that the server writes back, and reads that data back into its
// fields. The design is in docs/06-serve/03-record-fields.md.
import type { Phrase } from "../phrase.ts"
import { type DataWord, dataWords, MAX_STRING_BYTES, quoted, splitString, stringBytes } from "./record-text.ts"
import { absoluteName, ipv6 } from "./records-draft.ts"
import { relativeOwner } from "./view.ts"

// The fields of one record type, as the user typed them.
export type RecordForm =
  | { type: "A" | "AAAA"; address: string }
  | { type: "CNAME" | "DNAME" | "PTR" | "NS"; target: string }
  | { type: "MX"; preference: string; exchange: string }
  | TxtForm
  | { type: "HINFO"; hardware: string; system: string }

// The strings of a TXT record, one for each row, in the order of the rows.
export type TxtForm = { type: "TXT"; strings: string[] }

// The error of each field, by the name of the field.
export type FormErrors = Partial<Record<string, Phrase>>

// Where the data of the dialog comes from: the fields of the type, or the
// Data field of text. `note` is the line under the switch: the fields cannot
// hold the text, or an edit opened as text.
export type Entry = {
  entry: { kind: "fields"; form: RecordForm } | { kind: "text" }
  note: "cannotHold" | "openedAsText" | null
}

// The types with fields. A type without fields takes its data as text.
const FORM_TYPES = ["A", "AAAA", "CNAME", "DNAME", "PTR", "NS", "MX", "TXT", "HINFO"] as const

type FormType = (typeof FORM_TYPES)[number]

const MAX_U16 = 65535

export function hasForm(type: string): type is FormType {
  return (FORM_TYPES as readonly string[]).includes(type)
}

// The form of a new record of the type, or null for a type without fields.
export function emptyForm(type: string): RecordForm | null {
  if (!hasForm(type)) return null
  switch (type) {
    case "A":
    case "AAAA":
      return { type, address: "" }
    case "MX":
      return { type, preference: "10", exchange: "" }
    case "TXT":
      return { type, strings: [""] }
    case "HINFO":
      return { type, hardware: "", system: "" }
    default:
      return { type, target: "" }
  }
}

// The data of the line. A name with no final dot goes under the zone, and an
// empty field adds nothing, so a form with errors still gives text. Each
// string is written in quotes, as the server writes it.
export function formData(form: RecordForm, apex: string): string {
  switch (form.type) {
    case "A":
    case "AAAA":
      return form.address.trim()
    case "MX":
      return [form.preference.trim(), dataName(form.exchange, apex)].filter(Boolean).join(" ")
    case "TXT":
      return form.strings.map(quoted).join(" ")
    case "HINFO":
      return `${quoted(form.hardware)} ${quoted(form.system)}`
    default:
      return dataName(form.target, apex)
  }
}

// The fields of the data of a line, or null where the fields cannot hold the
// data exactly: the generic form of RFC 3597, a word too many or too few, a
// name with no final dot, which the text reads in another way, or a string
// that a text box cannot show.
export function formOf(type: string, data: string, apex: string): RecordForm | null {
  if (!hasForm(type)) return null
  const words = dataWords(data)
  if (words === null) return null
  if (type === "TXT" || type === "HINFO") {
    const strings = stringsOf(words)
    if (strings === null) return null
    if (type === "TXT") return strings.length === 0 ? null : { type, strings }
    const [hardware, system] = strings
    return strings.length === 2 && hardware !== undefined && system !== undefined ? { type, hardware, system } : null
  }
  if (words.some((word) => word.quoted)) return null
  const raw = words.map((word) => word.raw)
  switch (type) {
    case "A":
    case "AAAA": {
      const [address] = raw
      const reads = type === "A" ? strictIpv4 : ipv6
      return raw.length === 1 && address !== undefined && reads(address) !== null ? { type, address } : null
    }
    case "MX": {
      const [preference, exchange] = raw
      if (raw.length !== 2 || preference === undefined || exchange === undefined) return null
      if (numberError(preference, MAX_U16) !== null) return null
      const relative = relativeName(exchange, apex)
      return relative === null ? null : { type, preference, exchange: relative }
    }
    default: {
      const [target] = raw
      if (raw.length !== 1 || target === undefined) return null
      const relative = relativeName(target, apex)
      return relative === null ? null : { type, target: relative }
    }
  }
}

// The checks that the browser makes, each a rule that the server applies
// too. The server checks the rest, and its 400 or 422 names the line.
export function formErrors(form: RecordForm): FormErrors {
  const errors: FormErrors = {}
  const add = (field: string, error: Phrase | null) => {
    if (error !== null) errors[field] = error
  }
  switch (form.type) {
    case "A":
    case "AAAA": {
      const address = form.address.trim()
      const reads = form.type === "A" ? strictIpv4 : ipv6
      const bad = form.type === "A" ? "zones.fields.ipv4Bad" : "zones.fields.ipv6Bad"
      add("address", address === "" ? phrase("zones.fields.empty") : reads(address) === null ? phrase(bad) : null)
      break
    }
    case "MX":
      add("preference", numberError(form.preference, MAX_U16))
      add("exchange", nameError(form.exchange))
      break
    case "TXT":
      form.strings.forEach((text, index) => add(`strings.${index}`, stringError(text)))
      break
    case "HINFO":
      add("hardware", stringError(form.hardware))
      add("system", stringError(form.system))
      break
    default:
      add("target", nameError(form.target))
  }
  return errors
}

// The dialog on open: an add starts the empty form of its type, and an edit
// reads its data into the fields, or opens as text.
export function entryOnOpen(type: string, data: string, apex: string, editing: boolean): Entry {
  const form = editing ? formOf(type, data, apex) : emptyForm(type)
  if (form !== null) return { entry: { kind: "fields", form }, note: null }
  return { entry: { kind: "text" }, note: editing && hasForm(type) ? "openedAsText" : null }
}

// A new type. The fields start the empty form of the new type, and so does
// text that a type without fields left, or text that is empty. Other text
// stays. The data is what the Data field holds next.
export function entryAfterType(
  current: Entry,
  oldType: string,
  type: string,
  data: string,
): { entry: Entry; data: string } {
  const fresh = current.entry.kind === "fields" || !hasForm(oldType) || data.trim() === ""
  if (!fresh) return { entry: { entry: current.entry, note: null }, data }
  const form = emptyForm(type)
  return {
    entry: { entry: form === null ? { kind: "text" } : { kind: "fields", form }, note: null },
    data: current.entry.kind === "fields" ? "" : data,
  }
}

// "Write the data as text" and "Use the fields". The text gets the data that
// the fields build. The fields read the text, and empty text gives the empty
// form. Text that the fields cannot hold stays, with a note.
export function entryAfterSwitch(
  current: Entry,
  type: string,
  data: string,
  apex: string,
): { entry: Entry; data: string } {
  if (current.entry.kind === "fields") {
    return { entry: { entry: { kind: "text" }, note: null }, data: formData(current.entry.form, apex) }
  }
  const form = data.trim() === "" ? emptyForm(type) : formOf(type, data, apex)
  if (form === null) return { entry: { entry: current.entry, note: "cannotHold" }, data }
  return { entry: { entry: { kind: "fields", form }, note: null }, data }
}

// "Split into strings of 255 bytes": the row at `index` becomes rows of 255
// bytes at most, in its place.
export function withSplit(form: TxtForm, index: number): TxtForm {
  return { ...form, strings: form.strings.flatMap((text, at) => (at === index ? splitString(text) : [text])) }
}

// An IPv4 address as the server reads it: four numbers, each 0 to 255, with
// no leading zero. ipv4 of records-draft is looser, because it compares.
export function strictIpv4(text: string): string | null {
  const parts = text.split(".")
  if (parts.length !== 4) return null
  return parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255) ? text : null
}

// A name of the data: absolute, as the server writes it, or empty.
function dataName(name: string, apex: string): string {
  return name.trim() === "" ? "" : absoluteName(name, apex)
}

// A name of a line relative to the zone, or null where the fields cannot
// show it: a name with no final dot, and a name whose last label before the
// zone ends with an escaped dot, such as a\.home.arpa.
function relativeName(name: string, apex: string): string | null {
  if (!name.endsWith(".") || oddBackslashes(name.slice(0, -1))) return null
  const relative = relativeOwner(name, apex)
  return relative !== name && oddBackslashes(relative) ? null : relative
}

// The text of each word, or null where a text box cannot show a word: bytes
// that are not UTF-8, a control character such as a tab or a line end, or a
// format character such as a zero-width space or a mark of text direction,
// which a text box can change or hide, and a plain word with a backslash, a quote,
// a ";", a "(" or a ")", which the text reads in its own way. So the generic
// form \# of RFC 3597 gives null too.
function stringsOf(words: DataWord[]): string[] | null {
  const strings: string[] = []
  for (const word of words) {
    if (word.text === null || /[\p{Cc}\p{Cf}]/u.test(word.text)) return null
    if (!word.quoted && /[\\";()]/.test(word.raw)) return null
    strings.push(word.text)
  }
  return strings
}

// A string holds 255 bytes at most. An empty string is no error, because
// the server takes it, such as a TXT record of one "".
function stringError(text: string): Phrase | null {
  const bytes = stringBytes(text)
  return bytes > MAX_STRING_BYTES ? { key: "zones.fields.stringLong", values: { bytes } } : null
}

function nameError(name: string): Phrase | null {
  const bare = name.trim()
  if (bare === "") return phrase("zones.fields.empty")
  if (/\s/.test(bare)) return phrase("zones.form.nameSpace")
  return oddBackslashes(bare) ? phrase("zones.fields.nameEscape") : null
}

// True where the text ends with a backslash that escapes what follows it.
function oddBackslashes(text: string): boolean {
  const run = /\\*$/.exec(text)?.[0].length ?? 0
  return run % 2 === 1
}

function numberError(text: string, max: number): Phrase | null {
  const bare = text.trim()
  if (bare === "") return phrase("zones.fields.empty")
  if (/^\d+$/.test(bare) && Number(bare) <= max) return null
  return { key: "zones.fields.number", values: { min: 0, max } }
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
