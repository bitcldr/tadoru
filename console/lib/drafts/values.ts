// The rules of one value of a settings form: the flat copy of the answer, the
// text of an input, the value of that text, and the test of two values. The
// console checks the shape of a value only. The server checks the range,
// because its rules decide and a copy can drift.

import type { SettingValue } from "../api/settings.ts"
import type { Phrase } from "../phrase.ts"
import { accessInput, accessLine, accessRows, accessValue } from "./access.ts"
import type { Field } from "./fields.ts"
import { entriesOf, type RuleWords, ruleWords } from "./tables.ts"

// The answer of GET /api/server or /api/node, by setting name. A value can be
// null, and a table is an array of objects.
export type Answer = Readonly<Record<string, unknown>>

// The input of a field: a boolean for a switch, and text for the others.
// null puts the setting back to its default.
export type Input = string | boolean | null

export type Parsed = { ok: true; value: SettingValue } | { ok: false; problem: Phrase }

const WHOLE = /^-?\d+$/
const DIGITS = /^\d+$/

// The tables of server.toml whose settings a PATCH body names one by one.
const TABLES: readonly string[] = ["zones", "audit"]

// Turns the objects zones and audit of the answer into the keys zones.* and
// audit.*, the names of a PATCH body. The object transfer of zones goes one
// level deeper: its rules are zones.transfer.allow, and a null transfer or a
// null list gives an empty list, because no rule is the default. A null
// table gives no key, and the other keys stay as they are.
export function flatten(answer: Answer): Record<string, unknown> {
  const flat: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(answer)) {
    if (!TABLES.includes(key)) {
      flat[key] = value
    } else if (isObject(value)) {
      for (const [name, inner] of Object.entries(value)) {
        if (key === "zones" && name === "transfer") Object.assign(flat, transferKeys(inner))
        else flat[`${key}.${name}`] = inner
      }
    }
  }
  return flat
}

function transferKeys(transfer: unknown): Record<string, unknown> {
  const keys: Record<string, unknown> = isObject(transfer)
    ? Object.fromEntries(Object.entries(transfer).map(([name, inner]) => [`zones.transfer.${name}`, inner]))
    : {}
  keys["zones.transfer.allow"] ??= []
  return keys
}

// The input of a value. A list joins its entries with a line break. A null
// gives an empty input, or an off switch. A table, a list of tables, keeps
// its entries as JSON text, and the dialog of an entry writes it. An
// access list keeps its rows as JSON text too. A set joins its words in the
// order of the schema.
export function inputOf(field: Field, value: unknown): string | boolean {
  if (field.kind === "switch") return value === true
  if (field.kind === "table") return JSON.stringify(entriesOf(value))
  if (field.kind === "access") return accessInput(accessRows(value))
  if (value === null || value === undefined) return ""
  if (field.kind === "set" && Array.isArray(value)) return setWords(field, value.map(String)).join("\n")
  if (Array.isArray(value)) return value.map(String).join("\n")
  return String(value)
}

// The value of an input, or the problem with its shape.
export function valueOf(field: Field, input: Input): Parsed {
  if (input === null) return { ok: true, value: null }
  if (field.kind === "switch") return { ok: true, value: input === true }
  const text = String(input)
  switch (field.kind) {
    case "whole": {
      const trimmed = text.trim()
      if (!WHOLE.test(trimmed)) return { ok: false, problem: { key: "settings.wholeNumber", values: {} } }
      // A number past 2^53 - 1 loses its last digits in JSON, so the server
      // would get another number than the one typed.
      const value = Number(trimmed)
      if (!Number.isSafeInteger(value)) return { ok: false, problem: { key: "settings.wholeTooLarge", values: {} } }
      return { ok: true, value }
    }
    case "list":
      return { ok: true, value: linesOf(text) }
    case "set":
      return { ok: true, value: setWords(field, linesOf(text)) }
    case "ports":
      return { ok: true, value: linesOf(text).map((line) => (DIGITS.test(line) ? Number(line) : line)) }
    case "table":
      return { ok: true, value: tableValue(text) }
    case "access":
      return accessValue(text)
    // "No key" is the empty text, and the server takes no empty name. A null
    // takes the setting out of the file.
    case "sharedKey":
      return { ok: true, value: text === "" ? null : text }
    default:
      return { ok: true, value: text }
  }
}

// True when "Use the default" can change the setting: the schema gave its
// rules, the form can change it, and the value differs from the default. A
// setting with no default goes back to none, so it needs a value that is not
// empty. The read fills a key that the file leaves out with its default, so
// a value equal to the default gives no button.
// A switch whose on is the default goes back by the switch alone, and a
// shared key by "No key".
export function canReset(field: Field, value: unknown): boolean {
  if (field.ruled !== true || field.readOnly || field.onIsDefault === true) return false
  if (field.kind === "table" || field.kind === "sharedKey") return false
  if (value === null || value === undefined) return false
  if (field.initial === undefined && field.unsaidDefault === true) return false
  if (field.initial === undefined) return value !== "" && !(Array.isArray(value) && value.length === 0)
  return !sameSetting(field, value, field.initial)
}

// The words of a set, each once: first the closed words of the schema that
// it holds, in the order of the schema, then each word that the schema does
// not list, in the order that it came. So two sets with the same words give
// one list.
export function setWords(field: Pick<Field, "choices">, words: readonly string[]): string[] {
  const closed = field.choices ?? []
  const known = closed.filter((word) => words.includes(word))
  const other = words.filter((word, index) => !closed.includes(word) && words.indexOf(word) === index)
  return [...known, ...other]
}

// The check boxes of a set: each closed word of the schema, then each word
// of the value of the server or of the input that the schema does not list,
// so such a word keeps its box, as a choice of today keeps its word.
export function setBoxes(field: Field, value: unknown, input: string): string[] {
  const held = Array.isArray(value) ? value.map(String) : []
  return setWords(field, [...(field.choices ?? []), ...held, ...linesOf(input)])
}

// The input of a set after a click on the box of one word: the word goes in
// or out, and the words keep the order of the schema.
export function toggleWord(field: Field, input: string, word: string, on: boolean): string {
  const words = linesOf(input).filter((other) => other !== word)
  return setWords(field, on ? [...words, word] : words).join("\n")
}

// Compares two values of one field. Two sets with the same words in another
// order are one value, with or without the closed words of the schema. Every
// other kind compares as sameValue does.
export function sameSetting(field: Pick<Field, "kind">, a: unknown, b: unknown): boolean {
  if (field.kind === "set" && Array.isArray(a) && Array.isArray(b)) {
    const left = new Set(a.map(String))
    const right = new Set(b.map(String))
    return left.size === right.size && [...left].every((word) => right.has(word))
  }
  return sameValue(a, b)
}

// The input that a field shows: the input of the user, or for "Use the
// default" the input of the default.
export function shownInput(field: Field, input: Input): string | boolean {
  return input === null ? inputOf(field, field.initial ?? null) : input
}

// True when the input of a field says "Not set": while the file leaves the
// value out, and after "Use the default" on a field with no default, which
// goes back to no value.
export function showsNotSet(field: Field, value: unknown, input: Input): boolean {
  if (input === null) return !hasDefault(field)
  return value === null || value === undefined
}

// The key of the line after "Use the default": a field with no default goes
// back to not set, and not to a default.
export function resetLine(field: Field): string {
  return hasDefault(field) ? "settings.goesToDefault" : "settings.goesToNotSet"
}

// The draft as inheritedPhrase reads it: the flat copy of the answer and the
// inputs of the user (Draft of draft.ts).
type DraftInputs = {
  base: Readonly<Record<string, unknown>>
  edits: Readonly<Record<string, Input>>
}

// The line under the limits of a field with `inherits` while it says "Not
// set" (showsNotSet) and shows a blank input: "Not set, so it takes the value
// of "Wait for one upstream": 800 milliseconds.". A read value that the user
// empties is an error, not "Not set", so it gives no line. The value is the shown input of the field that it inherits,
// so the line follows an edit of the draft. That field comes from `fields`,
// the fields of the form with their rules, so "Use the default" there shows
// its default. The value `label` is the key of the label of that field, and
// `unit` the id of its unit: the component puts their words there. A field
// with a value or an error, and an inherited input that is empty or does not
// parse, give null.
export function inheritedPhrase(field: Field, draft: DraftInputs, fields: readonly Field[]): Phrase | null {
  if (field.inherits === undefined) return null
  const input = inputIn(field, draft)
  if (!showsNotSet(field, draft.base[field.key], input)) return null
  if (String(shownInput(field, input)).trim() !== "") return null
  const source = fields.find((other) => other.file === field.file && other.key === field.inherits)
  if (source === undefined) return null
  const parsed = valueOf(source, shownInput(source, inputIn(source, draft)))
  if (!parsed.ok || typeof parsed.value !== "number") return null
  const label = `settingsFields.${source.file}.${source.key}.label`
  if (source.unit === undefined) return { key: "settings.inheritsBare", values: { label, value: parsed.value } }
  return { key: "settings.inherits", values: { label, value: parsed.value, unit: source.unit } }
}

// The input of a field in the draft: the edit of the user, or the input of
// the value that the form read.
function inputIn(field: Field, draft: DraftInputs): Input {
  const edited = draft.edits[field.key]
  return edited !== undefined ? edited : inputOf(field, draft.base[field.key])
}

function hasDefault(field: Field): boolean {
  return field.initial !== undefined && field.initial !== null
}

// Compares two values in depth. A list compares entry by entry, in order, and
// a number is never the same as its text.
export function sameValue(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false
    return a.every((entry, index) => sameValue(entry, b[index]))
  }
  if (isObject(a) && isObject(b)) {
    const keys = Object.keys(a)
    if (keys.length !== Object.keys(b).length) return false
    return keys.every((key) => Object.hasOwn(b, key) && sameValue(a[key], b[key]))
  }
  return false
}

// The entries of the JSON text of a table input. The dialog writes the text,
// so a text that does not parse gives no entry.
function tableValue(text: string): SettingValue {
  try {
    return entriesOf(JSON.parse(text)) as unknown as SettingValue
  } catch {
    return []
  }
}

// One entry of a list as text. An entry of a list of tables gives its suffix,
// then where it goes or when it ends: "home.lan: 192.168.1.1, 10.0.0.1".
function entryText(entry: unknown): string {
  if (!isObject(entry)) return String(entry)
  const head = String(entry.suffix ?? "")
  const tail = Array.isArray(entry.to) ? entry.to.map(String).join(", ") : String(entry.until ?? "")
  return tail === "" ? head : `${head}: ${tail}`
}

// Each line that is not blank, trimmed.
function linesOf(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "")
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

// The field whose words a value of the review takes: a list of tables, an
// access list, a set or a shared key, from the fields of the form with their
// rules. So the entries show in the words of the field, such as "The rule from
// 192.0.2.53", "Deny 10.1.0.0/16", "Forwarders" or "No key", and the words of
// a set, old and new, in the order of the schema. Every other value shows as the server holds it,
// with no unit, so it gives undefined.
export function reviewField(fields: readonly Field[], key: string): Field | undefined {
  return fields.find((field) => field.key === key && WORDED.includes(field.kind))
}

const WORDED: readonly Field["kind"][] = ["table", "access", "set", "sharedKey"]

// How the console shows one value: in the view of a viewer, the review list
// and a field in conflict. A switch says "On" or "Off". No value, an empty
// list and an empty text say "Not set": an empty address, such as
// metrics_listen = "", turns the setting off. A list shows its entries, one
// on each line. With its field, the rules of who can transfer a zone give
// the words of each rule, "The rule from" its networks, then its keys, its
// pins and its channel, and no rule says "Nobody can transfer a zone."
// An access list gives the line of each entry, "Allow 10.0.0.0/8", and an
// empty one says what no entry means, such as "Nobody can use the resolver."
// A set gives its words in the order of the schema, with the key of their
// words in common.json, and an empty one says that it holds none.
export type ValueShape =
  | { kind: "switch"; on: boolean }
  | { kind: "notSet" }
  | { kind: "list"; entries: string[] }
  | { kind: "text"; text: string }
  | { kind: "rules"; rules: RuleWords[] }
  | { kind: "nobody" }
  | { kind: "access"; lines: Phrase[] }
  | { kind: "noEntry"; phrase: Phrase }
  | { kind: "set"; words: string[]; names: string }

export function valueShape(value: unknown, field?: Pick<Field, "key" | "kind" | "file" | "choices">): ValueShape {
  if (field?.key === "zones.transfer.allow" && Array.isArray(value)) {
    if (value.length === 0) return { kind: "nobody" }
    return { kind: "rules", rules: entriesOf(value).map((rule) => ruleWords(rule, "the")) }
  }
  if (field?.kind === "access" && Array.isArray(value)) {
    if (value.length === 0)
      return { kind: "noEntry", phrase: { key: `settings.access.nobody.${field.key}`, values: {} } }
    return { kind: "access", lines: value.map((entry) => accessLine(String(entry))) }
  }
  if (field?.kind === "set" && Array.isArray(value)) {
    const names = `settingsFields.${field.file}.${field.key}.choices`
    return { kind: "set", words: setWords(field, value.map(String)), names }
  }
  if (typeof value === "boolean") return { kind: "switch", on: value }
  if (value === null || value === undefined || value === "") return { kind: "notSet" }
  if (Array.isArray(value)) {
    return value.length === 0 ? { kind: "notSet" } : { kind: "list", entries: value.map(entryText) }
  }
  return { kind: "text", text: String(value) }
}
