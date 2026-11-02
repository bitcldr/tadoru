// The parameters of an SVCB or HTTPS record (RFC 9460), as the server reads
// and writes them in crates/dns-proto/src/svcb.rs. The design is in
// docs/06-serve/03-record-fields.md.
import type { Phrase } from "../../lib/phrase.ts"
import { type DataWord, quoted, stringBytes } from "./record-text.ts"

// The keys that a row of Parameters offers, in the order of their numbers.
export const SVC_KEYS = ["mandatory", "alpn", "no-default-alpn", "port"] as const

export type SvcKey = (typeof SVC_KEYS)[number]

// One row of Parameters. A key with no value, such as no-default-alpn,
// keeps the value of the row, and the line leaves it out.
export type SvcParam = { key: SvcKey; value: string }

// The number of each key that has a name (RFC 9460 section 14.3.2, RFC 9461
// section 5). mandatory names any of them, or keyNNNNN.
const MANDATORY = 0
const ALPN = 1

const KEY_NUMBERS: Readonly<Record<string, number>> = {
  mandatory: 0,
  alpn: 1,
  "no-default-alpn": 2,
  port: 3,
  ipv4hint: 4,
  ech: 5,
  ipv6hint: 6,
  dohpath: 7,
}

// The key that "Add a parameter" gives: the first that no row holds, in the
// order that a record most often needs them. Null where every key has its
// row, and then the button does not show.
export function nextKey(params: SvcParam[]): SvcKey | null {
  const order: SvcKey[] = ["alpn", "port", "no-default-alpn", "mandatory"]
  return order.find((key) => !params.some((param) => param.key === key)) ?? null
}

// The parameters of the line, in the order of their key numbers, as the
// server writes them back. mandatory writes its keys by number and by name.
export function paramsData(params: SvcParam[]): string[] {
  return [...params]
    .sort((a, b) => keyNumber(a.key) - keyNumber(b.key))
    .map(({ key, value }) => (key === "no-default-alpn" ? key : `${key}=${valueData(key, value)}`))
}

// The rows of the parameter words of a line, or null where the fields
// cannot hold one: another key, a quoted value, an escape, a character that
// the text of a zone reads in its own way, or a protocol of alpn that the
// server writes in quotes. An empty protocol stays, and gets its error.
export function paramsOf(words: DataWord[]): SvcParam[] | null {
  const params: SvcParam[] = []
  for (const word of words) {
    if (word.quoted || word.text === null || /[\\";()]/.test(word.raw)) return null
    const at = word.raw.indexOf("=")
    const name = at < 0 ? word.raw : word.raw.slice(0, at)
    const key = SVC_KEYS.find((known) => known === name)
    if (key === undefined || (key === "no-default-alpn") !== at < 0) return null
    const value = word.raw.slice(at + 1)
    if (key === "alpn" && !items(value).every((item) => item === "" || BARE_PROTOCOL.test(item))) return null
    params.push({ key, value: at < 0 ? "" : word.raw.slice(at + 1) })
  }
  return params
}

// The errors of the rows, by the path of the field. Each key stands once,
// and each value has the format of its key. A priority of 1 or more is a
// service: each key that mandatory names needs its own row, and
// no-default-alpn needs alpn. An alias is exempt from those two rules.
export function paramErrors(priority: string, params: SvcParam[]): Partial<Record<string, Phrase>> {
  const errors: Partial<Record<string, Phrase>> = {}
  const service = /^\d+$/.test(priority.trim()) && Number(priority) > 0
  const held = new Set(params.map((param) => keyNumber(param.key)))
  params.forEach(({ key, value }, index) => {
    if (params.findIndex((param) => param.key === key) < index) {
      errors[`params.${index}.key`] = phrase("zones.fields.keyTwice")
    } else if (key === "no-default-alpn" && service && !held.has(ALPN)) {
      errors[`params.${index}.key`] = phrase("zones.fields.noAlpn")
    }
    const error = valueError(key, value, service ? held : null)
    if (error !== null) errors[`params.${index}.value`] = error
  })
  return errors
}

// True where the priority makes an alias and a row stands: clients ignore
// the parameters of an alias, and the server serves them with a warning.
export function aliasParams(priority: string, params: SvcParam[]): boolean {
  return /^\d+$/.test(priority.trim()) && Number(priority) === 0 && params.length > 0
}

function keyNumber(key: string): number {
  return KEY_NUMBERS[key] ?? 0
}

// The items of a list, each with its spaces trimmed.
function items(value: string): string[] {
  return value.split(",").map((item) => item.trim())
}

// The number of a key that mandatory names: a name, or keyNNNNN with no
// leading zero, up to 65535. Null for another word.
function namedKey(item: string): number | null {
  const known = KEY_NUMBERS[item]
  if (known !== undefined) return known
  const digits = /^key(0|[1-9]\d*)$/.exec(item)?.[1]
  return digits !== undefined && Number(digits) <= 65535 ? Number(digits) : null
}

// The name of a key in the text, as the server writes it.
function keyName(key: number): string {
  return Object.entries(KEY_NUMBERS).find(([, known]) => known === key)?.[0] ?? `key${key}`
}

// The value of a row in the line. mandatory writes its keys by number and
// by name where they all read, and a list loses the spaces around its items.
// A port that reads loses its leading zeros. An alpn list with a protocol
// that cannot stand bare is written in quotes, as the server writes it: the
// list escapes each backslash, then the quotes escape each backslash and
// quote once more (write_quoted). Such a record opens as text again.
function valueData(key: SvcKey, value: string): string {
  if (key === "port") return portError(value) === null ? String(Number(value.trim())) : value.trim()
  const list = items(value)
  if (key === "alpn" && !list.every((item) => BARE_PROTOCOL.test(item)))
    return quoted(list.map((item) => item.replace(/\\/g, "\\\\")).join(","))
  const numbers = list.map(namedKey)
  if (key !== "mandatory" || numbers.some((number) => number === null)) return list.join(",")
  return numbers
    .filter((number) => number !== null)
    .sort((a, b) => a - b)
    .map(keyName)
    .join(",")
}

// A protocol of alpn that the field can write bare: printable ASCII, with no
// character that ends a word, quotes, escapes or splits the list.
const BARE_PROTOCOL = /^[!#-'*+\--:<-[\]-~]{1,255}$/

// `held` is the set of keys of the rows of a service, and null for an alias.
function valueError(key: SvcKey, value: string, held: Set<number> | null): Phrase | null {
  if (key === "no-default-alpn") return null
  if (value.trim() === "") return phrase("zones.fields.empty")
  if (key === "port") return portError(value)
  const list = items(value)
  // A protocol holds 1 to 255 bytes. One that cannot stand bare is written
  // in quotes.
  if (key === "alpn")
    return list.every((item) => item !== "" && stringBytes(item) <= 255) ? null : phrase("zones.fields.alpnBad")
  const numbers = list.map(namedKey)
  const keys = numbers.filter((number) => number !== null)
  if (keys.length < numbers.length) return phrase("zones.fields.mandatoryBad")
  if (keys.includes(MANDATORY)) return phrase("zones.fields.mandatorySelf")
  const twice = keys.find((number, at) => keys.indexOf(number) < at)
  if (twice !== undefined) return { key: "zones.fields.mandatoryTwice", values: { key: keyName(twice) } }
  const missing = held === null ? undefined : keys.find((number) => !held.has(number))
  return missing === undefined ? null : { key: "zones.fields.mandatoryRow", values: { key: keyName(missing) } }
}

function portError(value: string): Phrase | null {
  const port = value.trim()
  return /^\d+$/.test(port) && Number(port) <= 65535
    ? null
    : { key: "zones.fields.number", values: { min: 0, max: 65535 } }
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
