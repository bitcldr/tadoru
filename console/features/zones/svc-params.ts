// The parameters of an SVCB or HTTPS record (RFC 9460), as the server reads
// and writes them in crates/dns-proto/src/svcb.rs. The design is in
// docs/06-serve/03-record-fields.md.
import type { Phrase } from "../../lib/phrase.ts"
import { type DataWord, quoted, stringBytes } from "./record-text.ts"
import { base64Error, ipv6, strictIpv4 } from "./value-checks.ts"

// The keys that the server reads by name, in the order of their numbers
// (RFC 9460 section 14.3.2, RFC 9461 section 5).
export const SVC_KEYS = [
  "mandatory",
  "alpn",
  "no-default-alpn",
  "port",
  "ipv4hint",
  "ech",
  "ipv6hint",
  "dohpath",
] as const

export type SvcKey = (typeof SVC_KEYS)[number]

// One row of Parameters. A key with no value, such as no-default-alpn,
// keeps the value of the row, and the line leaves it out. "Another key" is a
// key with no name, written as keyNNNNN, and `number` holds its digits.
export type SvcParam = { key: SvcKey; value: string } | { key: "another"; number: string; value: string }

// The numbers that "Another key" takes: past the keys with a name, and short
// of key65535, which names no key.
export const ANOTHER_MIN = 8
export const ANOTHER_MAX = 65534

const MANDATORY = 0
const ALPN = 1

// The order in which "Add a parameter" offers the keys, the most needed first.
const ADD_ORDER: SvcKey[] = ["alpn", "port", "no-default-alpn", "mandatory", "ipv4hint", "ipv6hint", "ech", "dohpath"]

// The row that "Add a parameter" adds: the first key in ADD_ORDER that no
// row holds, then "Another key", which can stand more than once.
export function nextRow(params: SvcParam[]): SvcParam {
  const key = ADD_ORDER.find((name) => !params.some((param) => param.key === name))
  return withKey({ key: "alpn", value: "" }, key ?? "another")
}

// The row with another key. It keeps its value, and its number for "Another
// key".
export function withKey(row: SvcParam, key: SvcParam["key"]): SvcParam {
  if (key !== "another") return { key, value: row.value }
  return { key, number: row.key === "another" ? row.number : "", value: row.value }
}

// The parameters of the line, in the order of their key numbers, as the
// server writes them back. mandatory writes its keys by number and by name.
export function paramsData(params: SvcParam[]): string[] {
  return [...params]
    .sort((a, b) => (keyOf(a) ?? 65536) - (keyOf(b) ?? 65536))
    .map((row) => {
      if (row.key === "no-default-alpn") return row.key
      if (row.key !== "another") return `${row.key}=${valueData(row.key, row.value)}`
      const name = `key${keyOf(row) ?? row.number.trim()}`
      return row.value === "" ? name : `${name}=${quoted(row.value)}`
    })
}

// The rows of the parameter words of a line, or null where the fields
// cannot hold one: a key with no name below 8 or past 65534, a quoted value
// that the server writes bare, an escape, a character that the text of a
// zone reads in its own way, or a protocol of alpn that the server writes in
// quotes. An empty protocol stays, and gets its error. The server writes
// dohpath and another key in quotes, so those read a quoted value.
export function paramsOf(words: DataWord[]): SvcParam[] | null {
  const params: SvcParam[] = []
  for (const word of words) {
    // A control or invisible character cannot stand in a text box, as in the
    // strings of TXT, so the record keeps it in the text.
    if (word.quoted || word.text === null || /[\p{Cc}\p{Cf}]/u.test(word.text)) return null
    const at = word.raw.indexOf("=")
    const name = at < 0 ? word.raw : word.raw.slice(0, at)
    const key = SVC_KEYS.find((known) => known === name)
    const another = /^key([1-9]\d*)$/.exec(name)?.[1]
    const number = another !== undefined && inRange(another) ? another : null
    if (word.paired && key !== "dohpath" && number === null) return null
    // A paired word keeps the escapes and the characters of its quoted value,
    // so only the bare part before the quote is held to the rule.
    const bare = word.paired ? word.raw.slice(0, word.raw.indexOf('"')) : word.raw
    if (/[\\";()]/.test(bare)) return null
    const value = at < 0 ? "" : word.paired ? word.text.slice(word.text.indexOf("=") + 1) : word.raw.slice(at + 1)
    if (number !== null) {
      params.push({ key: "another", number, value })
      continue
    }
    if (key === undefined || (key === "no-default-alpn") !== at < 0) return null
    if (key === "alpn" && !items(value).every((item) => item === "" || BARE_PROTOCOL.test(item))) return null
    params.push({ key, value })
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
  const keys = params.map(keyOf)
  const held = new Set(keys.filter((key) => key !== null))
  params.forEach((row, index) => {
    const key = keys[index] ?? null
    if (key !== null && keys.indexOf(key) < index) {
      // Another key stands twice by its number, so the error goes there.
      errors[`params.${index}.${row.key === "another" ? "number" : "key"}`] = phrase("zones.fields.keyTwice")
    } else if (row.key === "no-default-alpn" && service && !held.has(ALPN)) {
      errors[`params.${index}.key`] = phrase("zones.fields.noAlpn")
    }
    if (row.key === "another") {
      if (key === null)
        errors[`params.${index}.number`] = {
          key: "zones.fields.number",
          values: { min: ANOTHER_MIN, max: ANOTHER_MAX },
        }
      return
    }
    const error = valueError(row.key, row.value, service ? held : null)
    if (error !== null) errors[`params.${index}.value`] = error
  })
  return errors
}

// True where the priority makes an alias and a row stands: clients ignore
// the parameters of an alias, and the server serves them with a warning.
export function aliasParams(priority: string, params: SvcParam[]): boolean {
  return /^\d+$/.test(priority.trim()) && Number(priority) === 0 && params.length > 0
}

// The notes of the rows, by the path of the field: a warning that is no
// error, because the server takes the value. An empty ech holds no
// configuration that a client can use.
export function paramNotes(params: SvcParam[]): Partial<Record<string, Phrase>> {
  const notes: Partial<Record<string, Phrase>> = {}
  params.forEach((row, index) => {
    if (row.key === "ech" && row.value.trim() === "") notes[`params.${index}.value`] = phrase("zones.fields.echEmpty")
  })
  return notes
}

// The number of the key of a row, or null for "Another key" with a number
// that it cannot take.
function keyOf(row: SvcParam): number | null {
  if (row.key !== "another") return SVC_KEYS.indexOf(row.key)
  const digits = row.number.trim()
  return /^\d+$/.test(digits) && inRange(digits) ? Number(digits) : null
}

function inRange(digits: string): boolean {
  return Number(digits) >= ANOTHER_MIN && Number(digits) <= ANOTHER_MAX
}

// The items of a list, each with its spaces trimmed.
function items(value: string): string[] {
  return value.split(",").map((item) => item.trim())
}

// The number of a key that mandatory names: a name, or keyNNNNN with no
// leading zero, up to 65535. Null for another word.
function namedKey(item: string): number | null {
  const known = SVC_KEYS.findIndex((key) => key === item)
  if (known >= 0) return known
  const digits = /^key(0|[1-9]\d*)$/.exec(item)?.[1]
  return digits !== undefined && Number(digits) <= 65535 ? Number(digits) : null
}

// The name of a key in the text, as the server writes it.
function keyName(key: number): string {
  return SVC_KEYS[key] ?? `key${key}`
}

// The value of a row in the line. mandatory writes its keys by number and
// by name where they all read, and a list loses the spaces around its items.
// A port that reads loses its leading zeros, and an IPv6 address takes the
// form that the server writes. An alpn list with a protocol that cannot
// stand bare is written in quotes, as the server writes it: the list escapes
// each backslash, then the quotes escape each backslash and quote once more
// (write_quoted). Such a record opens as text again. dohpath is written in
// quotes, as it is, and ech as it is.
function valueData(key: SvcKey, value: string): string {
  if (key === "dohpath") return quoted(value)
  if (key === "ech") return value.trim()
  if (key === "port") return portError(value) === null ? String(Number(value.trim())) : value.trim()
  const list = items(value)
  if (key === "ipv6hint") return list.map((item) => hintIpv6(item) ?? item).join(",")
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

// An IPv6 address as the server writes it, or null: the form of RFC 5952,
// and an IPv4-mapped address with its last four bytes in dots.
export function hintIpv6(text: string): string | null {
  const canonical = ipv6(text)?.replace(/^\[|\]$/g, "")
  if (canonical === undefined) return null
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canonical)
  if (mapped === null) return canonical
  const [high, low] = [Number.parseInt(mapped[1] ?? "", 16), Number.parseInt(mapped[2] ?? "", 16)]
  return `::ffff:${[high >> 8, high & 0xff, low >> 8, low & 0xff].join(".")}`
}

// A protocol of alpn that the field can write bare: printable ASCII, with no
// character that ends a word, quotes, escapes or splits the list.
const BARE_PROTOCOL = /^[!#-'*+\--:<-[\]-~]{1,255}$/

// `held` is the set of keys of the rows of a service, and null for an alias.
function valueError(key: SvcKey, value: string, held: Set<number> | null): Phrase | null {
  if (key === "no-default-alpn") return null
  // The server takes an empty ech, and writes it as `ech=`.
  if (key === "ech") return value.trim() === "" ? null : base64Error(value.trim())
  if (value.trim() === "") return phrase("zones.fields.empty")
  if (key === "port") return portError(value)
  if (key === "dohpath") return dohpathError(value)
  const list = items(value)
  if (key === "ipv4hint")
    return list.every((item) => strictIpv4(item) !== null) ? null : phrase("zones.fields.ipv4hintBad")
  if (key === "ipv6hint")
    return list.every((item) => hintIpv6(item) !== null) ? null : phrase("zones.fields.ipv6hintBad")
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

// The rules of RFC 9461 section 5 that the server holds a dohpath to, in any
// record (dohpath_fault): it starts with /, closes each { with a }, and one
// of its expressions holds the variable dns.
function dohpathError(path: string): Phrase | null {
  if (!path.startsWith("/")) return phrase("zones.fields.dohpathSlash")
  let open = false
  for (const char of path) {
    if (char !== "{" && char !== "}") continue
    if ((char === "{") === open) return phrase("zones.fields.dohpathBrace")
    open = !open
  }
  if (open) return phrase("zones.fields.dohpathBrace")
  const namesDns = path
    .split("{")
    .slice(1)
    .some((rest) => {
      const close = rest.indexOf("}")
      if (close < 0) return false
      const expression = rest.slice(0, close).replace(/^[+#./;?&]/, "")
      return expression.split(",").some((spec) => spec.split(/[:*]/)[0] === "dns")
    })
  return namesDns ? null : phrase("zones.fields.dohpathDns")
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
