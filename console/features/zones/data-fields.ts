// The Data column of the records table as labeled fields, and the short
// time after a TTL. The design is in docs/06-serve/01-zones.md. The labels
// are keys of common.json, and the component calls `t`.
import { dataWords } from "./record-text.ts"
import { absoluteName } from "./records-draft.ts"

// One field of the data. `seconds` is set for a time, so the table shows its
// short form after the number.
export type DataField = { label: string; value: string; seconds?: number }

// What the Data column shows: labeled fields, or one plain value with no
// label. A record that the console cannot read shows its data as the server
// wrote it.
export type DataView = { kind: "fields"; fields: DataField[] } | { kind: "plain"; value: string }

const NUMBER = /^\d+$/

// The types whose data is one name, shown without a label.
const NAME_TYPES = new Set(["CNAME", "DNAME", "PTR", "ANAME"])

const SOA_TIMES = ["zones.soa.refresh", "zones.soa.retry", "zones.soa.expire", "zones.soa.minimum"]

// The fields of the data of a record of `type` in the zone `apex`. Any word
// that does not fit gives the data as it came. The server writes each name
// with its final dot. The data of a draft edit in text can hold a name
// without one, which the server reads under the apex, so the view shows it
// so.
export function dataView(type: string, data: string, apex: string): DataView {
  const nameOf = (name: string) => nameText(absoluteName(name, apex))
  return fieldsOf(type.toUpperCase(), data, nameOf) ?? { kind: "plain", value: data }
}

// The generic form of RFC 3597, such as `\# 4 0a000001`, which has no fields.
const GENERIC = "\\#"

function fieldsOf(type: string, data: string, nameOf: (name: string) => string): DataView | null {
  const words = dataWords(data)
  if (words === null || words[0]?.raw === GENERIC) return null
  if (type === "CAA" || type === "HINFO") {
    const texts = words.map((word) => word.text)
    if (type === "HINFO") {
      const [hardware, system] = texts
      if (texts.length !== 2 || hardware == null || system == null) return null
      return fields([
        ["zones.fields.hardware", hardware],
        ["zones.fields.system", system],
      ])
    }
    const [flags, tag, value] = texts
    if (texts.length !== 3 || flags == null || tag == null || value == null || !NUMBER.test(flags)) return null
    return fields([
      ["zones.fields.flags", flags],
      ["zones.fields.tag", tag],
      ["zones.fields.value", value],
    ])
  }
  if (words.some((word) => word.quoted)) return null
  const raw = words.map((word) => word.raw)
  const [first, second, third, fourth] = raw
  switch (type) {
    case "NS":
      return raw.length === 1 && first !== undefined ? fields([["zones.fields.nameServer", nameOf(first)]]) : null
    case "MX":
      if (raw.length !== 2 || first === undefined || second === undefined || !NUMBER.test(first)) return null
      return fields([
        ["zones.fields.preference", first],
        ["zones.fields.mailServer", nameOf(second)],
      ])
    case "SRV":
      if (raw.length !== 4 || fourth === undefined || ![first, second, third].every(isNumber)) return null
      return fields([
        ["zones.fields.priority", first ?? ""],
        ["zones.fields.weight", second ?? ""],
        ["zones.fields.port", third ?? ""],
        ["zones.fields.target", nameOf(fourth)],
      ])
    case "SOA": {
      const [primary, person, serial, ...times] = raw
      if (raw.length !== 7 || primary === undefined || person === undefined || serial === undefined) return null
      if (![serial, ...times].every(isNumber)) return null
      return {
        kind: "fields",
        fields: [
          { label: "zones.soa.primary", value: nameOf(primary) },
          { label: "zones.soa.responsible", value: mailboxText(nameOf(person)) },
          { label: "zones.serial", value: serial },
          ...SOA_TIMES.map((label, at) => ({ label, value: times[at] ?? "", seconds: Number(times[at]) })),
        ],
      }
    }
    default:
      if (NAME_TYPES.has(type) && raw.length === 1 && first !== undefined) {
        return { kind: "plain", value: nameOf(first) }
      }
      return null
  }
}

function isNumber(word: string | undefined): boolean {
  return word !== undefined && NUMBER.test(word)
}

function fields(pairs: [string, string][]): DataView {
  return { kind: "fields", fields: pairs.map(([label, value]) => ({ label, value })) }
}

// True when the character at `at` follows an odd count of backslashes, so
// an escape makes it part of a label.
function escaped(name: string, at: number): boolean {
  let count = 0
  for (let back = at - 1; back >= 0 && name[back] === "\\"; back -= 1) count += 1
  return count % 2 === 1
}

// A name without its final dot, as the list of zones shows names. The root
// stays ".", and an escaped final dot stays, because it is part of a label.
export function nameText(name: string): string {
  if (name === "." || !name.endsWith(".") || escaped(name, name.length - 1)) return name
  return name.slice(0, -1)
}

// The mailbox of an SOA as an email address: the first dot that no backslash
// escapes becomes "@", each escape before it is read, and the final dot
// goes. `john\.doe.example.com.` gives `john.doe@example.com`. The root, a
// name with no plain dot and a name with an empty first label stay as names.
export function mailboxText(name: string): string {
  const bare = nameText(name)
  let local = ""
  for (let at = 0; at < bare.length; at += 1) {
    const char = bare[at] ?? ""
    if (char === "\\" && at + 1 < bare.length) {
      // `\X` is X. `\DDD` is the byte of that number: a printable one shows
      // as its character, and another one stays as written.
      const digits = /^\d{3}/.exec(bare.slice(at + 1))?.[0]
      if (digits === undefined) {
        local += bare[at + 1] ?? ""
        at += 1
      } else {
        const byte = Number(digits)
        local += byte > 0x20 && byte < 0x7f ? String.fromCharCode(byte) : `\\${digits}`
        at += 3
      }
      continue
    }
    if (char !== ".") {
      local += char
      continue
    }
    return local === "" || at + 1 === bare.length ? bare : `${local}@${bare.slice(at + 1)}`
  }
  return bare
}

const UNITS = [
  { unit: "week", size: 604_800 },
  { unit: "day", size: 86_400 },
  { unit: "hour", size: 3_600 },
  { unit: "minute", size: 60 },
  { unit: "second", size: 1 },
] as const

type Unit = (typeof UNITS)[number]["unit"]

// The formatters of each language, made once.
const DURATIONS = new Map<string, Intl.DurationFormat | null>()
const NUMBERS = new Map<string, Intl.NumberFormat>()

function durationFormat(lang: string): Intl.DurationFormat | null {
  if (!DURATIONS.has(lang)) {
    DURATIONS.set(lang, "DurationFormat" in Intl ? new Intl.DurationFormat(lang, { style: "narrow" }) : null)
  }
  return DURATIONS.get(lang) ?? null
}

function unitFormat(lang: string, unit: Unit): Intl.NumberFormat {
  const key = `${lang} ${unit}`
  const known = NUMBERS.get(key)
  if (known !== undefined) return known
  const made = new Intl.NumberFormat(lang, { style: "unit", unit, unitDisplay: "narrow" })
  NUMBERS.set(key, made)
  return made
}

// A count of seconds in its largest units, such as "1w", "1h 30m" or "45s",
// in the short form of `lang`. Intl.DurationFormat writes it where the
// browser has it, and the unit form of Intl.NumberFormat elsewhere. Zero, or
// a number that is not a whole count, gives null, because a short form adds
// nothing.
export function durationText(seconds: number, lang: string): string | null {
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return null
  let rest = seconds
  const counts: [Unit, number][] = []
  for (const { unit, size } of UNITS) {
    const count = Math.floor(rest / size)
    rest -= count * size
    if (count > 0) counts.push([unit, count])
  }
  const format = durationFormat(lang)
  if (format !== null) return format.format(Object.fromEntries(counts.map(([unit, count]) => [`${unit}s`, count])))
  return counts.map(([unit, count]) => unitFormat(lang, unit).format(count)).join(" ")
}
