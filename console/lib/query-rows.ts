// The words of one row of the query log: its result, its record type, its
// response code and its device. The rules are in docs/02-monitor/
// 03-query-log.md. The component calls `t`, so this file gives no English.
import type { Query } from "./api/queries.ts"
import { formatClock, formatDayClock } from "./format.ts"
import type { Phrase } from "./phrase.ts"
import type { LogRange } from "./polling/log-filters.ts"

// A color of the design system, or none.
export type ResultColor = "crimson" | "ochre" | "pine" | null

export type RowResult = Phrase & { color: ResultColor }

// The key of the text that stands in for a value that a privacy setting
// cleared.
export const HIDDEN_KEY = "queries.hidden"

// The codes of an answer. An NXDOMAIN is an answer, not a failure. The
// server counts every other code as failed, so the log does too.
const NOERROR = 0
const NXDOMAIN = 3

// The first rule that matches wins.
export function resultOf(row: Query): RowResult {
  if (row.kind === "update") return word("update", null)
  if (row.source === "blocked") return word("blocked", "crimson")
  if (row.rcode !== NOERROR && row.rcode !== NXDOMAIN) {
    return { key: "queries.result.failed", values: { code: rcodeName(row.rcode) }, color: "crimson" }
  }
  switch (row.source) {
    case "stale":
      return word("stale", "ochre")
    case "cache":
      return word("cached", "pine")
    case "local":
    case "synthesized":
      return word("local", "pine")
    case "forwarded":
    case "recursed":
      return word("answered", "pine")
    default:
      // A source that a later server adds. The server answered it, but the
      // console does not know how, so it gets no color.
      return word("answered", null)
  }
}

// The words that resultOf gives. Each has its plain description under
// `queries.resultInfo`, which the path panel shows beside the result.
export const RESULT_WORDS = ["answered", "cached", "local", "blocked", "failed", "stale", "update"] as const

// The key of the plain description of a result, such as "From the cache,
// ..." for Cached (decision 241). The path panel shows it beside the result,
// and the list of the head Result shows it under each word that it offers.
export function resultInfoKey(result: RowResult): string {
  return result.key.replace(/^queries\.result\./, "queries.resultInfo.")
}

function word(name: string, color: ResultColor): RowResult {
  return { key: `queries.result.${name}`, values: {}, color }
}

// The record types that a log shows most. The names are those of the IANA
// registry, and the same in every language.
const TYPES: Readonly<Record<number, string>> = {
  1: "A",
  2: "NS",
  5: "CNAME",
  6: "SOA",
  12: "PTR",
  13: "HINFO",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  33: "SRV",
  35: "NAPTR",
  39: "DNAME",
  41: "OPT",
  43: "DS",
  46: "RRSIG",
  47: "NSEC",
  48: "DNSKEY",
  50: "NSEC3",
  51: "NSEC3PARAM",
  52: "TLSA",
  64: "SVCB",
  65: "HTTPS",
  99: "SPF",
  251: "IXFR",
  252: "AXFR",
  255: "ANY",
  257: "CAA",
}

// The response codes that the server names: those of RFC 1035 and RFC 2136,
// and BADVERS of RFC 6891. The server writes every other code as RCODE and
// its number, as rcodeName does.
const RCODES: Readonly<Record<number, string>> = {
  0: "NOERROR",
  1: "FORMERR",
  2: "SERVFAIL",
  3: "NXDOMAIN",
  4: "NOTIMP",
  5: "REFUSED",
  6: "YXDOMAIN",
  7: "YXRRSET",
  8: "NXRRSET",
  9: "NOTAUTH",
  10: "NOTZONE",
  16: "BADVERS",
}

// The record types that the type filter of the query log offers, by name in
// the order of the alphabet. OPT is not one: it carries the options of a
// message, and no device asks for it.
const OPT = 41
export const QUERY_TYPES: readonly string[] = Object.entries(TYPES)
  .filter(([qtype]) => Number(qtype) !== OPT)
  .map(([, name]) => name)
  .toSorted()

// The response codes that the code filter of the query log offers, by
// number, in the order of the RFCs.
export const RESPONSE_CODES: readonly number[] = Object.keys(RCODES).map(Number)

// The number of a type of QUERY_TYPES, or null for a name that it does not
// hold. The query log filters by the number, because the server does not
// know each name of the table, such as SPF.
export function typeNumber(name: string): number | null {
  const found = Object.entries(TYPES).find(([, each]) => each === name)
  return found === undefined ? null : Number(found[0])
}

// An unknown number gives the form of RFC 3597, such as TYPE65280.
export function typeName(qtype: number): string {
  return TYPES[qtype] ?? `TYPE${qtype}`
}

export function rcodeName(rcode: number): string {
  return RCODES[rcode] ?? `RCODE${rcode}`
}

// Each code of RCODES has a plain description in common.json, under
// `queries.path.rcodeInfo`.
const RCODE_INFO: ReadonlySet<string> = new Set(Object.values(RCODES))

// The key of the plain description of a response code by its name, such as
// "The name does not exist." for NXDOMAIN, or null for a code with none, such
// as RCODE23 or a name of a later server. The query log and the donut of
// response codes of the overview share it.
export function responseCodeInfoKey(name: string): string | null {
  return RCODE_INFO.has(name) ? `queries.path.rcodeInfo.${name}` : null
}

// A value that is absent, null or empty is no value: a name or an address
// that a privacy setting cleared, or a part that the log does not hold.
export function present(text: string | null | undefined): text is string {
  return text !== undefined && text !== null && text !== ""
}

// The name that the server gives a device that `clients.toml` does not name.
export const DEFAULT_DEVICE = "default"

// The name of the device of a row, or null for a device with no name of its
// own.
export function deviceName(row: Query): string | null {
  return present(row.client_name) && row.client_name !== DEFAULT_DEVICE ? row.client_name : null
}

// The device column shows the name of the device, and its address on hover. A
// device with no name of its own shows its address. The server names such a
// device `default`. A device that a privacy setting cleared has no label, and
// the cell shows the text of HIDDEN_KEY.
export type DeviceLabel = { text: string; address: string | null }

export function deviceLabel(row: Query): DeviceLabel | null {
  const name = deviceName(row)
  const address = present(row.client) ? row.client : null
  if (name !== null) return { text: name, address }
  if (address !== null) return { text: address, address: null }
  return null
}

// The time column, in the zone of the browser. The last hour gives the time
// of day. A longer range holds rows of more than one day, so it gives the
// month and the day too: "10-18 21:40:12".
export function timeOf(at: number, range: LogRange): string {
  return range === "1h" ? formatClock(at) : formatDayClock(at)
}

// The record types that have a plain description in common.json, under
// `queries.path.typeInfo`. The path of the query log, the cache and the
// records of a zone show it beside the code, or in a CodeTip.
const TYPE_INFO: ReadonlySet<string> = new Set([
  "A",
  "AAAA",
  "CNAME",
  "MX",
  "NS",
  "PTR",
  "SOA",
  "SRV",
  "TXT",
  "HTTPS",
  "SVCB",
  "CAA",
  "DS",
  "DNSKEY",
  "ANY",
  "AXFR",
  "DNAME",
  "HINFO",
  "IXFR",
  "NAPTR",
  "NSEC",
  "NSEC3",
  "NSEC3PARAM",
  "RRSIG",
  "SPF",
  "TLSA",
])

// The key of the plain description of a record type by its name, in any
// case, such as "IPv6 address" for AAAA, or null for a type with none.
export function recordTypeInfoKey(name: string): string | null {
  const upper = name.toUpperCase()
  return TYPE_INFO.has(upper) ? `queries.path.typeInfo.${upper}` : null
}
