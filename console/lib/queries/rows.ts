// The words of one row of the query log: its result, its record type, its
// response code and its device. The rules are in docs/02-monitor/
// 03-query-log.md. The component calls `t`, so this file gives no English.
import type { Query } from "../api/queries.ts"

// A color of the design system, or none.
export type ResultColor = "crimson" | "ochre" | "pine" | null

export type RowResult = { key: string; values: Record<string, string>; color: ResultColor }

// The key of the text that stands in for a value that a privacy setting
// cleared.
export const HIDDEN_KEY = "queries.hidden"

const SERVFAIL = 2
const REFUSED = 5

// The first rule that matches wins. An NXDOMAIN is an answer, not a failure.
export function resultOf(row: Query): RowResult {
  if (row.kind === "update") return word("update", null)
  if (row.source === "blocked") return word("blocked", "crimson")
  if (row.rcode === SERVFAIL || row.rcode === REFUSED) {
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

// The response codes of RFC 1035 and RFC 2136.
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
}

// An unknown number gives the form of RFC 3597, such as TYPE65280.
export function typeName(qtype: number): string {
  return TYPES[qtype] ?? `TYPE${qtype}`
}

export function rcodeName(rcode: number): string {
  return RCODES[rcode] ?? `RCODE${rcode}`
}

// The device column shows the name of the device, and its address on hover. A
// device with no name of its own shows its address. The server names such a
// device `default`.
export type DeviceLabel =
  | { kind: "device"; text: string; address: string | null }
  | { kind: "hidden"; key: string; values: Record<string, string> }

export function deviceLabel(row: Query): DeviceLabel {
  const name = row.client_name && row.client_name !== "default" ? row.client_name : null
  const address = row.client ?? null
  if (name !== null) return { kind: "device", text: name, address }
  if (address !== null) return { kind: "device", text: address, address: null }
  return { kind: "hidden", key: HIDDEN_KEY, values: {} }
}
