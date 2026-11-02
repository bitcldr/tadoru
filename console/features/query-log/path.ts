// The path of one answer: the device, its group and policy, the decision of
// the server, and the answer. The rules are in docs/02-monitor/
// 03-query-log.md. The log does not record the servers that recursion asked,
// so a recursed row ends at "resolved". The component calls `t`, so this file
// gives no English, except the names of the IANA registry.
import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Query } from "../../lib/api/queries.ts"
import { formatDuration } from "../../lib/format.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { deviceName, HIDDEN_KEY, present, rcodeName, typeName } from "../../lib/query-rows.ts"

export type PathValues = Phrase["values"]

// One line under a stop, such as the rule that blocked a name.
export type PathLine = Phrase

// One stop of the path. `details` holds the lines under it, in the order of
// the screen. A part that the log does not hold gives no line.
export type PathStop = PathLine & { details: PathLine[] }

export type AnswerPath = { device: PathStop; group: PathStop; decision: PathStop; answer: PathStop }

const POLICIES = new Set(["applied", "bypassed", "disabled", "group-off"])

const ORIGINS = new Set(["source", "baseline", "group", "regex", "canary", "private-relay"])

// The sources that the server writes, other than `blocked`. Each one is the
// last part of the key of its decision.
const DECISIONS = new Set(["cache", "stale", "forwarded", "recursed", "local", "synthesized"])

// The INFO-CODEs of the IANA registry of Extended DNS Errors (RFC 8914). The
// names are the same in every language, as the names of record types are.
const EXTENDED_ERRORS: readonly string[] = [
  "Other Error",
  "Unsupported DNSKEY Algorithm",
  "Unsupported DS Digest Type",
  "Stale Answer",
  "Forged Answer",
  "DNSSEC Indeterminate",
  "DNSSEC Bogus",
  "Signature Expired",
  "Signature Not Yet Valid",
  "DNSKEY Missing",
  "RRSIGs Missing",
  "No Zone Key Bit Set",
  "NSEC Missing",
  "Cached Error",
  "Not Ready",
  "Blocked",
  "Censored",
  "Filtered",
  "Prohibited",
  "Stale NXDOMAIN Answer",
  "Not Authoritative",
  "Not Supported",
  "No Reachable Authority",
  "Network Error",
  "Invalid Data",
  "Signature Expired before Valid",
  "Too Early",
  "Unsupported NSEC3 Iterations Value",
  "Unable to conform to policy",
  "Synthesized",
  "Invalid Query Type",
  "Rate Limited",
  "Over Quota",
  "Negative Trust Anchor",
  "New Delegation Only",
  "Blocked by Upstream DNS Server",
]

// The name of an Extended DNS Error, or null for a code that the registry did
// not have when this console was built.
export function extendedErrorName(code: number): string | null {
  return EXTENDED_ERRORS[code] ?? null
}

// The record types and the response codes that have a plain description in
// common.json, under `queries.path.typeInfo` and `queries.path.rcodeInfo`.
// The panel shows the description beside the short word.
const TYPE_INFO = new Set([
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
])

const RCODE_INFO = new Set([
  "NOERROR",
  "FORMERR",
  "SERVFAIL",
  "NXDOMAIN",
  "NOTIMP",
  "REFUSED",
  "YXDOMAIN",
  "YXRRSET",
  "NXRRSET",
  "NOTAUTH",
  "NOTZONE",
])

// The key of the plain description of a record type, such as "IPv6
// address" for AAAA, or null for a type with no description.
export function typeInfoKey(qtype: number): string | null {
  const name = typeName(qtype)
  return TYPE_INFO.has(name) ? `queries.path.typeInfo.${name}` : null
}

// The key of the plain description of a response code, such as "The name
// does not exist" for NXDOMAIN, or null for a code with no description.
export function rcodeInfoKey(rcode: number): string | null {
  const name = rcodeName(rcode)
  return RCODE_INFO.has(name) ? `queries.path.rcodeInfo.${name}` : null
}

// `devices` is the answer of GET /api/clients, or null if the read failed.
// `lang` is the language of the console, for the time taken.
export function pathOf(row: Query, devices: DevicePolicy | null, lang: string): AnswerPath {
  return {
    device: deviceStop(row),
    group: groupStop(row, devices),
    decision: decisionStop(row),
    answer: answerStop(row, lang),
  }
}

function stop(key: string, values: PathValues = {}, details: PathLine[] = []): PathStop {
  return { key, values, details }
}

function deviceStop(row: Query): PathStop {
  const details = present(row.via) ? [{ key: "queries.path.via", values: { via: row.via } }] : []
  const name = deviceName(row)
  const address = present(row.client) ? row.client : null
  if (name !== null && address !== null) {
    return stop("queries.path.device.named", { device: name, address }, details)
  }
  if (name !== null) return stop("queries.path.device.name", { device: name }, details)
  if (address !== null) return stop("queries.path.device.address", { address }, details)
  return stop(HIDDEN_KEY, {}, details)
}

// The group comes from `block_group`. Without it, the group comes from the
// device name in GET /api/clients.
function groupOf(row: Query, devices: DevicePolicy | null): string | null {
  if (present(row.block_group)) return row.block_group
  if (devices === null || !present(row.client_name)) return null
  return devices.clients.find((each) => each.name === row.client_name)?.group ?? null
}

function groupStop(row: Query, devices: DevicePolicy | null): PathStop {
  const group = groupOf(row, devices)
  // The policy means nothing for a dynamic update.
  if (row.kind === "update") {
    return group === null ? stop("queries.path.groupUnknown.update") : stop("queries.path.group.update", { group })
  }
  const known = POLICIES.has(row.policy)
  const policy = known ? row.policy : "other"
  const extra: PathValues = known ? {} : { policy: row.policy }
  if (group === null) return stop(`queries.path.groupUnknown.${policy}`, extra)
  return stop(`queries.path.group.${policy}`, { group, ...extra })
}

function decisionStop(row: Query): PathStop {
  if (row.kind === "update") return stop("queries.path.decision.update")
  if (row.source === "blocked") return stop("queries.path.decision.blocked", {}, blockLines(row))
  const details = present(row.upstream) ? [{ key: "queries.path.upstream", values: { upstream: row.upstream } }] : []
  if (!DECISIONS.has(row.source)) return stop("queries.path.decision.other", { source: row.source }, details)
  return stop(`queries.path.decision.${row.source}`, {}, details)
}

// The origin, the rule, the list, the name that matched, and the alias chain.
function blockLines(row: Query): PathLine[] {
  const lines: PathLine[] = []
  const origin = row.block_origin
  if (present(origin)) {
    lines.push(
      ORIGINS.has(origin)
        ? { key: `queries.path.origin.${origin}`, values: {} }
        : { key: "queries.path.origin.other", values: { origin } },
    )
  }
  if (present(row.block_rule)) lines.push({ key: "queries.path.rule", values: { rule: row.block_rule } })
  if (present(row.block_list)) lines.push({ key: "queries.path.list", values: { list: row.block_list } })
  if (present(row.block_name)) lines.push({ key: "queries.path.blockName", values: { name: row.block_name } })
  if (row.chain && row.chain.length > 0) {
    lines.push({ key: "queries.path.chain", values: { chain: row.chain.join(" → ") } })
  }
  return lines
}

// The extended errors that an upstream filter adds to a name it refuses:
// Blocked, Censored and Filtered (RFC 8914).
const FILTER_ERRORS = new Set([15, 16, 17])

// The sources whose answer came from DNS itself: the cache, an upstream
// server, a recursion, or a local zone.
const DNS_SOURCES = new Set(["cache", "stale", "forwarded", "recursed", "local"])

const NOERROR = 0
const NXDOMAIN = 3
const YXDOMAIN = 6

// What the response code of a row means, or null where the console cannot
// say it truly. A blocked row comes first: its NXDOMAIN or its empty answer
// is the block, not a fact about the name. A row with an extended error of a
// filter got its code from an upstream filter. A query that ends in YXDOMAIN
// met an alias rewrite (DNAME) that made a name too long. An update keeps
// the meaning of RFC 2136.
export function answerMeaning(row: Query): PathLine | null {
  const query = row.kind !== "update"
  if (query && row.source === "blocked") {
    return row.rcode === NXDOMAIN ? { key: "queries.path.meaning.blocked", values: {} } : null
  }
  if (query && (row.extended_errors ?? []).some((code) => FILTER_ERRORS.has(code))) {
    return { key: "queries.path.meaning.filtered", values: {} }
  }
  if (query && row.rcode === NOERROR && row.answers === 0) {
    // Only an answer of DNS itself shows that the name exists. An empty
    // answer that this server made, such as a synthesized one, does not.
    return DNS_SOURCES.has(row.source) ? { key: "queries.path.meaning.noRecords", values: {} } : null
  }
  if (query && row.rcode === YXDOMAIN) return { key: "queries.path.meaning.nameTooLong", values: {} }
  const info = rcodeInfoKey(row.rcode)
  return info === null ? null : { key: info, values: {} }
}

// `count` is a number, so the text can take its plural form. The first line
// under the answer says what its response code means.
function answerStop(row: Query, lang: string): PathStop {
  const meaning = answerMeaning(row)
  const errors = (row.extended_errors ?? []).map((code): PathLine => {
    const name = extendedErrorName(code)
    return name === null
      ? { key: "queries.path.extendedErrorUnknown", values: { code } }
      : { key: "queries.path.extendedError", values: { code, name } }
  })
  const values = { code: rcodeName(row.rcode), count: row.answers, elapsed: formatDuration(row.elapsed_us, lang) }
  return stop("queries.path.answer", values, meaning === null ? errors : [meaning, ...errors])
}

// The values that hold a name, an address or a word of the server. The panel
// shows them in the mono face, as the table shows names and addresses.
const MONO_VALUES = new Set([
  "device",
  "address",
  "via",
  "group",
  "policy",
  "source",
  "upstream",
  "origin",
  "rule",
  "list",
  "name",
  "chain",
])

// A character that no name, address or text holds. It closes each side of a
// marked value.
const MARK = "\u0000"

// One part of a line of the path: plain text, or a value in the mono face.
export type TextPart = { text: string; mono: boolean }

// The lines whose values are words, not names. The name of an extended DNS
// error comes from the IANA registry.
const PLAIN_LINES = new Set(["queries.path.extendedError"])

// Gives the values of a line with each mono value as its own name between two
// marks. The component gives these values to `t`, and then `splitMarks` finds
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
