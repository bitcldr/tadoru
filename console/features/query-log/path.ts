// The path of one answer: the device, its group and policy, the decision of
// the server, each server that forwarding or recursion asked, and the answer.
// The rules are in docs/02-monitor/03-query-log.md. A row with no `path`, such
// as an answer from the cache, has no server between the decision and the
// answer. The component calls `t`, so this file gives no English, except the
// names of the IANA registry.
import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Query } from "../../lib/api/queries.ts"
import { formatDuration } from "../../lib/format.ts"
import { type PathLine, type PathStop, type PathValues, typeInfoKey } from "../../lib/path-line.ts"
import { deviceName, HIDDEN_KEY, present, rcodeName, typeName } from "../../lib/query-rows.ts"

// `servers` holds one stop for each exchange of `path`, in the order they
// started, and is empty for a row with no path.
export type AnswerPath = {
  device: PathStop
  group: PathStop
  decision: PathStop
  servers: PathStop[]
  answer: PathStop
}

type Step = NonNullable<Query["path"]>["steps"][number]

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

// The response codes that have a plain description in common.json, under
// `queries.path.rcodeInfo`. The panel shows the description beside the short
// word. The record types are in lib/path-line.ts (typeInfoKey).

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
    servers: (row.path?.steps ?? []).map((each) => serverStop(each, lang)),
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
  // A name of an alias chain can block after an upstream answered, so a
  // blocked row can have a path too.
  if (row.source === "blocked") return stop("queries.path.decision.blocked", {}, [...blockLines(row), ...leftOut(row)])
  const upstream: PathLine[] = present(row.upstream)
    ? [{ key: "queries.path.upstream", values: { upstream: row.upstream } }]
    : []
  const details = [...upstream, ...leftOut(row)]
  if (!DECISIONS.has(row.source)) return stop("queries.path.decision.other", { source: row.source }, details)
  return stop(`queries.path.decision.${row.source}`, {}, details)
}

// The log keeps the first steps of a long path, and counts the rest.
function leftOut(row: Query): PathLine[] {
  const count = row.path?.left_out ?? 0
  return count > 0 ? [{ key: "queries.path.leftOut", values: { count, kept: row.path?.steps.length ?? 0 } }] : []
}

// The words of `answer` of a step that have a text of their own. A response
// code, such as SERVFAIL, is upper case, and gives its code. Any other word,
// such as one that a later server adds, gives itself.
const STEP_ANSWERS = new Set(["answer", "referral", "nodata", "nxdomain", "unusable", "timeout", "failed", "lost"])

// The transports of a step that have words of their own, with a short gloss,
// such as "DoT (DNS over TLS, encrypted)". A transport of a later server gives
// its own word in upper case.
const STEP_PROTOCOLS = new Set(["udp", "tcp", "tls", "https", "quic"])

// Why the server asked, where it was not for the answer to the question.
const STEP_PURPOSES = new Set(["lookup", "chain", "probe"])

// One exchange with one server: the server and the transport, then, in the
// order of the exchange, what the server asked with the description of its
// record type, why it asked where that was not the question itself, the zone
// of the walk, what came back, and how long it took.
function serverStop(each: Step, lang: string): PathStop {
  const lines: PathLine[] = [
    { key: "queries.path.step.question", values: { name: each.name, type: typeName(each.qtype) } },
  ]
  const typeInfo = typeInfoKey(each.qtype)
  if (typeInfo !== null) lines.push({ key: typeInfo, values: {} })
  if (each.for !== "answer") {
    lines.push(
      STEP_PURPOSES.has(each.for)
        ? { key: `queries.path.step.for.${each.for}`, values: {} }
        : { key: "queries.path.step.for.other", values: { purpose: each.for } },
    )
  }
  if (present(each.zone)) lines.push({ key: "queries.path.step.zone", values: { zone: each.zone } })
  lines.push(...replyLines(each.answer))
  lines.push({
    key: "queries.path.step.took",
    values: { count: each.queries, elapsed: formatDuration(each.elapsed_us, lang) },
  })
  return STEP_PROTOCOLS.has(each.protocol)
    ? stop(`queries.path.step.server.${each.protocol}`, { server: each.server }, lines)
    : stop("queries.path.step.server.other", { server: each.server, protocol: each.protocol.toUpperCase() }, lines)
}

function replyLines(answer: string): PathLine[] {
  if (STEP_ANSWERS.has(answer)) return [{ key: `queries.path.step.answer.${answer}`, values: {} }]
  if (answer !== "" && answer === answer.toUpperCase()) {
    const info = RCODE_INFO.has(answer) ? [{ key: `queries.path.rcodeInfo.${answer}`, values: {} }] : []
    return [{ key: "queries.path.step.answer.code", values: { code: answer } }, ...info]
  }
  return [{ key: "queries.path.step.answer.other", values: { answer } }]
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

// The codes of a query whose description has an example of when it comes, in
// common.json under `queries.path.rcodeExample` (decision 241).
const RCODE_EXAMPLES = new Set(["FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"])

// The line under the description of a response code, with an example of when
// it comes, or null. A code of a dynamic update other than NOERROR gets one
// line that says what a dynamic update is, whatever the code. A line that
// says what the answer means in place of the code, such as a block, has no
// example.
export function rcodeExample(row: Query): PathLine | null {
  const name = rcodeName(row.rcode)
  if (row.kind === "update") return name === "NOERROR" ? null : { key: "queries.path.rcodeExample.update", values: {} }
  if (answerMeaning(row)?.key !== `queries.path.rcodeInfo.${name}`) return null
  return RCODE_EXAMPLES.has(name) ? { key: `queries.path.rcodeExample.${name}`, values: {} } : null
}

// `count` is a number, so the text can take its plural form. The first line
// under the answer says what its response code means, and the second gives
// an example of when the code comes.
function answerStop(row: Query, lang: string): PathStop {
  const meaning = answerMeaning(row)
  const example = rcodeExample(row)
  const errors = (row.extended_errors ?? []).map((code): PathLine => {
    const name = extendedErrorName(code)
    return name === null
      ? { key: "queries.path.extendedErrorUnknown", values: { code } }
      : { key: "queries.path.extendedError", values: { code, name } }
  })
  const values = { code: rcodeName(row.rcode), count: row.answers, elapsed: formatDuration(row.elapsed_us, lang) }
  const lines = [meaning, example].filter((line): line is PathLine => line !== null)
  return stop("queries.path.answer", values, [...lines, ...errors])
}
