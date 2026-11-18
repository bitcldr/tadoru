// The answer of the DNS client as the page shows it: the outcome, the stops of the path, the
// header, EDNS and the four sections of the message. The design is in docs/07-parity/04-tools.md,
// under "The result". The component calls `t`, so this file gives keys of common.json and no
// English. The words of an outcome and of a transport are closed for one version of the server,
// so a word of a later server gets its `other` key with the word as it came.
import type {
  DnsClientAttempt,
  DnsClientEdns,
  DnsClientMessage,
  DnsClientRecord,
  DnsClientReply,
} from "../../lib/api/dns-client.ts"
import { formatDuration } from "../../lib/format.ts"
import type { PathLine, PathStop, PathValues } from "../../lib/path-line.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { present, responseCodeInfoKey } from "../../lib/query-rows.ts"
import type { RecordParts } from "../../lib/record-line.ts"
import { visibleText } from "../../lib/visible-text.ts"

// The state color of a dot of the path, or null for the neutral dot.
export type StateColor = "pine" | "crimson" | null

const OUTCOMES = new Set([
  "answered",
  "timeout",
  "unreachable",
  "refused",
  "tls",
  "http",
  "malformed",
  "local",
  "unresolved",
  "too-large",
])
const ATTEMPT_OUTCOMES = new Set(["answered", "timeout", "unreachable", "refused", "tls", "http", "malformed", "local"])
const TRANSPORTS = new Set(["udp", "tcp", "tls", "https", "h3", "quic"])

const phrase = (key: string, values: PathValues = {}): Phrase => ({ key, values })

// The words of a transport, such as "DNS over TLS (DoT)".
export function transportWord(transport: string): Phrase {
  return TRANSPORTS.has(transport)
    ? phrase(`dnsClient.transports.${transport}`)
    : phrase("dnsClient.transports.other", { transport })
}

// The line at the top of the result. `code` is the response code of an answer, which the page
// shows with its plain description. `words` are the words of the server about the query itself.
export type OutcomeLine = {
  title: Phrase
  help: Phrase | null
  words: string | null
  failed: boolean
  code: string | null
}

// The time of the query is the time of its last attempt.
function lastTime(reply: DnsClientReply): number {
  return reply.attempts.at(-1)?.elapsed_us ?? 0
}

export function outcomeOf(reply: DnsClientReply, lang: string): OutcomeLine {
  const words = present(reply.problem) ? visibleText(reply.problem) : null
  if (reply.outcome === "answered") {
    return {
      title: phrase("dnsClient.outcome.answered", { time: formatDuration(lastTime(reply), lang) }),
      help: null,
      words,
      failed: false,
      code: reply.message?.rcode ?? null,
    }
  }
  if (!OUTCOMES.has(reply.outcome)) {
    return {
      title: phrase("dnsClient.outcome.other", { outcome: reply.outcome }),
      help: null,
      words,
      failed: true,
      code: null,
    }
  }
  return {
    title: phrase(`dnsClient.outcome.${reply.outcome}.title`),
    help: phrase(`dnsClient.outcome.${reply.outcome}.help`),
    words,
    failed: true,
    // A reply that is too large still has its header, so its code shows.
    code: reply.message?.rcode ?? null,
  }
}

// One stop of the path: its label, its lines and the color of its dot. The label of an attempt
// names its transport, whose words the page puts in the value `transport` of the label.
export type ResultStop = { label: Phrase; transport: Phrase | null; stop: PathStop; color: StateColor }

function stop(line: PathLine, details: PathLine[] = []): PathStop {
  return { ...line, details }
}

// The stops of the path: the server, each attempt in its order, and the reply. Each text that the
// other server wrote, or that the user wrote in the path, shows its hidden characters as escapes.
export function stopsOf(reply: DnsClientReply, lang: string): ResultStop[] {
  return [
    serverStop(reply, lang),
    ...reply.attempts.map((attempt, index) => attemptStop(attempt, reply.attempts[index + 1], index, lang)),
    replyStop(reply),
  ]
}

function serverStop(reply: DnsClientReply, lang: string): ResultStop {
  const { address, port, host_name: host, resolved, certificate_name: certificate, path } = reply.server
  const asked = present(address)
    ? phrase("dnsClient.target.asked", { address, port })
    : phrase("dnsClient.target.notAsked")
  let main = asked
  const details: PathLine[] = []
  if (present(host)) {
    // Only an unresolved query says that the lookup gave no address. A lookup that ran out of time,
    // or a query that did not start, can hold no address too, and its outcome says why.
    main =
      resolved.length > 0
        ? phrase("dnsClient.target.lookedUp", { name: host, address: listOf(resolved, lang) })
        : reply.outcome === "unresolved"
          ? phrase("dnsClient.target.noAddress", { name: host })
          : phrase("dnsClient.target.host", { name: host })
    details.push(asked)
  }
  if (present(certificate)) details.push(phrase("dnsClient.target.certificate", { name: certificate }))
  if (present(path)) details.push(phrase("dnsClient.target.path", { path: visibleText(path) }))
  // A query that failed with no attempt ended at the server, before any exchange: its lookup gave
  // no address, or none that the rule takes, or the query did not start.
  const color = reply.attempts.length === 0 && reply.outcome !== "answered" ? "crimson" : null
  return { label: phrase("dnsClient.stop.server"), transport: null, stop: stop(main, details), color }
}

function attemptStop(
  attempt: DnsClientAttempt,
  next: DnsClientAttempt | undefined,
  index: number,
  lang: string,
): ResultStop {
  const time = formatDuration(attempt.elapsed_us, lang)
  const main = ATTEMPT_OUTCOMES.has(attempt.outcome)
    ? phrase(`dnsClient.attempt.outcome.${attempt.outcome}`, { time })
    : phrase("dnsClient.attempt.outcome.other", { outcome: attempt.outcome, time })
  const details: PathLine[] = []
  if (attempt.handshake_us !== undefined && attempt.handshake_us !== null) {
    details.push(phrase("dnsClient.attempt.handshake", { time: formatDuration(attempt.handshake_us, lang) }))
  }
  // The exact count of octets, as EDNS gives its sizes: a reply is often under 1 kB.
  if (attempt.size !== undefined && attempt.size !== null) {
    details.push(phrase("dnsClient.attempt.size", { count: attempt.size }))
  }
  if (attempt.status !== undefined && attempt.status !== null) {
    details.push(phrase("dnsClient.attempt.status", { status: attempt.status }))
  }
  if (attempt.content_type !== undefined && attempt.content_type !== null) {
    details.push(phrase("dnsClient.attempt.contentType", { type: visibleText(attempt.content_type) }))
  }
  if (attempt.age !== undefined && attempt.age !== null) {
    details.push(phrase("dnsClient.attempt.age", { count: attempt.age }))
  }
  if (attempt.dropped_datagrams !== undefined && attempt.dropped_datagrams !== null && attempt.dropped_datagrams > 0) {
    details.push(phrase("dnsClient.attempt.dropped", { count: attempt.dropped_datagrams }))
  }
  if (attempt.transport === "udp" && next?.transport === "tcp") details.push(phrase("dnsClient.attempt.cutShort"))
  if (attempt.problem !== undefined && attempt.problem !== null) {
    details.push(phrase("dnsClient.serverWords", { words: visibleText(attempt.problem) }))
  }
  return {
    label: phrase("dnsClient.stop.attempt", { place: index + 1 }),
    transport: transportWord(attempt.transport),
    stop: stop(main, details),
    color: attempt.outcome === "answered" ? null : "crimson",
  }
}

// The addresses of a lookup as one list in the words of the language, such as "a, b, and c".
function listOf(addresses: readonly string[], lang: string): string {
  return new Intl.ListFormat(lang, { type: "conjunction" }).format(addresses)
}

function replyStop(reply: DnsClientReply): ResultStop {
  const code = reply.message?.rcode
  const info = code === undefined ? null : responseCodeInfoKey(code)
  const main = code === undefined ? phrase("dnsClient.reply.none") : phrase("dnsClient.reply.code", { code })
  return {
    label: phrase("dnsClient.stop.reply"),
    transport: null,
    stop: stop(main, info === null ? [] : [phrase(info)]),
    color: reply.outcome === "answered" ? "pine" : "crimson",
  }
}

// The flags of the header, in the order of RFC 1035 and RFC 4035.
const FLAGS = ["qr", "aa", "tc", "rd", "ra", "ad", "cd"] as const

// The opcodes that have a description. An opcode with no name comes as `OPCODE7`, with none.
const OPCODES = new Set(["QUERY", "IQUERY", "STATUS", "NOTIFY", "UPDATE"])

// The facts of the header. `opcodeInfo` and `rcodeInfo` are the keys of the descriptions of the
// codes, or null. `flags` holds each flag that is set, in capitals, with the key of its
// description. `counts` gives the four counts of the header with their labels.
export type HeaderFacts = {
  id: number
  opcode: string
  opcodeInfo: string | null
  rcode: string
  rcodeInfo: string | null
  flags: { code: string; info: string }[]
  counts: { label: Phrase; count: number }[]
}

export function headerFacts(message: DnsClientMessage): HeaderFacts {
  const { counts } = message
  return {
    id: message.id,
    opcode: message.opcode,
    opcodeInfo: OPCODES.has(message.opcode) ? `dnsClient.opcodes.${message.opcode}` : null,
    rcode: message.rcode,
    rcodeInfo: responseCodeInfoKey(message.rcode),
    flags: FLAGS.filter((flag) => message.flags[flag]).map((flag) => ({
      code: flag.toUpperCase(),
      info: `dnsClient.flags.${flag}`,
    })),
    counts: [
      { label: phrase("dnsClient.sections.question"), count: counts.question },
      { label: phrase("dnsClient.sections.answer"), count: counts.answer },
      { label: phrase("dnsClient.sections.authority"), count: counts.authority },
      { label: phrase("dnsClient.sections.additional"), count: counts.additional },
    ],
  }
}

// The facts of the OPT record, or null where the reply has none. Each extended error has its line
// and the text of the server, with its hidden characters as escapes, where it has one. The page
// puts the text alone in <bdi>, after its label.
export type EdnsFacts = {
  version: number
  payloadSize: number
  dnssecOk: Phrase
  errors: { line: Phrase; text: string | null }[]
  options: Phrase[]
}

// The options that have a name, by their code: Client Subnet (RFC 7871), Cookie (RFC 7873) and
// Padding (RFC 7830). Every other option gives its code and its length.
const OPTION_NAMES: Readonly<Record<number, string>> = {
  8: "dnsClient.edns.clientSubnet",
  10: "dnsClient.edns.cookie",
  12: "dnsClient.edns.padding",
}

export function ednsFacts(edns: DnsClientEdns | undefined | null): EdnsFacts | null {
  if (edns === undefined || edns === null) return null
  return {
    version: edns.version,
    payloadSize: edns.payload_size,
    dnssecOk: phrase(edns.dnssec_ok ? "dnsClient.edns.set" : "dnsClient.edns.notSet"),
    errors: edns.extended_errors.map((error) => ({
      line:
        error.name === undefined || error.name === null || error.name === ""
          ? phrase("dnsClient.edns.errorUnknown", { code: error.code })
          : phrase("dnsClient.edns.error", { code: error.code, name: error.name }),
      text: error.text === "" ? null : visibleText(error.text),
    })),
    options: edns.options.map((option) =>
      phrase(OPTION_NAMES[option.code] ?? "dnsClient.edns.option", { code: option.code, count: option.length }),
    ),
  }
}

// What "EDNS" shows: the facts of the OPT record, or one line. A reply with no OPT record says so.
// A reply that is too large holds no OPT record in its answer, whatever the server sent, so it says
// that instead.
export type EdnsShown = { kind: "facts"; facts: EdnsFacts } | { kind: "line"; line: Phrase }

export function ednsShown(reply: DnsClientReply, message: DnsClientMessage): EdnsShown {
  if (reply.outcome === "too-large") return { kind: "line", line: phrase("dnsClient.edns.tooLarge") }
  const facts = ednsFacts(message.edns)
  return facts === null ? { kind: "line", line: phrase("dnsClient.edns.none") } : { kind: "facts", facts }
}

// One line of a section: the parts that LabeledRecord labels, and the TTL of the wire where its
// top bit was set.
export type SectionRow = { parts: RecordParts; wireTtl: number | null }

// `note` is a gray line under the heading, or null.
export type Section = { title: Phrase; rows: SectionRow[]; note: Phrase | null }

// The four sections in their order, or none for a reply that is too large: its message holds the
// header and the counts alone.
export type Sections = { tooLarge: boolean; sections: Section[] }

// A class other than IN goes before the type, as splitRecord gives it.
function classed(recordClass: string, type: string): string {
  return recordClass.toUpperCase() === "IN" ? type : `${recordClass} ${type}`
}

// The parts of a record that LabeledRecord labels.
export function recordParts(record: DnsClientRecord): RecordParts {
  return { owner: record.owner, ttl: String(record.ttl), type: classed(record.class, record.type), data: record.data }
}

// The count of Additional in the header holds the OPT record, which shows under EDNS and not in the
// section, so the two numbers differ by one.
function optCounted(message: DnsClientMessage): boolean {
  return (
    message.edns !== undefined && message.edns !== null && message.counts.additional === message.additional.length + 1
  )
}

export function sectionsOf(reply: DnsClientReply): Sections {
  const { message } = reply
  if (reply.outcome === "too-large" || message === undefined || message === null) {
    return { tooLarge: reply.outcome === "too-large", sections: [] }
  }
  const records = (list: DnsClientMessage["answer"]): SectionRow[] =>
    list.map((record) => ({ parts: recordParts(record), wireTtl: record.wire_ttl ?? null }))
  return {
    tooLarge: false,
    sections: [
      {
        title: phrase("dnsClient.sections.question"),
        rows: message.question.map((question) => ({
          parts: { owner: question.name, ttl: "", type: classed(question.class, question.type), data: "" },
          wireTtl: null,
        })),
        note: null,
      },
      { title: phrase("dnsClient.sections.answer"), rows: records(message.answer), note: null },
      { title: phrase("dnsClient.sections.authority"), rows: records(message.authority), note: null },
      {
        title: phrase("dnsClient.sections.additional"),
        rows: records(message.additional),
        note: optCounted(message) ? phrase("dnsClient.sections.optCounted") : null,
      },
    ],
  }
}
