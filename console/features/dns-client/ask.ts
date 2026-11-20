// The form of the DNS client as pure rules: the fields as the user typed them, the body of
// POST /api/dns-client that they give, and the field that a refusal of the server names. The
// design is in docs/07-parity/04-tools.md, under "The form of the DNS client". This file gives
// keys of common.json and no English.
import type { DnsClientQuery, DnsClientTransport } from "../../lib/api/dns-client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { toAsciiName } from "../../lib/dns-name.ts"
import type { Phrase } from "../../lib/phrase.ts"

// "auto" sends no transport: the server then takes UDP for a plain address, and the transport of
// the scheme for every other form.
export type TransportChoice = "auto" | DnsClientTransport

// The transports that the field offers, in this order.
export const TRANSPORT_CHOICES: readonly TransportChoice[] = ["auto", "udp", "tcp", "tls", "https", "h3", "quic"]

// The transports whose scheme the server reads at the start of "Server". Each scheme is the word of
// its transport and `://`, such as `tcp://`. The server reads a scheme in lower case alone, and it
// refuses `udp://` and `TCP://` as schemes that it does not know, so neither locks the field
// (decision 794).
const SCHEME_TRANSPORTS: readonly DnsClientTransport[] = ["tcp", "tls", "https", "quic", "h3"]

// The transport that the scheme at the start of the text of "Server" names, or null where the
// text starts with no such scheme. This reads the scheme alone, never the rest of the text, which
// the server reads and judges (ADR-084). It reads the text as queryOf sends it, after a trim.
export function schemeTransport(server: string): DnsClientTransport | null {
  const text = server.trimStart()
  return SCHEME_TRANSPORTS.find((transport) => text.startsWith(`${transport}://`)) ?? null
}

// The transport that "Transport" shows: the transport of the scheme of "Server" where it has one,
// and else the choice of the user, which the fields keep under the scheme.
export function shownTransport(fields: Pick<AskFields, "server" | "transport">): TransportChoice {
  return schemeTransport(fields.server) ?? fields.transport
}

// The choice of "Transport" after a pick of a known server. The text of an entry names its
// transport. An entry with a scheme locks the field to it, so the choice of the user stays under
// it and comes back when the scheme goes. An entry with no scheme, an address of UDP, sets "From
// the server", so an older choice such as TCP does not change the transport of the entry.
export function transportAfterPick(choice: TransportChoice, picked: string): TransportChoice {
  return schemeTransport(picked) === null ? "auto" : choice
}

export type QueryClass = "IN" | "CH"

export type AskFields = {
  server: string
  transport: TransportChoice
  name: string
  type: string
  class: QueryClass
  recursion: boolean
  dnssec: boolean
  checkingDisabled: boolean
  edns: boolean
  payloadSize: string
  tcpAfterTruncation: boolean
  timeout: string
}

export type AskField = keyof AskFields

// The fields as the page opens. Each switch has the default of the server.
export const NEW_FIELDS: AskFields = {
  server: "",
  transport: "auto",
  name: "",
  type: "",
  class: "IN",
  recursion: true,
  dnssec: false,
  checkingDisabled: false,
  edns: true,
  payloadSize: "",
  tcpAfterTruncation: true,
  timeout: "",
}

// The fields under "Options", which a refusal of one of them opens.
export const OPTION_FIELDS: ReadonlySet<AskField> = new Set([
  "class",
  "recursion",
  "dnssec",
  "checkingDisabled",
  "edns",
  "payloadSize",
  "tcpAfterTruncation",
  "timeout",
])

// The fields in the order of the form on the screen: Name and Server, Transport and Type, then
// the three groups of Options (ADR-086): the switches of the question and "Class", "Send EDNS"
// with the DO bit and the payload size under it, and the switch of TCP with the time of one
// attempt.
export const FORM_ORDER: readonly AskField[] = [
  "name",
  "server",
  "transport",
  "type",
  "recursion",
  "checkingDisabled",
  "class",
  "edns",
  "dnssec",
  "payloadSize",
  "tcpAfterTruncation",
  "timeout",
]

// The field of the first error in the order of the form, which takes the focus, or null.
export function firstError(errors: AskErrors): AskField | null {
  return FORM_ORDER.find((field) => errors[field] !== undefined) ?? null
}

// The options that live in the OPT record, so they are disabled while EDNS is off, and the query
// does not send them then.
const EDNS_FIELDS: ReadonlySet<AskField> = new Set(["dnssec", "payloadSize"])

// The fields that the form shows but that the user cannot change now, because another field sets
// them: "Transport" while "Server" starts with a scheme that the server reads (ADR-084), and the
// DO bit and the payload size while EDNS is off (ADR-086). The body sends none of them. Each lock
// gives one set, the same at each call, so an effect on it runs only when the lock changes.
export function lockedFields(fields: Pick<AskFields, "server" | "edns">): ReadonlySet<AskField> {
  const scheme = schemeTransport(fields.server) !== null
  if (fields.edns) return scheme ? SCHEME_LOCK : NO_LOCK
  return scheme ? SCHEME_AND_EDNS_LOCK : EDNS_LOCK
}

const NO_LOCK: ReadonlySet<AskField> = new Set()
const SCHEME_LOCK: ReadonlySet<AskField> = new Set(["transport"])
const EDNS_LOCK: ReadonlySet<AskField> = new Set(EDNS_FIELDS)
const SCHEME_AND_EDNS_LOCK: ReadonlySet<AskField> = new Set(["transport", ...EDNS_FIELDS])

// The errors that show under the fields: each one but the error of a locked field. Such an error
// comes from an ask before the lock, and the user cannot fix it in a field that is disabled. It
// shows again when the lock goes, until the next ask.
export function shownErrors(errors: AskErrors, fields: Pick<AskFields, "server" | "edns">): AskErrors {
  const locked = lockedFields(fields)
  return Object.fromEntries(Object.entries(errors).filter(([field]) => !locked.has(field as AskField)))
}

// The defaults of the server for the two options of free text, which an empty field takes. The
// placeholders of the two fields show them.
export const PAYLOAD_SIZE_DEFAULT = 1232
export const TIMEOUT_DEFAULT_MS = 3000

const TEXT_DEFAULTS: Partial<Record<AskField, number>> = {
  payloadSize: PAYLOAD_SIZE_DEFAULT,
  timeout: TIMEOUT_DEFAULT_MS,
}

// How many options differ from the defaults, for the words of the button "Options". A switch or
// the class counts where it is not the value of NEW_FIELDS. A field of free text counts where it
// holds a whole number other than the default of the server. So an empty field, the default
// typed, and text that is no whole number do not count. While EDNS is off, the DO bit and the
// payload size do not go, so they do not count, whatever they hold.
export function changedOptions(fields: AskFields): number {
  let count = 0
  for (const field of OPTION_FIELDS) {
    if (!fields.edns && EDNS_FIELDS.has(field)) continue
    const fallback = TEXT_DEFAULTS[field]
    let changed: boolean
    if (fallback === undefined) changed = fields[field] !== NEW_FIELDS[field]
    else {
      const value = wholeNumber(String(fields[field]))
      changed = typeof value === "number" && value !== fallback
    }
    if (changed) count += 1
  }
  return count
}

// Whether the errors name a field under "Options", which then opens, so the user sees the error.
export function opensOptions(errors: AskErrors): boolean {
  return Object.keys(errors).some((field) => OPTION_FIELDS.has(field as AskField))
}

// The error of each field: a phrase of the page, or the words of the server as they came.
export type AskErrors = Partial<Record<AskField, Phrase | string>>

export type AskCheck = { ok: true; query: DnsClientQuery } | { ok: false; errors: AskErrors }

const WHOLE_NUMBER = /^\d+$/

const phrase = (key: string): Phrase => ({ key, values: {} })

// The body of the fields, or the error of each field that the console checks. The server checks
// the rest, and its refusal names the field. An empty text field sends nothing, so the server
// takes its default. RD, CD, EDNS and the switch of TCP after a cut reply always go, with their
// values. The DO bit goes only with EDNS, and so does the payload size, because both live in the
// OPT record.
export function queryOf(fields: AskFields): AskCheck {
  const errors: AskErrors = {}
  const server = fields.server.trim()
  if (server === "") errors.server = phrase("dnsClient.serverMissing")
  const name = nameOf(fields.name)
  if (!name.ok) errors.name = phrase(name.error)
  // The payload size is disabled while EDNS is off, so its text then goes unread.
  const payloadSize = fields.edns ? wholeNumber(fields.payloadSize) : undefined
  if (payloadSize === null) errors.payloadSize = phrase("dnsClient.wholeNumber")
  const timeout = wholeNumber(fields.timeout)
  if (timeout === null) errors.timeout = phrase("dnsClient.wholeNumber")
  if (!name.ok || payloadSize === null || timeout === null || errors.server !== undefined) {
    return { ok: false, errors }
  }
  const query: DnsClientQuery = {
    server,
    name: name.name,
    recursion: fields.recursion,
    checking_disabled: fields.checkingDisabled,
    edns: fields.edns,
    tcp_after_truncation: fields.tcpAfterTruncation,
  }
  // A scheme names the transport, so the choice of the field does not go beside it.
  if (fields.transport !== "auto" && schemeTransport(server) === null) query.transport = fields.transport
  const type = fields.type.trim()
  if (type !== "") query.type = type
  if (fields.class !== "IN") query.class = fields.class
  if (fields.edns) query.dnssec = fields.dnssec
  if (payloadSize !== undefined) query.payload_size = payloadSize
  if (timeout !== undefined) query.timeout_ms = timeout
  return { ok: true, query }
}

// A field of whole numbers: undefined where it is empty, null where it holds other text or a
// number too large to send exactly.
function wholeNumber(text: string): number | undefined | null {
  const typed = text.trim()
  if (typed === "") return undefined
  const value = Number(typed)
  return WHOLE_NUMBER.test(typed) && Number.isSafeInteger(value) ? value : null
}

// A character outside ASCII.
const NOT_ASCII = /[^\p{ASCII}]/u

type NameCheck = { ok: true; name: string } | { ok: false; error: "dnsClient.nameMissing" | "dnsClient.nameInvalid" }

// The name to send. An ASCII name goes trimmed and in the case that the user typed, because the
// server keeps that case in the question and checks the name itself. A name with a character
// outside ASCII goes as its A-label, which only the console can make (toAsciiName).
function nameOf(text: string): NameCheck {
  const typed = text.trim()
  if (typed === "") return { ok: false, error: "dnsClient.nameMissing" }
  if (!NOT_ASCII.test(typed)) return { ok: true, name: typed }
  const name = toAsciiName(typed)
  return name.ok ? name : { ok: false, error: "dnsClient.nameInvalid" }
}

// The field of the form that each `setting` of a refusal names. A test holds the settings to the
// fields of DnsClientQuery in tests/fixtures/openapi.json.
export const SETTING_FIELDS: Readonly<Record<string, AskField>> = {
  server: "server",
  transport: "transport",
  name: "name",
  type: "type",
  class: "class",
  dnssec: "dnssec",
  payload_size: "payloadSize",
  timeout_ms: "timeout",
}

// The refusals of the server that name a field in `setting`.
const FIELD_REFUSALS: ReadonlySet<string> = new Set(["/problems/unusable-query", "/problems/target-refused"])

// The field under which a refusal of the server shows, or null where it shows under the form.
export function fieldOf(problem: Problem): AskField | null {
  if (problem.status !== 422 || !FIELD_REFUSALS.has(problem.type) || problem.setting === undefined) return null
  return SETTING_FIELDS[problem.setting] ?? null
}
