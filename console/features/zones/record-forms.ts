// The fields of the data of each record type in the dialog of "Add record"
// and "Edit". A form builds the data of the line that the dialog sends, in
// the form that the server writes back, and reads that data back into its
// fields. The design is in docs/06-serve/03-record-fields.md.
import type { Phrase } from "../../lib/phrase.ts"
import { isPem, type Made } from "./certificate.ts"
import { type DataWord, dataWords, MAX_STRING_BYTES, quoted, splitString, stringBytes } from "./record-text.ts"
import { absoluteName, type RecordFields } from "./records-draft.ts"
import { paramErrors, paramsData, paramsOf, type SvcParam } from "./svc-params.ts"
import { base64Error, ipv6, serverIpv6, strictIpv4 } from "./value-checks.ts"
import { relativeOwner } from "../../lib/record-line.ts"

// The fields of one record type, as the user typed them.
export type RecordForm =
  | { type: "A" | "AAAA"; address: string }
  | { type: "CNAME" | "DNAME" | "PTR" | "NS"; target: string }
  | { type: "MX"; preference: string; exchange: string }
  | TxtForm
  | { type: "HINFO"; hardware: string; system: string }
  | { type: "RP"; mailbox: string; textName: string }
  | { type: "SRV"; priority: string; weight: string; port: string; target: string }
  | {
      type: "NAPTR"
      order: string
      preference: string
      flags: string
      service: string
      regexp: string
      replacement: string
    }
  | { type: "CAA"; critical: boolean; tag: CaaTag; tagName: string; value: string }
  | { type: "URI"; priority: string; weight: string; uri: string }
  | { type: "DS"; keyTag: string; algorithm: string; digestType: string; digest: string }
  | { type: "SSHFP"; algorithm: string; fingerprintType: string; fingerprint: string }
  | TlsaForm
  | AplForm
  | { type: "DHCID"; identity: string }
  | SvcbForm

// SVCB and HTTPS: a priority, where 0 is an alias, a target, and the rows of
// Parameters.
export type SvcbForm = { type: "SVCB" | "HTTPS"; priority: string; target: string; params: SvcParam[] }

// The numbers that a choice box offers, each with the name of its registry and,
// for a hash, the bytes that it makes. An empty value is "Pick one".
export type Choice = { value: string; name: string; bytes?: number }

// The DNSSEC algorithms of a DS record (RFC 8624 and the IANA registry).
export const DS_ALGORITHMS: Choice[] = [
  [1, "RSAMD5"],
  [3, "DSA"],
  [5, "RSASHA1"],
  [6, "DSA-NSEC3-SHA1"],
  [7, "RSASHA1-NSEC3-SHA1"],
  [8, "RSASHA256"],
  [10, "RSASHA512"],
  [12, "ECC-GOST"],
  [13, "ECDSAP256SHA256"],
  [14, "ECDSAP384SHA384"],
  [15, "ED25519"],
  [16, "ED448"],
  [17, "SM2SM3"],
  [23, "ECC-GOST12"],
].map(([value, name]) => ({ value: String(value), name: String(name) }))

// The digest types of DS, with the length that the zone holds each digest
// to (digest_len of the server).
export const DIGEST_TYPES: Choice[] = [
  { value: "1", name: "SHA-1", bytes: 20 },
  { value: "2", name: "SHA-256", bytes: 32 },
  { value: "3", name: "GOST R 34.11-94", bytes: 32 },
  { value: "4", name: "SHA-384", bytes: 48 },
  { value: "5", name: "GOST R 34.11-2012", bytes: 32 },
  { value: "6", name: "SM3", bytes: 32 },
]

// The key algorithms of SSHFP (RFC 4255, 6594, 7479 and 8709).
export const SSHFP_ALGORITHMS: Choice[] = [
  { value: "1", name: "RSA" },
  { value: "2", name: "DSA" },
  { value: "3", name: "ECDSA" },
  { value: "4", name: "Ed25519" },
  { value: "6", name: "Ed448" },
]

// The fingerprint types of SSHFP, with the length that the zone holds each
// fingerprint to (rule_broken of the server).
export const FINGERPRINT_TYPES: Choice[] = [
  { value: "1", name: "SHA-1", bytes: 20 },
  { value: "2", name: "SHA-256", bytes: 32 },
]

// The certificate usages of TLSA, the selectors and the matching types, by
// their names of RFC 7218. A matching type of a hash has the length that the
// zone holds the data to (rule_broken of the server). Full holds the data
// itself, of any length but none.
export const TLSA_USAGES: Choice[] = [
  { value: "0", name: "PKIX-TA" },
  { value: "1", name: "PKIX-EE" },
  { value: "2", name: "DANE-TA" },
  { value: "3", name: "DANE-EE" },
]

export const TLSA_SELECTORS: Choice[] = [
  { value: "0", name: "Cert" },
  { value: "1", name: "SPKI" },
]

export const TLSA_MATCHING: Choice[] = [
  { value: "0", name: "Full" },
  { value: "1", name: "SHA2-256", bytes: 32 },
  { value: "2", name: "SHA2-512", bytes: 64 },
]

// The tags that the choice box of CAA offers. "other" is "Another tag", which
// takes its name from Tag name.
export const CAA_TAGS = ["issue", "issuewild", "iodef", "issuemail", "other"] as const

export type CaaTag = (typeof CAA_TAGS)[number]

// The flag of a critical CAA property (RFC 8659 section 4.1).
const CAA_CRITICAL = 128

// Certificate data holds hex, or PEM text. `made` is the data that the
// console makes from PEM text, and null for hex.
export type TlsaForm = {
  type: "TLSA"
  usage: string
  selector: string
  matching: string
  association: string
  made: Made | null
}

// The strings of a TXT record, one for each row, in the order of the rows.
export type TxtForm = { type: "TXT"; strings: string[] }

// The networks of an APL record, one for each row, in the order of the rows.
// A network left out is written with a "!".
export type AplForm = { type: "APL"; networks: AplNetwork[] }

export type AplNetwork = { network: string; leaveOut: boolean }

// The error of each field, by the name of the field.
export type FormErrors = Partial<Record<string, Phrase>>

// Where the data of the dialog comes from: the fields of the type, or the
// Data field of text. `note` is the line under the switch: the fields cannot
// hold the text, or an edit opened as text.
export type Entry = {
  entry: { kind: "fields"; form: RecordForm } | { kind: "text" }
  note: "cannotHold" | "openedAsText" | null
}

// What the record form holds at one moment: the name, the type, the TTL and
// the text of Data, and the fields of the type or the text.
export type FormState = { fields: RecordFields; entry: Entry["entry"] }

// True when the form holds something other than what it opened with, so a
// close asks first (ADR-049). A button counts as a field: "Add a string",
// "Split into strings", a removed row, or the switch to the text. A change
// that the user takes back is no change.
export function formEdited(opened: FormState, now: FormState): boolean {
  return !sameValue(opened, now)
}

// The same plain data: strings, numbers, booleans, null, arrays and objects.
function sameValue(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  const left = Object.entries(a).filter(([, value]) => value !== undefined)
  const right = new Map(Object.entries(b).filter(([, value]) => value !== undefined))
  return left.length === right.size && left.every(([key, value]) => right.has(key) && sameValue(value, right.get(key)))
}

// The types with fields. A type without fields takes its data as text.
const FORM_TYPES = [
  "A",
  "AAAA",
  "CNAME",
  "DNAME",
  "PTR",
  "NS",
  "MX",
  "TXT",
  "HINFO",
  "RP",
  "SRV",
  "NAPTR",
  "CAA",
  "URI",
  "DS",
  "SSHFP",
  "APL",
  "DHCID",
  "TLSA",
  "SVCB",
  "HTTPS",
] as const

type FormType = (typeof FORM_TYPES)[number]

const MAX_U16 = 65535

export function hasForm(type: string): type is FormType {
  return (FORM_TYPES as readonly string[]).includes(type)
}

// The form of a new record of the type, or null for a type without fields.
export function emptyForm(type: string): RecordForm | null {
  if (!hasForm(type)) return null
  switch (type) {
    case "A":
    case "AAAA":
      return { type, address: "" }
    case "MX":
      return { type, preference: "10", exchange: "" }
    case "TXT":
      return { type, strings: [""] }
    case "HINFO":
      return { type, hardware: "", system: "" }
    case "RP":
      return { type, mailbox: "", textName: "" }
    case "SRV":
      return { type, priority: "0", weight: "0", port: "", target: "" }
    case "NAPTR":
      return { type, order: "100", preference: "10", flags: "", service: "", regexp: "", replacement: "" }
    case "CAA":
      return { type, critical: false, tag: "issue", tagName: "", value: "" }
    case "URI":
      return { type, priority: "10", weight: "1", uri: "" }
    case "DS":
      return { type, keyTag: "", algorithm: "", digestType: "2", digest: "" }
    case "SSHFP":
      return { type, algorithm: "", fingerprintType: "2", fingerprint: "" }
    case "TLSA":
      return { type, usage: "3", selector: "1", matching: "1", association: "", made: null }
    case "APL":
      return { type, networks: [{ network: "", leaveOut: false }] }
    case "DHCID":
      return { type, identity: "" }
    case "SVCB":
    case "HTTPS":
      return { type, priority: "1", target: "", params: [] }
    default:
      return { type, target: "" }
  }
}

// The data of the line. A name with no final dot goes under the zone, and an
// empty field adds nothing, so a form with errors still gives text. Each
// string is written in quotes, as the server writes it.
export function formData(form: RecordForm, apex: string): string {
  switch (form.type) {
    case "A":
      return form.address.trim()
    case "AAAA": {
      // The server writes the address in its own form, so the line equals
      // the line that it keeps.
      const address = form.address.trim()
      return serverIpv6(address) ?? address
    }
    case "MX":
      return leading([form.preference.trim(), dataName(form.exchange, apex)])
    case "TXT":
      return form.strings.map(quoted).join(" ")
    case "HINFO":
      return `${quoted(form.hardware)} ${quoted(form.system)}`
    case "RP":
      return `${mailboxName(form.mailbox, apex)} ${dataName(form.textName, apex) || "."}`
    case "SRV":
      return leading([form.priority.trim(), form.weight.trim(), form.port.trim(), dataName(form.target, apex)])
    case "NAPTR": {
      const strings = [form.flags, form.service, form.regexp].map(quoted)
      return leading([form.order.trim(), form.preference.trim(), ...strings, dataName(form.replacement, apex) || "."])
    }
    case "CAA": {
      const tag = form.tag === "other" ? form.tagName.trim().toLowerCase() : form.tag
      return leading([String(form.critical ? CAA_CRITICAL : 0), tag, quoted(form.value)])
    }
    case "URI":
      return leading([form.priority.trim(), form.weight.trim(), quoted(form.uri)])
    case "DS":
      return leading([form.keyTag.trim(), form.algorithm, form.digestType, hexData(form.digest)])
    case "SSHFP":
      return leading([form.algorithm, form.fingerprintType, hexData(form.fingerprint)])
    case "TLSA":
      return leading([form.usage, form.selector, form.matching, hexData(associationHex(form))])
    case "APL":
      return leading(form.networks.map(aplItem))
    case "DHCID":
      return form.identity.replace(/[ \t\r\n]/g, "")
    case "SVCB":
    case "HTTPS":
      return leading([form.priority.trim(), dataName(form.target, apex), ...paramsData(form.params)])
    default:
      return dataName(form.target, apex)
  }
}

// The fields of the data of a line, or null where the fields cannot hold the
// data exactly: the generic form of RFC 3597, a word too many or too few, a
// name with no final dot, which the text reads in another way, or a string
// that a text box cannot show.
export function formOf(type: string, data: string, apex: string): RecordForm | null {
  if (!hasForm(type)) return null
  const words = dataWords(data, type === "SVCB" || type === "HTTPS")
  if (words === null) return null
  if (type === "TXT" || type === "HINFO") {
    const strings = stringsOf(words)
    if (strings === null) return null
    if (type === "TXT") return strings.length === 0 ? null : { type, strings }
    const [hardware, system] = strings
    return strings.length === 2 && hardware !== undefined && system !== undefined ? { type, hardware, system } : null
  }
  if (type === "NAPTR" || type === "CAA" || type === "URI") return mixedFormOf(type, words, apex)
  if (words.some((word) => word.quoted)) return null
  const raw = words.map((word) => word.raw)
  switch (type) {
    case "DS": {
      const [keyTag, algorithm, digestType, ...hex] = raw
      const [picked, kind, digest] = [
        choiceOf(algorithm, DS_ALGORITHMS),
        choiceOf(digestType, DIGEST_TYPES),
        hexOf(hex),
      ]
      if (keyTag === undefined || numberError(keyTag, MAX_U16) !== null) return null
      if (picked === null || kind === null || digest === null) return null
      return { type, keyTag, algorithm: picked, digestType: kind, digest }
    }
    case "SSHFP": {
      const [algorithm, fingerprintType, ...hex] = raw
      const [picked, kind] = [choiceOf(algorithm, SSHFP_ALGORITHMS), choiceOf(fingerprintType, FINGERPRINT_TYPES)]
      const fingerprint = hexOf(hex)
      if (picked === null || kind === null || fingerprint === null) return null
      return { type, algorithm: picked, fingerprintType: kind, fingerprint }
    }
    case "TLSA": {
      // A number written as a name, such as DANE-EE, opens as text, because
      // the server writes the number.
      const [first, second, third, ...hex] = raw
      const usage = choiceOf(first, TLSA_USAGES)
      const selector = choiceOf(second, TLSA_SELECTORS)
      const matching = choiceOf(third, TLSA_MATCHING)
      const association = hexOf(hex)
      if (usage === null || selector === null || matching === null || association === null) return null
      return { type, usage, selector, matching, association, made: null }
    }
    case "APL": {
      // A record with no networks opens as text, because each row needs a
      // network.
      const networks = raw.map(aplNetworkOf)
      if (networks.length === 0 || networks.some((network) => network === null)) return null
      return { type, networks: networks.filter((network) => network !== null) }
    }
    case "DHCID": {
      // The server joins the words of the base64 before it reads them.
      const identity = raw.join("")
      return raw.length > 0 && raw.every((word) => /^[A-Za-z0-9+/=]+$/.test(word)) && base64Error(identity) === null
        ? { type, identity }
        : null
    }
    case "A":
    case "AAAA": {
      const [address] = raw
      const reads = type === "A" ? strictIpv4 : ipv6
      return raw.length === 1 && address !== undefined && reads(address) !== null ? { type, address } : null
    }
    case "MX": {
      const [preference, exchange] = raw
      if (raw.length !== 2 || preference === undefined || exchange === undefined) return null
      if (numberError(preference, MAX_U16) !== null) return null
      const relative = relativeName(exchange, apex)
      return relative === null ? null : { type, preference, exchange: relative }
    }
    case "SRV": {
      const [priority, weight, port, target] = raw
      if (raw.length !== 4 || priority === undefined || weight === undefined || port === undefined) return null
      if ([priority, weight, port].some((number) => numberError(number, MAX_U16) !== null)) return null
      const relative = relativeName(target ?? "", apex)
      return relative === null ? null : { type, priority, weight, port, target: relative }
    }
    case "SVCB":
    case "HTTPS": {
      const [priority, target] = raw
      const params = paramsOf(words.slice(2))
      if (priority === undefined || numberError(priority, MAX_U16) !== null || params === null) return null
      const relative = relativeName(target ?? "", apex)
      return relative === null ? null : { type, priority, target: relative, params }
    }
    case "RP": {
      const [mailbox, textName] = raw
      if (raw.length !== 2 || mailbox === undefined || textName === undefined) return null
      const address = mailboxOf(mailbox, apex)
      const text = textName === "." ? "" : relativeName(textName, apex)
      return address === null || text === null ? null : { type, mailbox: address, textName: text }
    }
    default: {
      const [target] = raw
      if (raw.length !== 1 || target === undefined) return null
      const relative = relativeName(target, apex)
      return relative === null ? null : { type, target: relative }
    }
  }
}

// The checks that the browser makes, each a rule that the server applies
// too. The server checks the rest, and its 400 or 422 names the line.
export function formErrors(form: RecordForm): FormErrors {
  const errors: FormErrors = {}
  const add = (field: string, error: Phrase | null) => {
    if (error !== null) errors[field] = error
  }
  switch (form.type) {
    case "A":
    case "AAAA": {
      const address = form.address.trim()
      const reads = form.type === "A" ? strictIpv4 : ipv6
      const bad = form.type === "A" ? "zones.fields.ipv4Bad" : "zones.fields.ipv6Bad"
      add("address", address === "" ? phrase("zones.fields.empty") : reads(address) === null ? phrase(bad) : null)
      break
    }
    case "MX":
      add("preference", numberError(form.preference, MAX_U16))
      add("exchange", nameError(form.exchange))
      break
    case "TXT":
      form.strings.forEach((text, index) => add(`strings.${index}`, stringError(text)))
      break
    case "HINFO":
      add("hardware", stringError(form.hardware))
      add("system", stringError(form.system))
      break
    case "RP":
      add("mailbox", mailboxError(form.mailbox))
      add("textName", optionalNameError(form.textName))
      break
    case "SRV":
      add("priority", numberError(form.priority, MAX_U16))
      add("weight", numberError(form.weight, MAX_U16))
      add("port", numberError(form.port, MAX_U16))
      add("target", nameError(form.target))
      break
    case "NAPTR": {
      add("order", numberError(form.order, MAX_U16))
      add("preference", numberError(form.preference, MAX_U16))
      add(
        "flags",
        stringError(form.flags) ?? (/^[A-Za-z0-9]*$/.test(form.flags) ? null : phrase("zones.fields.flagsBad")),
      )
      add("service", stringError(form.service))
      add("regexp", stringError(form.regexp))
      // A regular expression and a replacement other than the root exclude
      // each other.
      const root = [".", ""].includes(form.replacement.trim())
      add(
        "replacement",
        optionalNameError(form.replacement) ?? (form.regexp !== "" && !root ? phrase("zones.fields.naptrBoth") : null),
      )
      break
    }
    case "CAA":
      if (form.tag === "other") add("tagName", tagError(form.tagName.trim()))
      // An iodef value is a mailto, http or https URL. The server checks the
      // rest of it, and the value of the other tags.
      if (form.tag === "iodef" && !/^(mailto:|https?:\/\/)/i.test(form.value))
        add("value", phrase("zones.fields.reportBad"))
      break
    case "URI":
      add("priority", numberError(form.priority, MAX_U16))
      add("weight", numberError(form.weight, MAX_U16))
      // A URI starts with a scheme and a colon (RFC 3986 section 3.1).
      add(
        "uri",
        form.uri === ""
          ? phrase("zones.fields.empty")
          : /^[A-Za-z][A-Za-z0-9+.-]*:/.test(form.uri)
            ? null
            : phrase("zones.fields.uriBad"),
      )
      break
    case "DS":
      add("keyTag", numberError(form.keyTag, MAX_U16))
      add("algorithm", pickError(form.algorithm))
      add("digest", hexError(form.digest, DIGEST_TYPES, form.digestType))
      break
    case "SSHFP":
      add("algorithm", pickError(form.algorithm))
      add("fingerprint", hexError(form.fingerprint, FINGERPRINT_TYPES, form.fingerprintType))
      break
    case "TLSA":
      // A problem of PEM text is the error. While the data is still to
      // come, there is none, because the dialog waits for it.
      if (!isPem(form.association)) add("association", hexError(form.association, TLSA_MATCHING, form.matching))
      else if (form.made?.kind === "problem") add("association", form.made.phrase)
      break
    case "APL":
      form.networks.forEach((row, index) => add(`networks.${index}`, networkError(row.network)))
      break
    case "DHCID": {
      const identity = formData(form, "")
      add("identity", identity === "" ? phrase("zones.fields.empty") : base64Error(identity))
      break
    }
    case "SVCB":
    case "HTTPS":
      add("priority", numberError(form.priority, MAX_U16))
      add("target", nameError(form.target))
      Object.assign(errors, paramErrors(form.priority, form.params))
      break
    default:
      add("target", nameError(form.target))
  }
  return errors
}

// The dialog on open: an add starts the empty form of its type, and an edit
// reads its data into the fields, or opens as text.
export function entryOnOpen(type: string, data: string, apex: string, editing: boolean): Entry {
  const form = editing ? formOf(type, data, apex) : emptyForm(type)
  if (form !== null) return { entry: { kind: "fields", form }, note: null }
  return { entry: { kind: "text" }, note: editing && hasForm(type) ? "openedAsText" : null }
}

// A new type. The fields start the empty form of the new type, and so does
// text that a type without fields left, or text that is empty. Other text
// stays. The data is what the Data field holds next.
export function entryAfterType(
  current: Entry,
  oldType: string,
  type: string,
  data: string,
): { entry: Entry; data: string } {
  const fresh = current.entry.kind === "fields" || !hasForm(oldType) || data.trim() === ""
  if (!fresh) return { entry: { entry: current.entry, note: null }, data }
  const form = emptyForm(type)
  return {
    entry: { entry: form === null ? { kind: "text" } : { kind: "fields", form }, note: null },
    data: current.entry.kind === "fields" ? "" : data,
  }
}

// "Write the data as text" and "Use the fields". The text gets the data that
// the fields build. The fields read the text, and empty text gives the empty
// form. Text that the fields cannot hold stays, with a note. While the data
// of PEM text is still to come, the fields stay, so the paste is not lost.
export function entryAfterSwitch(
  current: Entry,
  type: string,
  data: string,
  apex: string,
): { entry: Entry; data: string } {
  if (current.entry.kind === "fields" && formWaits(current.entry.form)) return { entry: current, data }
  if (current.entry.kind === "fields") {
    return { entry: { entry: { kind: "text" }, note: null }, data: formData(current.entry.form, apex) }
  }
  const form = data.trim() === "" ? emptyForm(type) : formOf(type, data, apex)
  if (form === null) return { entry: { entry: current.entry, note: "cannotHold" }, data }
  return { entry: { entry: { kind: "fields", form }, note: null }, data }
}

// True while the console still makes the data of PEM text. "Add to changes"
// waits for it.
export function formWaits(form: RecordForm): boolean {
  return form.type === "TLSA" && form.made?.kind === "waiting"
}

// "Split into strings of 255 bytes": the row at `index` becomes rows of 255
// bytes at most, in its place.
export function withSplit(form: TxtForm, index: number): TxtForm {
  return { ...form, strings: form.strings.flatMap((text, at) => (at === index ? splitString(text) : [text])) }
}

// A name of the data: absolute, as the server writes it, or empty.
function dataName(name: string, apex: string): string {
  return name.trim() === "" ? "" : absoluteName(name, apex)
}

// A name of a line relative to the zone, or null where the fields cannot
// show it: a name with no final dot, and a name whose last label before the
// zone ends with an escaped dot, such as a\.home.arpa.
function relativeName(name: string, apex: string): string | null {
  if (!name.endsWith(".") || oddBackslashes(name.slice(0, -1))) return null
  const relative = relativeOwner(name, apex)
  return relative !== name && oddBackslashes(relative) ? null : relative
}

// The parts of a line up to the first empty one. A later part would move
// into the place of the empty one, and the line would read as other data.
function leading(parts: string[]): string {
  const empty = parts.indexOf("")
  return (empty < 0 ? parts : parts.slice(0, empty)).join(" ")
}

// The value of a choice box, as the server writes it and on offer in
// the box, or null.
function choiceOf(word: string | undefined, choices: Choice[]): string | null {
  return choices.find((choice) => choice.value === word)?.value ?? null
}

// The characters that a hex field leaves out: those that separate words, as
// the server reads a line, and the colons of a fingerprint that a tool prints.
const HEX_GAPS = /[ \t\r\n:]/g

// The hex of a field, in capitals, as the server writes it.
function hexData(text: string): string {
  return text.replace(HEX_GAPS, "").toUpperCase()
}

// The hex of the words of a line, joined, as the server joins them, or null
// where a word holds another character.
function hexOf(words: string[]): string | null {
  return words.every((word) => /^[0-9A-Fa-f]+$/.test(word)) ? words.join("") : null
}

// The hex of Certificate data: the hex that the user typed, or the data that
// the console made from PEM text. PEM text with no data yet gives none.
function associationHex(form: TlsaForm): string {
  if (!isPem(form.association)) return form.association
  return form.made?.kind === "data" ? form.made.hex : ""
}

// Hex has two digits for each byte, and the length that the type of its
// hash fixes.
function hexError(text: string, types: Choice[], type: string): Phrase | null {
  const hex = text.replace(HEX_GAPS, "")
  if (hex === "") return phrase("zones.fields.empty")
  if (!/^[0-9A-Fa-f]*$/.test(hex) || hex.length % 2 === 1) return phrase("zones.fields.hexBad")
  const bytes = types.find((choice) => choice.value === type)?.bytes
  if (bytes === undefined || hex.length === bytes * 2) return null
  return { key: "zones.fields.hexLength", values: { bytes, digits: bytes * 2, entered: hex.length } }
}

// One item of APL, `[!]family:address/prefix`, as the server writes it. The
// family follows the address: 2 where it holds a colon, else 1. An empty row
// gives nothing.
function aplItem({ network, leaveOut }: AplNetwork): string {
  const bare = network.trim()
  if (bare === "") return ""
  return `${leaveOut ? "!" : ""}${bare.includes(":") ? 2 : 1}:${bare}`
}

// The row of an item of APL, or null where the fields cannot hold it: a
// family other than 1 and 2, written in another way, or that does not fit
// its address, and an address or a prefix that the server does not read.
function aplNetworkOf(word: string): AplNetwork | null {
  const match = /^(!?)([12]):(.+)$/.exec(word)
  const network = match?.[3] ?? ""
  const read = networkOf(network)
  if (match === null || read === null || String(read.family) !== match[2]) return null
  return { network, leaveOut: match[1] === "!" }
}

type Network = { family: 1 | 2; bytes: number[]; prefix: number }

// An item of APL as the server reads it, so two texts of one item compare
// equal: the family as a number, the prefix as a number, and the bytes of
// the address.
export type AplItem = Network & { leaveOut: boolean }

// The items of the data of an APL record, or null where a word does not
// read. sameData compares them.
export function aplItemsOf(data: string): AplItem[] | null {
  const words = dataWords(data)
  if (words === null || words.some((word) => word.quoted)) return null
  const items: AplItem[] = []
  for (const { raw } of words) {
    const match = /^(!?)(\d+):(.+)$/.exec(raw)
    const read = networkOf(match?.[3] ?? "")
    if (match === null || read === null || Number(match[2]) !== read.family) return null
    items.push({ ...read, leaveOut: match[1] === "!" })
  }
  return items
}

// A network as the server reads it: an address, a slash, and a prefix in
// digits. An address with a colon is IPv6.
function networkOf(text: string): Network | null {
  const slash = text.lastIndexOf("/")
  const [address, prefix] = [text.slice(0, slash), text.slice(slash + 1)]
  if (slash < 0 || !/^\d+$/.test(prefix)) return null
  const family = address.includes(":") ? 2 : 1
  const bytes = family === 1 ? ipv4Bytes(address) : ipv6Bytes(address)
  return bytes === null ? null : { family, bytes, prefix: Number(prefix) }
}

function ipv4Bytes(address: string): number[] | null {
  return strictIpv4(address) === null ? null : address.split(".").map(Number)
}

// The 16 bytes of an IPv6 address, from the form that ipv6 gives, in which
// each group is hex and "::" stands for the groups of zero.
function ipv6Bytes(address: string): number[] | null {
  const canonical = ipv6(address)?.replace(/^\[|\]$/g, "")
  if (canonical === undefined) return null
  const [head = "", tail] = canonical.split("::")
  const groups = (text: string) => (text === "" ? [] : text.split(":").map((group) => Number.parseInt(group, 16)))
  const [left, right] = [groups(head), groups(tail ?? "")]
  const all = tail === undefined ? left : [...left, ...Array<number>(8 - left.length - right.length).fill(0), ...right]
  return all.flatMap((group) => [group >> 8, group & 0xff])
}

// A network has a prefix of at most the bits of its address, and no bit set
// past its prefix. The error gives the network to write.
function networkError(text: string): Phrase | null {
  const bare = text.trim()
  if (bare === "") return phrase("zones.fields.empty")
  const read = networkOf(bare)
  if (read === null) return phrase("zones.fields.networkBad")
  const max = read.bytes.length * 8
  if (read.prefix > max) return { key: "zones.fields.prefixLong", values: { max } }
  const kept = read.bytes.map((byte, at) => byte & ((0xff00 >> Math.min(8, Math.max(0, read.prefix - at * 8))) & 0xff))
  if (kept.every((byte, at) => byte === read.bytes[at])) return null
  const address =
    read.family === 1
      ? kept.join(".")
      : (ipv6(
          kept
            .flatMap((byte, at) => (at % 2 === 0 ? [((byte << 8) | (kept[at + 1] ?? 0)).toString(16)] : []))
            .join(":"),
        )?.replace(/^\[|\]$/g, "") ?? "")
  return { key: "zones.fields.networkBits", values: { network: `${address}/${read.prefix}` } }
}

function pickError(value: string): Phrase | null {
  return value === "" ? phrase("zones.fields.pickEmpty") : null
}

// The fields of NAPTR, CAA and URI, whose data mixes numbers, strings and
// names. A number, a tag and a name are plain words, and each string is
// quoted or plain.
function mixedFormOf(type: "NAPTR" | "CAA" | "URI", words: DataWord[], apex: string): RecordForm | null {
  const number = (word: DataWord | undefined, max: number) =>
    word !== undefined && !word.quoted && numberError(word.raw, max) === null ? word.raw : null
  const string = (word: DataWord | undefined) => (word === undefined ? null : (stringsOf([word])?.[0] ?? null))
  const [first, second, third, fourth, fifth, sixth] = words
  if (type === "URI") {
    const [priority, weight, uri] = [number(first, MAX_U16), number(second, MAX_U16), string(third)]
    if (words.length !== 3 || priority === null || weight === null || uri === null) return null
    return { type, priority, weight, uri }
  }
  if (type === "CAA") {
    // Flags other than 0 and 128 have no field, and the server refuses them.
    const flags = number(first, MAX_U16)
    const tag =
      second !== undefined && !second.quoted && /^[A-Za-z0-9]+$/.test(second.raw) ? second.raw.toLowerCase() : null
    const value = string(third)
    if (words.length !== 3 || (flags !== "0" && flags !== String(CAA_CRITICAL)) || tag === null || value === null)
      return null
    const known = CAA_TAGS.find((name) => name === tag && name !== "other")
    return { type, critical: flags !== "0", tag: known ?? "other", tagName: known ? "" : tag, value }
  }
  const [order, preference] = [number(first, MAX_U16), number(second, MAX_U16)]
  const [flags, service, regexp] = [string(third), string(fourth), string(fifth)]
  const replacement =
    sixth === undefined || sixth.quoted ? null : sixth.raw === "." ? "" : relativeName(sixth.raw, apex)
  if (words.length !== 6 || order === null || preference === null || replacement === null) return null
  if (flags === null || service === null || regexp === null) return null
  return { type, order, preference, flags, service, regexp, replacement }
}

// The mailbox of RP as a name. An email address becomes a name: the part
// before the @ is the first label, with each byte escaped that the server
// escapes in a label (fmt_label): . \ " ( ) ; @ $. The part after the @ is
// the rest, a whole domain. Text with no
// @ is a name, and empty text is the root.
// The bytes that the server escapes in a label, other than those outside
// printable ASCII.
const LABEL_ESCAPED = /[\\."();@$]/g

function mailboxName(mailbox: string, apex: string): string {
  const text = mailbox.trim()
  const at = text.lastIndexOf("@")
  if (at < 0) return dataName(text, apex) || "."
  const local = text.slice(0, at).replace(LABEL_ESCAPED, (char) => `\\${char}`)
  const domain = text.slice(at + 1)
  return `${local}.${domain}${domain.endsWith(".") ? "" : "."}`
}

// The mailbox of RP as an email address, or null where the fields cannot
// show it exactly. The root is empty. A first label with another escape, or
// with a byte of that set that is not escaped, stays a name, as does a name
// of one label. A name with an @ that the address cannot hold opens as text.
function mailboxOf(name: string, apex: string): string | null {
  if (name === ".") return ""
  const label = /^(?:[^\\.]|\\.)+/.exec(name)?.[0]
  const rest = label === undefined ? "" : name.slice(label.length + 1)
  const plain = label !== undefined && /^(?:[^\\."();@$]|\\[\\."();@$])+$/.test(label)
  if (!plain || rest === "" || rest.includes("@") || !name.endsWith(".")) {
    const relative = relativeName(name, apex)
    return relative === null || relative.includes("@") ? null : relative
  }
  if (label === undefined || oddBackslashes(rest.slice(0, -1))) return null
  return `${label.replace(/\\(.)/g, "$1")}@${rest.slice(0, -1)}`
}

// The text of each word, or null where a text box cannot show a word: bytes
// that are not UTF-8, a control character such as a tab or a line end, or a
// format character such as a zero-width space or a mark of text direction,
// which a text box can change or hide, and a plain word with a backslash, a quote,
// a ";", a "(" or a ")", which the text reads in its own way. So the generic
// form \# of RFC 3597 gives null too.
function stringsOf(words: DataWord[]): string[] | null {
  const strings: string[] = []
  for (const word of words) {
    if (word.text === null || /[\p{Cc}\p{Cf}]/u.test(word.text)) return null
    if (!word.quoted && /[\\";()]/.test(word.raw)) return null
    strings.push(word.text)
  }
  return strings
}

// A string holds 255 bytes at most. An empty string is no error, because
// the server takes it, such as a TXT record of one "".
function stringError(text: string): Phrase | null {
  const bytes = stringBytes(text)
  return bytes > MAX_STRING_BYTES ? { key: "zones.fields.stringLong", values: { bytes } } : null
}

// The mailbox of RP: an email address needs both sides of its @.
function mailboxError(mailbox: string): Phrase | null {
  const text = mailbox.trim()
  const at = text.lastIndexOf("@")
  if (at >= 0 && (text.slice(0, at).trim() === "" || text.slice(at + 1).trim() === ""))
    return phrase("zones.fields.empty")
  return optionalNameError(mailbox)
}

// A name that can be empty, which writes the root.
function optionalNameError(name: string): Phrase | null {
  return name.trim() === "" ? null : nameError(name)
}

// A CAA tag holds letters and digits, 255 bytes at most.
function tagError(tag: string): Phrase | null {
  if (tag === "") return phrase("zones.fields.empty")
  if (!/^[A-Za-z0-9]+$/.test(tag)) return phrase("zones.fields.tagBad")
  return stringError(tag)
}

function nameError(name: string): Phrase | null {
  const bare = name.trim()
  if (bare === "") return phrase("zones.fields.empty")
  if (/\s/.test(bare)) return phrase("zones.form.nameSpace")
  return oddBackslashes(bare) ? phrase("zones.fields.nameEscape") : null
}

// True where the text ends with a backslash that escapes what follows it.
function oddBackslashes(text: string): boolean {
  const run = /\\*$/.exec(text)?.[0].length ?? 0
  return run % 2 === 1
}

function numberError(text: string, max: number): Phrase | null {
  const bare = text.trim()
  if (bare === "") return phrase("zones.fields.empty")
  if (/^\d+$/.test(bare) && Number(bare) <= max) return null
  return { key: "zones.fields.number", values: { min: 0, max } }
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
