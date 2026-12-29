// The signing of a zone as the tab "Signing" shows it: the state, what needs a look, the keys and the
// serials. A later server can send a word that is not in the API document, so each code that has no
// words of its own shows as it is, in a sentence that fits each word. No React here.
import type {
  DsRow,
  KeyFaultCode,
  RenewalFaultCode,
  SigningState,
  SigningStopCode,
  SigningWarningCode,
  SigningWarningRow,
  ZoneKeyRow,
  ZoneSigning,
} from "../../../lib/api/zone-signing.ts"
import { formatHourOfDate } from "../../../lib/format.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { timerSpan } from "../stub/stub.ts"
import type { StateWord } from "../view.ts"

// A line under the state. `tone` is the color of what needs a look, and null is the color of the text.
export type SigningLine = Phrase & { tone: "ochre" | "crimson" | null }

type Tone = StateWord["color"]

// The words of a code, or the sentence for a word that the console does not know.
export function wordOf(part: string, known: Readonly<Record<string, unknown>>, code: string): Phrase {
  return Object.hasOwn(known, code)
    ? { key: `zones.signing.${part}.${code}`, values: {} }
    : { key: `zones.signing.${part}Other`, values: { word: code } }
}

export const line = (phrase: Phrase, tone: SigningLine["tone"] = null): SigningLine => ({ ...phrase, tone })

const STATES = {
  not_signed: null,
  key_ready: null,
  waits: "ochre",
  stopped: "crimson",
  signed: "pine",
  held: "crimson",
} satisfies Record<SigningState, Tone>

const STOPS = {
  signing_held: true,
  signed_before: true,
  signing_lost: true,
  signing_owed: true,
  signing_files: true,
  waits_for_signature: true,
  not_served: true,
  other: true,
} satisfies Record<SigningStopCode, true>

const RENEWAL_FAULTS = {
  clock: true,
  no_key: true,
  key_unreadable: true,
  key_changed: true,
  no_room: true,
  disk: true,
  not_settled: true,
  busy: true,
  file_lost: true,
  other: true,
} satisfies Record<RenewalFaultCode, true>

const KEY_FAULTS = {
  unreadable: true,
  refused: true,
  damaged: true,
  later_form: true,
  other_zone: true,
} satisfies Record<KeyFaultCode, true>

const WARNINGS = {
  facts_unknown: true,
  no_proof_of_time: true,
  expire_too_long: true,
  retired_keys: true,
  other_key_file: true,
  other_policy: true,
  backup_needs_passphrase: true,
} satisfies Record<SigningWarningCode, true>

// The word of the state, in its color. An unknown word has no color, because nothing says how bad it is.
// A zone that is turned off waits for nobody, so its word says that, with no color.
export function signingWord(state: string, enabled: boolean): StateWord {
  if (state === "waits" && !enabled) return { word: { key: "zones.signing.stateOff", values: {} }, color: null }
  return Object.hasOwn(STATES, state)
    ? { word: { key: `zones.signing.state.${state}`, values: {} }, color: STATES[state as SigningState] }
    : { word: { key: "zones.signing.stateOther", values: { word: state } }, color: null }
}

// The lines under the state: what it means, the end of the first signature, and why the last try for
// new signatures or the read of the key file failed. `now` is the time of the read. `decides` says that
// the account is an administrator, who alone ends a hold. The server gives a zone that is turned off the
// stop of a zone with no signature yet, or of one that it does not serve, and `enabled` tells them apart.
export function signingLines(
  signing: ZoneSigning,
  now: number,
  { decides, enabled }: { decides: boolean; enabled: boolean },
): SigningLine[] {
  const lines: SigningLine[] = []
  const { state, stop, renewal, key_fault: keyFault } = signing
  if (state === "key_ready") lines.push(line({ key: "zones.signing.keyReady", values: {} }))
  if (state === "held") {
    lines.push(line({ key: "zones.signing.held", values: {} }))
    // The zone goes on again first. Only then does the server say what stands at the name.
    const next = decides ? "zones.signing.heldYou" : "zones.signing.heldAdmin"
    lines.push(line({ key: enabled ? next : "zones.signing.sign.turnOn", values: {} }))
    if (decides && enabled) lines.push(line({ key: "zones.signing.heldNewKey", values: { zone: signing.zone } }))
  }
  if ((state === "waits" || state === "stopped") && stop !== undefined) {
    const isOff = !enabled && (stop === "waits_for_signature" || stop === "not_served")
    lines.push(line(isOff ? { key: "zones.signing.off", values: {} } : wordOf("stop", STOPS, stop)))
  }
  if (state === "signed") lines.push(endLine(signing, now))
  if (renewal !== undefined && renewal.due_at === undefined) {
    lines.push(line({ key: "zones.signing.noRenewal", values: {} }, "ochre"))
  }
  if (renewal?.fault !== undefined) {
    lines.push(line(wordOf("renewal", RENEWAL_FAULTS, renewal.fault), "ochre"))
    lines.push(line({ key: "zones.signing.renewalAgain", values: {} }))
  }
  if (keyFault !== undefined) lines.push(line(wordOf("keyFault", KEY_FAULTS, keyFault), "ochre"))
  if (keyFault === "damaged") lines.push(line({ key: damagedKey(signing, decides), values: {} }))
  return lines
}

// Whether another key can take the place of a damaged key file: where the zone was never served signed. In each
// other state, the parent zone can name the key of that file, and the server takes no other one.
export function takesOtherKey({ state, stop }: ZoneSigning): boolean {
  return state === "not_signed" || state === "key_ready" || (state === "waits" && stop === "waits_for_signature")
}

// What to do about a damaged key file. Where no other key can take its place, the file must come back.
function damagedKey(signing: ZoneSigning, decides: boolean): string {
  if (!takesOtherKey(signing)) return "zones.signing.damaged.putBack"
  return decides ? "zones.signing.damaged.you" : "zones.signing.damaged.admin"
}

// The end of the first signature. The line promises new signatures only where the server has a time for
// them, its last try did not fail, and the zone has the key and the table that it signs with. The server
// keeps the time while the key file is gone. `now` is the clock of the browser, as for each time of the
// console, so a browser with a wrong clock can say too early or too late that the signature ended.
function endLine(signing: ZoneSigning, now: number): SigningLine {
  const { signatures_end: end, renewal, key_fault: keyFault } = signing
  if (end === undefined) return line({ key: "zones.signing.endUnknown", values: {} })
  const values = { at: formatHourOfDate(end * 1000) }
  if (end * 1000 <= now) return line({ key: "zones.signing.ended", values }, "crimson")
  const canSign = keyFault === undefined && !warns(signing, "other_key_file") && !warns(signing, "other_policy")
  const renews = canSign && renewal?.due_at !== undefined && renewal.fault === undefined
  return line({ key: renews ? "zones.signing.ends" : "zones.signing.endsOnly", values })
}

export const warns = (signing: ZoneSigning, code: SigningWarningCode) =>
  signing.warnings.some((warning) => warning.code === code)

// What needs a look, each with what to do.
export function signingWarnings(signing: ZoneSigning, lang: string): Phrase[] {
  return signing.warnings.map((warning) => warningOf(warning, signing, lang))
}

function warningOf(warning: SigningWarningRow, { state, retired_keys: retired }: ZoneSigning, lang: string): Phrase {
  const { code, expire, at_most: most } = warning
  // Only a zone that is served signed needs its last key back. In each other state, an administrator can
  // have made a new key on purpose.
  if (code === "other_key_file" && state !== "signed") return { key: "zones.signing.otherKeyFile", values: {} }
  if (code === "expire_too_long" && expire !== undefined && most !== undefined) {
    return { key: "zones.signing.expireNumbers", values: { expire, most, span: timerSpan(most, lang) } }
  }
  if (code === "retired_keys" && retired !== undefined) {
    return { key: "zones.signing.retiredCount", values: { count: retired } }
  }
  return wordOf("warning", WARNINGS, code)
}

// The serial that clients see and the one of the records, or null where no signed version serves.
export function signingSerials({ serial, source_serial: source }: ZoneSigning): Phrase | null {
  if (serial === undefined || source === undefined) return null
  return { key: "zones.signing.serials", values: { serial, source } }
}

// Whether a person can take the text of a key away. Some registrars take the key in place of the DS
// record, so it follows the DS record: `steps` where the key changes and the steps say what the parent zone needs,
// `copy` where the server says that the record can go to the parent
// zone, `wait` where the record must wait, `other` where the key does not sign the zone, and null for a
// key that no DS record names.
export type KeyUse = "copy" | "wait" | "steps" | "other" | null

// One key of the table and of its panel. `record` is the whole DNSKEY record.
export type SigningKey = {
  id: string
  tag: number
  algorithm: string
  job: Phrase
  state: Phrase
  record: string
  use: KeyUse
}

const ROLES = { csk: true, ksk: true, zsk: true }
const KEY_STATES = { active: true, incoming: true, outgoing: true }

export function signingKeys(signing: ZoneSigning, now: number): SigningKey[] {
  const isOther = warns(signing, "other_key_file")
  return signing.keys.map((key, index) => ({
    id: `${index} ${key.dnskey}`,
    tag: key.tag,
    algorithm: key.algorithm,
    job: wordOf("job", ROLES, key.role),
    state: keyState(key, signing, isOther),
    record: `${signing.name} IN DNSKEY ${key.dnskey}`,
    use: keyUse(key, signing, isOther, now),
  }))
}

// "In use" is true only of the key of a zone that is served signed. Where the server cannot read what it
// knows of the signing, it does not know that this key signed the zone.
function keyState(key: ZoneKeyRow, signing: ZoneSigning, isOther: boolean): Phrase {
  if (isOther) return { key: "zones.signing.keyOther", values: {} }
  const isUsed = signing.state === "signed" && !warns(signing, "facts_unknown")
  if (key.state === "active" && !isUsed) return { key: "zones.signing.keyInPlace", values: {} }
  return wordOf("keyState", KEY_STATES, key.state)
}

// The record is in place only where each server of the parent showed the record of this very key.
export function isInPlace({ parent }: ZoneSigning, tag: number): boolean {
  return parent?.seen === "this_key" && parent.tags?.includes(tag) === true
}

// Whether the signatures ended, so a resolver that checks them refuses the zone.
export const isEnded = ({ signatures_end: end }: ZoneSigning, now: number) => end !== undefined && end * 1000 <= now

// Whether a DS record can go to the parent zone: where the server says so, and the zone has signatures that
// did not end. A record that the parent has already changes nothing there.
export function canGo(signing: ZoneSigning, { state, tag }: DsRow, now: number): boolean {
  return state === "add_now" && (!isEnded(signing, now) || isInPlace(signing, tag))
}

// Whether the steps of a key change say what to do with a DS record. A text of its own says that the record must
// wait, and the step of now can ask for that same record. The steps of a ZSK name no DS record.
export const isInKeyChange = ({ rollover }: ZoneSigning, { wait }: DsRow) =>
  rollover !== undefined && rollover.role !== "zsk" && wait?.reason === "key_change"

// Two keys can have one tag, so each DS record of the tag must be free to go.
function keyUse(key: ZoneKeyRow, signing: ZoneSigning, isOther: boolean, now: number): KeyUse {
  if (isOther) return "other"
  const records = signing.ds.filter((ds) => ds.tag === key.tag)
  if (records.length === 0) return null
  if (records.some((ds) => isInKeyChange(signing, ds))) return "steps"
  return records.every((ds) => canGo(signing, ds, now)) ? "copy" : "wait"
}
