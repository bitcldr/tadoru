// The rules of the form "Sign zone": when the tab offers it, the values that it starts with, the body that it
// sends, and what each answer of the server means. A zone counts as signed only where the answer names no
// problem and the key is in place. No React here.
import {
  BAD_BODY_PROBLEM_TYPE,
  consoleProblem,
  isUnknown,
  type OldDsEnd,
  type OldDsEnds,
  type Problem,
} from "../../../lib/api/problem.ts"
import type {
  SigningAsked,
  SigningKeyOutcome,
  SigningState,
  SigningTurnedOn,
  ZoneSigning,
} from "../../../lib/api/zone-signing.ts"
import { newKey } from "../../../lib/drafts/key.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { sameValue } from "../../../lib/drafts/values.ts"
import { formatHourOfDate } from "../../../lib/format.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { takesOtherKey } from "./view.ts"

export type SignForm = {
  algorithm: string
  denial: string
  // The text of the field, so a half of a number stays as the user typed it.
  days: string
  // The switch "Make a new key", which takes a key file that is in place out of its place.
  newKey: boolean
}

export const DEFAULT_FORM: SignForm = { algorithm: "ecdsap256sha256", denial: "nsec", days: "30", newKey: false }
const DAYS_LEAST = 14
const DAYS_MOST = 90

const ALGORITHMS = ["ecdsap256sha256", "ed25519"] as const
const IMPORTED = "rsasha256"
const DENIALS = ["nsec", "nsec3"] as const
type Algorithm = (typeof ALGORITHMS)[number] | typeof IMPORTED
type Denial = (typeof DENIALS)[number]

const isAlgorithm = (value: string): value is Algorithm =>
  value === IMPORTED || (ALGORITHMS as readonly string[]).includes(value)
const isDenial = (value: string): value is Denial => (DENIALS as readonly string[]).includes(value)

// The states that a signing can start from. A signed zone, a held name and a zone that the server stopped
// each need something else first.
const STARTS: readonly SigningState[] = ["not_signed", "key_ready", "waits"]
// A zone that waits can be stopped too, and then the server refuses each start. These two are no such stop.
const NO_STOPS: readonly string[] = ["waits_for_signature", "not_served"]

// Whether a signing can start now. Of the faults of a key file, only a damaged one has a way out here, because
// an administrator can move that file out of its place.
function canStart({ state, stop, key_fault: fault }: ZoneSigning): boolean {
  if (!STARTS.includes(state) || (fault !== undefined && fault !== "damaged")) return false
  return state !== "waits" || stop === undefined || NO_STOPS.includes(stop)
}

// Whether the form needs a new key before it can sign.
export const isDamaged = ({ key_fault: fault }: ZoneSigning) => fault === "damaged"

// Whether the form has the switch "Make a new key": for an administrator alone.
export const canMakeKey = (signing: ZoneSigning, decides: boolean) =>
  decides && canStart(signing) && (signing.state === "key_ready" || (isDamaged(signing) && takesOtherKey(signing)))

// What the tab shows in the place of "Sign zone": the button, what the zone needs before it, or nothing.
export type SignOffer = "sign" | "thaw" | "turnOn" | null

export function signOffer(
  signing: ZoneSigning,
  { changes, decides, frozen, enabled }: { changes: boolean; decides: boolean; frozen: boolean; enabled: boolean },
): SignOffer {
  if (!changes || !canStart(signing) || (isDamaged(signing) && !decides)) return null
  if (frozen) return "thaw"
  if (!enabled) return "turnOn"
  return isDamaged(signing) && !takesOtherKey(signing) ? null : "sign"
}

// The key that is in place and that the zone signs with, or null.
export const keyInPlace = ({ keys, key_fault: fault }: ZoneSigning) => (fault === undefined ? (keys[0] ?? null) : null)

// The values of zone.toml, as the read gives them. With a key in place, the form asks for the algorithm of
// that key.
export function startForm(signing: ZoneSigning): SignForm {
  return {
    algorithm: keyInPlace(signing)?.algorithm ?? signing.algorithm ?? DEFAULT_FORM.algorithm,
    denial: signing.denial ?? DEFAULT_FORM.denial,
    days: signing.signature_days === undefined ? DEFAULT_FORM.days : String(signing.signature_days),
    newKey: false,
  }
}

// A choice of the form. RSA is there only where the form started with it, because the server makes no such
// key. A value of a newer server shows as its word.
export type SignChoice = { value: string; label: Phrase }

export const algorithmChoices = (start: string) => choices("algorithms", ALGORITHMS, isAlgorithm, start)
export const denialChoices = (start: string) => choices("denials", DENIALS, isDenial, start)
export const needsImport = (algorithm: string) => algorithm === IMPORTED

function choices(
  part: string,
  listed: readonly string[],
  isKnown: (value: string) => boolean,
  start: string,
): SignChoice[] {
  const label = (value: string): Phrase =>
    isKnown(value)
      ? { key: `zones.signing.sign.${part}.${value}`, values: {} }
      : { key: "zones.signing.sign.otherValue", values: { word: value } }
  return [...listed, ...(listed.includes(start) ? [] : [start])].map((value) => ({ value, label: label(value) }))
}

// A whole number of days that the server takes, or null.
export function daysOf(text: string): number | null {
  const trimmed = text.trim()
  if (!/^\d{1,3}$/.test(trimmed)) return null
  const days = Number(trimmed)
  return days >= DAYS_LEAST && days <= DAYS_MOST ? days : null
}

// The body of the form: each value that it shows, so nothing changes in silence. A value that this console
// does not know stays out, and the server then keeps the one of zone.toml. `mark` is the answer of an
// administrator that the old DS records are gone, or null where nobody gave it.
export function signBody(form: SignForm, days: number, mark: string | null): SigningAsked {
  const body: SigningAsked = { enabled: true, signature_days: days }
  if (isAlgorithm(form.algorithm)) body.algorithm = form.algorithm
  if (isDenial(form.denial)) body.denial = form.denial
  if (form.newKey) body.new_key = true
  if (mark !== null) body.old_ds_is_gone = mark
  return body
}

// One send: its body and its Idempotency-Key. `unsure` says that a try of it can have reached the server and
// nobody knows what became of it.
export type Sent = { body: SigningAsked; key: string; unsure: boolean }

// The next send. The key stays while the values are the same. While nobody knows what became of the last
// send, the same request goes again, whatever the form says.
export function nextSend(last: Sent | null, body: SigningAsked, makeKey: () => string = newKey): Sent {
  if (last !== null && (last.unsure || sameValue(last.body, body))) return last
  return { body, key: makeKey(), unsure: false }
}

// The earlier ends of the signing of the name. `mark` is null for an account that cannot answer.
export type Gate = { ends: readonly OldDsEnd[]; more: number; mark: string | null }

// The mark that goes with the next send: the one of the list that the person answered for, or null.
export const answerOf = (gate: Gate | null, checked: boolean): string | null => (checked ? (gate?.mark ?? null) : null)

// What the form shows after a send that did not sign the zone.
export type SignNotice =
  // The words of the server.
  | { kind: "problem"; problem: Problem }
  // The words of the server for the number of days, under its field.
  | { kind: "days"; problem: Problem }
  // The server gives a new key to an administrator alone. The words stand under the switch.
  | { kind: "newKey"; problem: Problem }
  | { kind: "busy" }
  // Nobody knows if the change came.
  | { kind: "unknown"; problem: Problem }
  // A 200 that is no success, with the words of the server, or with its word for what became of the key.
  // `retired` is the new name of the old key file, where it left its place.
  | { kind: "partly"; text: string | null; outcome: string; retired: string | null }

export type SignStep =
  // The zone is signed, or it had all of this before, and the server changed nothing.
  | { kind: "signed"; isNew: boolean; tag: number | null; retired: string | null }
  // The form stays. `last` is the send that a next try can repeat, and null asks for a new key. `gate` takes
  // the place of the one in the form, where `keep` leaves it. `isOver` says that the change came to its end
  // and can have made a key, so the switch goes off, and a next send makes one more only where the person asks.
  | {
      kind: "stays"
      notice: SignNotice | null
      last: Sent | null
      gate: Gate | null | "keep"
      reads: boolean
      isOver?: true
    }

const REFUSED = "/problems/signing-refused"
const BUSY = "/problems/signing-busy"
const NOT_SETTLED = "/problems/not-settled"
const OUTCOME_UNKNOWN = "/problems/outcome-unknown"
const ALREADY_REFUSED = "/problems/already-refused"
const FORBIDDEN = "/problems/forbidden"
const DAYS_SETTING = /(^|\.)signature_days$/

const IN_PLACE: readonly SigningKeyOutcome[] = ["made", "in_place_before"]

// Whether the zone is signed after this answer. `problem` can come with each outcome, and a newer server can
// send an outcome that this console does not know.
export function isSigned({ key, problem }: SigningTurnedOn): boolean {
  return problem === undefined && IN_PLACE.includes(key.outcome)
}

// What an answer means for the form, or null for a page that closed.
export function stepOf(outcome: SentOutcome<SigningTurnedOn>, sent: Sent): SignStep | null {
  if (outcome.kind === "aborted") return null
  if (outcome.kind === "saved") return answered(outcome.answer, sent)
  const { problem } = outcome
  // The change failed, or a restore took what became of it. The same key gets this answer each time.
  if (problem.type === ALREADY_REFUSED || problem.type === OUTCOME_UNKNOWN) {
    return { kind: "stays", notice: { kind: "problem", problem }, last: null, gate: null, reads: true, isOver: true }
  }
  // The server judged this very request and changed nothing, also after a try with no answer.
  const ends = problem.old_ds_ends
  if (problem.status === 409 && problem.type === REFUSED) {
    const last = { ...sent, unsure: false }
    return ends === undefined
      ? { kind: "stays", notice: { kind: "problem", problem }, last, gate: null, reads: true }
      : { kind: "stays", notice: null, last, gate: gateOf(ends, ends.mark ?? null), reads: true }
  }
  if (problem.status === 403 && problem.type === FORBIDDEN && ends !== undefined) {
    return { kind: "stays", notice: null, last: null, gate: gateOf(ends, null), reads: true }
  }
  const noAnswer = outcome.kind === "failed" && outcome.afterNoAnswer === true
  if (outcome.kind === "unknown" || isUnknown(problem) || problem.type === NOT_SETTLED || noAnswer || sent.unsure) {
    return unknown(problem, sent)
  }
  if (problem.type === BUSY) {
    return { kind: "stays", notice: { kind: "busy" }, last: sent, gate: "keep", reads: false }
  }
  const isDays = problem.status === 422 && DAYS_SETTING.test(problem.setting ?? "")
  const isKey = problem.status === 403 && problem.type === FORBIDDEN && sent.body.new_key === true
  const notice: SignNotice = { kind: isDays ? "days" : isKey ? "newKey" : "problem", problem }
  const canRepeat = problem.status === 429 || problem.status === 408
  return { kind: "stays", notice, last: canRepeat ? sent : null, gate: "keep", reads: problem.status === 404 }
}

function answered(answer: SigningTurnedOn, sent: Sent): SignStep {
  const outcome: unknown = (answer as Partial<SigningTurnedOn> | null)?.key?.outcome
  if (typeof outcome !== "string") {
    return unknown(consoleProblem(BAD_BODY_PROBLEM_TYPE, "The answer does not say what became of the key."), sent)
  }
  if (isSigned(answer)) {
    // With the settings and the key in place before, the server wrote no revision and signed nothing now.
    const isNew = answer.key.outcome === "made" || answer.revision !== undefined
    return { kind: "signed", isNew, tag: answer.key.tag ?? null, retired: textIn(answer.key.retired) }
  }
  const notice: SignNotice = {
    kind: "partly",
    text: textIn(answer.problem),
    outcome,
    retired: textIn(answer.key.retired),
  }
  return { kind: "stays", notice, last: null, gate: null, reads: true, isOver: true }
}

const textIn = (value: unknown): string | null => (typeof value === "string" && value !== "" ? value : null)

const unknown = (problem: Problem, sent: Sent): SignStep => ({
  kind: "stays",
  notice: { kind: "unknown", problem },
  last: { ...sent, unsure: true },
  gate: "keep",
  reads: true,
})

const gateOf = ({ ends, more }: OldDsEnds, mark: string | null): Gate => ({ ends, more, mark })

const WAYS = { leave: true, delete: true }

// One earlier end, with its time and how it ended.
export function endPhrase({ action, at }: OldDsEnd): Phrase {
  const values = { at: formatHourOfDate(at * 1000) }
  return Object.hasOwn(WAYS, action)
    ? { key: `zones.signing.oldDs.end.${action}`, values }
    : { key: "zones.signing.oldDs.endOther", values: { ...values, word: action } }
}
