// The rules of the panel "Connection to the primaries" on the page of a secondary zone: the
// primaries, the pins that check them, and whether this server shows them its client certificate. The
// three are one channel, so one save sends them together. Also the rules of its drawer: the body of the save, the review, the step after each answer, and the
// inputs over a new read. The save and the key rule are those of the transfers (transfersStep and
// transfersPendingAfter of transfers.ts). The component calls `t`, so this file gives keys of
// common.json and no English.
import type { Problem } from "../../../lib/api/problem.ts"
import type { Applied } from "../../../lib/api/settings.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { sameValue } from "../../../lib/drafts/values.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { canWrite, type Role } from "../../../lib/session/store.ts"
import { type LeaveStep, leaveStep } from "../catalog/catalog.ts"
import { copiesZone } from "../refresh.ts"
import { linesOf, type TransfersStep, transfersStep } from "../transfers/transfers.ts"

// The three settings of the channel, and which zones they reach.
// - `pins`: null where the zone names none, so the certificate of a primary is checked by its
//   chain.
// - `scope`: which zones the settings of this zone reach (CheckScope).
// - `forwards`: true where a rule of the zone forwards signed updates to the primaries. The server
//   does that over plain DNS alone.
export type CheckRead = {
  primaries: string[]
  pins: string[] | null
  clientCertificate: boolean
  scope: CheckScope
  forwards: boolean
}

// The primaries, the pins and the certificate setting go together from a secondary catalog zone to
// its members.
// - `zone`: a secondary zone of no catalog. The settings are its own.
// - `catalog`: a secondary catalog zone. A member with no other source of its primaries takes the
//   settings of the catalog too.
// - `inherits`: a member whose own zone.toml writes no primaries, so it takes all three.
// - `apart`: a member whose own zone.toml writes primaries, so no change of its catalog reaches the
//   three.
export type CheckScope = "zone" | "catalog" | "inherits" | "apart"

const ENCRYPTED = /^(tls|quic):\/\//

// True for primaries over TLS or QUIC. The primaries of a zone are all encrypted or all plain. The
// server takes the two schemes in lower case alone.
const encrypted = (primaries: readonly string[]) => primaries.some((primary) => ENCRYPTED.test(primary))

// A secondary zone and a secondary catalog zone read by their id carry `secondary`.
export function checkRead(zone: Pick<ZoneRow, "kind" | "secondary" | "member">): CheckRead | null {
  const { kind, secondary, member } = zone
  if (secondary === undefined || !copiesZone(kind)) return null
  return {
    primaries: secondary.primaries,
    pins: secondary.primary_pins,
    clientCertificate: secondary.primary_client_certificate,
    scope: scopeOf(kind, member),
    forwards: (secondary.update_forward ?? []).length > 0,
  }
}

export function scopeOf(kind: ZoneRow["kind"], member: ZoneRow["member"]): CheckScope {
  if (kind === "secondary_catalog") return "catalog"
  if (member === undefined) return "zone"
  return member.set_here.includes("primaries") ? "apart" : "inherits"
}

// The gray line of a member: where its settings come from. Plain primaries have no pins and no
// certificate setting, so the line names the primaries alone. A zone of no catalog has no line.
export function scopeWords(zone: Pick<ZoneRow, "kind" | "secondary" | "member">): string | undefined {
  const plain = !encrypted(zone.secondary?.primaries ?? [])
  switch (scopeOf(zone.kind, zone.member)) {
    case "inherits":
      return plain ? "zones.primaryCheck.fromCatalogPlain" : "zones.primaryCheck.fromCatalog"
    case "apart":
      return plain ? "zones.primaryCheck.ownPlain" : "zones.primaryCheck.ownSettings"
    default:
      return undefined
  }
}

// The ochre lines of the form and of the review: what a save does past the settings of this zone. It
// cuts a member off from its catalog, or it reaches the members of a catalog. A catalog changes its
// members only from a full copy over the TLS or QUIC in force, so a save that ends on plain DNS makes none
// of them wait.
export function saveLines(read: CheckRead, body: CheckBody): string[] {
  const after = encrypted(body.primaries ?? read.primaries)
  switch (read.scope) {
    case "inherits":
      return [encrypted(read.primaries) ? "zones.primaryCheck.leavesCatalog" : "zones.primaryCheck.leavesCatalogPlain"]
    case "catalog":
      return ["zones.primaryCheck.reachesMembers", ...(after ? ["zones.primaryCheck.membersWait"] : [])]
    default:
      return []
  }
}

// The ochre lines of the review alone, for a save that moves the zone between plain DNS and TLS or QUIC. The
// server refuses such a move of a catalog where a list of its members or another catalog stays behind, in
// words that do not say so.
export function moveLines(read: CheckRead, body: CheckBody): string[] {
  const before = encrypted(read.primaries)
  const after = encrypted(body.primaries ?? read.primaries)
  if (before === after) return []
  return [
    ...(before ? ["zones.primaryCheck.losesEncryption"] : []),
    ...(after && read.forwards ? ["zones.primaryCheck.stopsForwards"] : []),
    ...(read.scope === "catalog" ? ["zones.primaryCheck.oneTransport"] : []),
  ]
}

// An `operator` or an `admin` changes the settings, also of a zone that is off. A secondary
// zone is never frozen.
export function canChangeCheck(role: Role | null): boolean {
  return role !== null && canWrite(role)
}

// The inputs of the drawer: the primaries and the pins, one on each line, and the switch.
export type CheckInputs = { primaries: string; pins: string; clientCertificate: boolean }

export function checkInputs({ primaries, pins, clientCertificate }: CheckRead): CheckInputs {
  return { primaries: primaries.join("\n"), pins: (pins ?? []).join("\n"), clientCertificate }
}

// The body of PATCH /api/zones/{id}: empty where nothing changed.
export type CheckBody = {
  primaries?: string[]
  primary_pins?: string[] | null
  primary_client_certificate?: boolean | null
}

// The three settings go together. A null takes its key out of zone.toml. Plain primaries take
// neither pins nor the certificate setting, `false` included, so a save with them sends both as null. A
// zone with plain primaries before and after sends the primaries alone, because the server says what is
// wrong with a primary only in the answer to a body that names no pins.
//
// The server reads a null of a member that takes its primaries from its catalog as the value of the
// catalog, and then can change nothing. So the switch goes as `false`, and where such a member drops
// the pins of its catalog, the body has an empty list, which the server refuses. checkErrors stops that
// before the review, and the empty list guards a save that gets past it.
export function checkBody(read: CheckRead, inputs: CheckInputs): CheckBody {
  const primaries = linesOf(inputs.primaries)
  const written = linesOf(inputs.pins)
  const pins = written.length === 0 ? null : written
  const { clientCertificate } = inputs
  const same =
    sameValue(primaries, read.primaries) && sameValue(pins, read.pins) && clientCertificate === read.clientCertificate
  if (same) return {}
  const plain = !encrypted(primaries)
  if (plain && !encrypted(read.primaries) && pins === null && !clientCertificate) return { primaries }
  return {
    primaries,
    primary_pins: pins ?? (read.scope === "inherits" && read.pins !== null ? [] : null),
    primary_client_certificate: plain && !clientCertificate ? null : clientCertificate,
  }
}

// The most primaries and the most pins of one zone of the server. The schema does not give them.
const MOST_PRIMARIES = 8
const MOST_PINS = 8

export type CheckField = Exclude<CheckPlace, "above">
export type CheckErrors = Partial<Record<CheckField, Phrase>>

// The check before the review: the words under each field that cannot go. The server refuses each
// case too, but where the body names pins, in fixed words that do not say what is wrong.
export function checkErrors(read: CheckRead, inputs: CheckInputs): CheckErrors {
  const primaries = primariesError(read, linesOf(inputs.primaries))
  const pins = pinsError(read, inputs)
  const certificate = inputs.clientCertificate && plainOnly(inputs)
  return {
    ...(primaries === null ? {} : { primaries }),
    ...(pins === null ? {} : { pins }),
    ...(certificate ? { clientCertificate: { key: "zones.newSecondary.plainCertificate", values: {} } } : {}),
  }
}

// The field that takes the focus, the first one with an error.
export function firstError(errors: CheckErrors): CheckField | null {
  return (["primaries", "pins", "clientCertificate"] as const).find((place) => errors[place] !== undefined) ?? null
}

// A member has the transport of its catalog, also with primaries of its own.
function primariesError(read: CheckRead, primaries: readonly string[]): Phrase | null {
  if (primaries.length === 0) return { key: "zones.primaryCheck.noPrimaries", values: {} }
  if (primaries.length > MOST_PRIMARIES) {
    return { key: "zones.primaryCheck.tooManyPrimaries", values: { most: MOST_PRIMARIES } }
  }
  const over = encrypted(primaries)
  if (over && !primaries.every((primary) => ENCRYPTED.test(primary))) {
    return { key: "zones.primaryCheck.mixedPrimaries", values: {} }
  }
  const member = read.scope === "inherits" || read.scope === "apart"
  if (!member || over === encrypted(read.primaries)) return null
  return { key: over ? "zones.primaryCheck.memberPlain" : "zones.primaryCheck.memberEncrypted", values: {} }
}

function pinsError(read: CheckRead, inputs: CheckInputs): Phrase | null {
  const { length } = linesOf(inputs.pins)
  if (length > MOST_PINS) return { key: "zones.primaryCheck.tooManyPins", values: { most: MOST_PINS } }
  if (length > 0 && plainOnly(inputs)) return { key: "zones.newSecondary.plainPins", values: {} }
  if (length === 0 && read.scope === "inherits" && read.pins !== null) {
    return { key: "zones.primaryCheck.memberNeedsPin", values: {} }
  }
  return null
}

// True where the form names primaries, and none of them is over TLS or QUIC.
function plainOnly(inputs: CheckInputs): boolean {
  const primaries = linesOf(inputs.primaries)
  return primaries.length > 0 && !encrypted(primaries)
}

export function checkEdited(read: CheckRead, inputs: CheckInputs): boolean {
  return Object.keys(checkBody(read, inputs)).length > 0
}

// A line of the review. The panel has the lines but the primaries, which stand in the panel of the copy
// above it. `plain` is true where the primaries use plain DNS, so no pin means no check at all.
export type CheckLine =
  | { row: "primaries"; primaries: readonly string[] }
  | { row: "pins"; pins: readonly string[]; plain: boolean }
  | { row: "clientCertificate"; on: boolean }

export function checkLines({ primaries, pins, clientCertificate }: Omit<CheckRead, "scope" | "forwards">): CheckLine[] {
  return [
    { row: "primaries", primaries },
    { row: "pins", pins: pins ?? [], plain: !encrypted(primaries) },
    { row: "clientCertificate", on: clientCertificate },
  ]
}

// The settings that the body changes, each with its old value from the read and its new value.
// After a 409 the old value is that of the other change.
export type CheckChange = { old: CheckLine; new: CheckLine }

export function checkReview(read: CheckRead, body: CheckBody): CheckChange[] {
  const { primary_pins: pins, primary_client_certificate: certificate } = body
  const after = checkLines({
    primaries: body.primaries ?? read.primaries,
    pins: pins === undefined ? read.pins : pins,
    clientCertificate: certificate === undefined ? read.clientCertificate : certificate === true,
  })
  return checkLines(read).flatMap((old, index) => {
    const line = after[index]
    return line === undefined || sameValue(old, line) ? [] : [{ old, new: line }]
  })
}

// The inputs over a new read, such as the read after a 409. A setting that the user did not change
// takes the new value, so a save never sends an old value over the change of another user.
export function checkRebase(opened: CheckRead, read: CheckRead, inputs: CheckInputs): CheckInputs {
  const before = checkInputs(opened)
  const fresh = checkInputs(read)
  return {
    primaries: sameValue(linesOf(inputs.primaries), linesOf(before.primaries)) ? fresh.primaries : inputs.primaries,
    pins: sameValue(linesOf(inputs.pins), linesOf(before.pins)) ? fresh.pins : inputs.pins,
    clientCertificate:
      inputs.clientCertificate === before.clientCertificate ? fresh.clientCertificate : inputs.clientCertificate,
  }
}

// Whether the new read holds another value for a setting that the user changed, so a save of the inputs
// writes over the change of another user.
export function checkClash(opened: CheckRead, read: CheckRead, inputs: CheckInputs): boolean {
  const values = ({ primaries, pins, clientCertificate }: CheckInputs) => [
    linesOf(primaries),
    linesOf(pins),
    clientCertificate,
  ]
  const before = values(checkInputs(opened))
  const now = values(checkInputs(read))
  return values(inputs).some(
    (value, index) =>
      !sameValue(value, before[index]) && !sameValue(value, now[index]) && !sameValue(before[index], now[index]),
  )
}

// Where the drawer shows the words of the server.
export type CheckPlace = "primaries" | "pins" | "clientCertificate" | "above"

export type CheckStep = Exclude<TransfersStep, { kind: "form" }> | { kind: "form"; problem: Problem; place: CheckPlace }

// What the drawer does with an answer: the steps of the transfers, with its own toast, and a
// refusal under the field that its setting names. A replay holds the first refusal in its detail,
// so it shows above the fields.
export function checkStep(outcome: SentOutcome<Applied>, name: string): CheckStep {
  if (outcome.kind === "saved") {
    const { revision } = outcome.answer
    const phrase = { key: "zones.primaryCheck.saved", values: { name, revision } }
    return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
  }
  if (outcome.kind === "refused") {
    return { kind: "form", problem: outcome.problem, place: outcome.replay ? "above" : checkPlace(outcome.problem) }
  }
  const step = transfersStep(outcome, name)
  return step.kind === "form" ? { kind: "form", problem: step.problem, place: "above" } : step
}

// `primaries` and `primary_pins`, and one entry of them, such as `primary_pins[1]`, have a field. In the
// answer to a body that names pins, the server leaves out the setting `primaries`, so that refusal shows
// above the fields.
export function checkPlace({ status, setting }: Problem): CheckPlace {
  if (status !== 422) return "above"
  if (/^primaries(\[\d+\])?$/.test(setting ?? "")) return "primaries"
  if (/^primary_pins(\[\d+\])?$/.test(setting ?? "")) return "pins"
  return setting === "primary_client_certificate" ? "clientCertificate" : "above"
}

// The body of "Give back to catalog": each null takes a key out of the zone.toml of the member, so
// the member takes the three from its catalog again. They go together, because the server refuses
// pins with no primaries beside them.
export type ReturnBody = { primaries: null; primary_pins: null; primary_client_certificate: null }

export const RETURN_BODY: ReturnBody = { primaries: null, primary_pins: null, primary_client_certificate: null }

// The text of the question of "Give back to catalog", one part for each thing that the member loses or
// keeps. Plain primaries have no pins and no certificate setting. With pins of its own, the member can
// go to a weaker check, because its catalog can have no pins. A shared key in the zone.toml of the member
// stays there, and the primaries of the catalog can need another one.
export function returnLines(zone: Pick<ZoneRow, "made_by" | "member" | "replication" | "secondary">): Phrase[] {
  const { secondary } = zone
  const plain = secondary !== undefined && !encrypted(secondary.primaries)
  const first = plain ? "zones.primaryCheck.returnPlain" : "zones.primaryCheck.returnDescription"
  const lines: Phrase[] = [{ key: first, values: { catalog: zone.made_by ?? "" } }]
  if (secondary?.primary_pins != null) lines.push({ key: "zones.primaryCheck.returnWeaker", values: {} })
  const key = zone.replication?.primary_key
  if (key != null && zone.member?.set_here.includes("primary_key") === true)
    lines.push({ key: "zones.primaryCheck.returnKey", values: { key } })
  return lines
}

// What the question of "Give back to catalog" does with the outcome of its send: the steps of
// "Remove from catalog", with its own toast. `catalog` is the id of the secondary catalog zone.
export function returnStep(outcome: SentOutcome<Applied>, name: string, catalog: string): LeaveStep {
  if (outcome.kind !== "saved") return leaveStep(outcome, name, catalog)
  const { revision } = outcome.answer
  const phrase = { key: "zones.primaryCheck.returned", values: { name, catalog, revision } }
  return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
}
