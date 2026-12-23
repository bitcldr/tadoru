// The rules of the panel "Primaries over TLS or QUIC" on the page of a secondary zone: the pins
// that check the primaries, and whether this server shows them its client certificate. Also the
// rules of its drawer: the body of the save, the review, the step after each answer, and the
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

// The two settings, with what the save of a member needs beside them.
// - `pins`: null where the zone names none, so the certificate of a primary is checked by its
//   chain.
// - `scope`: which zones the settings of this zone reach (CheckScope).
export type CheckRead = {
  primaries: string[]
  pins: string[] | null
  clientCertificate: boolean
  scope: CheckScope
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

const encrypted = (primaries: readonly string[]) => primaries.some((primary) => ENCRYPTED.test(primary))

// A secondary zone and a secondary catalog zone read by their id carry `secondary`. A zone with
// plain primaries gets no panel: it has no certificate to check, and the server refuses both
// settings there. The primaries of a zone are all encrypted or all plain.
export function checkRead(zone: Pick<ZoneRow, "kind" | "secondary" | "member">): CheckRead | null {
  const { kind, secondary, member } = zone
  if (secondary === undefined || !copiesZone(kind)) return null
  if (!encrypted(secondary.primaries)) return null
  return {
    primaries: secondary.primaries,
    pins: secondary.primary_pins,
    clientCertificate: secondary.primary_client_certificate,
    scope: scopeOf(kind, member),
  }
}

export function scopeOf(kind: ZoneRow["kind"], member: ZoneRow["member"]): CheckScope {
  if (kind === "secondary_catalog") return "catalog"
  if (member === undefined) return "zone"
  return member.set_here.includes("primaries") ? "apart" : "inherits"
}

// The gray line of a member: where its settings come from. With plain primaries, the line stands alone,
// so it names the primaries and not the two settings. A zone of no catalog has no line.
export function scopeWords(zone: Pick<ZoneRow, "kind" | "secondary" | "member">): string | undefined {
  const plain = checkRead(zone) === null
  switch (scopeOf(zone.kind, zone.member)) {
    case "inherits":
      return plain ? "zones.primaryCheck.fromCatalogPlain" : "zones.primaryCheck.fromCatalog"
    case "apart":
      return plain ? "zones.primaryCheck.ownPlain" : "zones.primaryCheck.ownSettings"
    default:
      return undefined
  }
}

// The ochre line of the form and of the review: what a save does past the two settings.
export const SAVE_LINES: Partial<Record<CheckScope, string>> = {
  inherits: "zones.primaryCheck.leavesCatalog",
  catalog: "zones.primaryCheck.reachesMembers",
}

// An `operator` or an `admin` changes the two settings, also of a zone that is off. A secondary
// zone is never frozen.
export function canChangeCheck(role: Role | null): boolean {
  return role !== null && canWrite(role)
}

// The inputs of the drawer: the pins, one on each line, and the switch.
export type CheckInputs = { pins: string; clientCertificate: boolean }

export function checkInputs({ pins, clientCertificate }: CheckRead): CheckInputs {
  return { pins: (pins ?? []).join("\n"), clientCertificate }
}

// The body of PATCH /api/zones/{id}, with only the settings that changed.
export type CheckBody = {
  primaries?: string[]
  primary_pins?: string[] | null
  primary_client_certificate?: boolean
}

// No pin is null, which takes the key out of zone.toml. A member that takes its primaries from its
// catalog sends all three settings, because the server refuses pins with no primaries beside them.
// There the server reads a null as the value of the catalog, and then changes nothing. So where
// such a member drops the pins of its catalog, the body has an empty list, which the server refuses.
// checkError stops that before the review, and the empty list guards a save that gets past it.
export function checkBody(read: CheckRead, inputs: CheckInputs): CheckBody {
  const written = linesOf(inputs.pins)
  const pins = written.length === 0 ? null : written
  const pinsChanged = !sameValue(pins, read.pins)
  const certificateChanged = inputs.clientCertificate !== read.clientCertificate
  if (!pinsChanged && !certificateChanged) return {}
  if (read.scope === "inherits") {
    return {
      primaries: read.primaries,
      primary_pins: pins ?? (read.pins === null ? null : []),
      primary_client_certificate: inputs.clientCertificate,
    }
  }
  return {
    ...(pinsChanged ? { primary_pins: pins } : {}),
    ...(certificateChanged ? { primary_client_certificate: inputs.clientCertificate } : {}),
  }
}

// The most pins of one list of the server. The schema of `primary_pins` does not give it.
const MOST_PINS = 8

// The check of the pins before the review, or null where they can go. The server refuses both cases
// too, but in fixed words that do not say what is wrong.
export function checkError(read: CheckRead, inputs: CheckInputs): Phrase | null {
  const { length } = linesOf(inputs.pins)
  if (length > MOST_PINS) return { key: "zones.primaryCheck.tooManyPins", values: { most: MOST_PINS } }
  if (length === 0 && read.scope === "inherits" && read.pins !== null) {
    return { key: "zones.primaryCheck.memberNeedsPin", values: {} }
  }
  return null
}

export function checkEdited(read: CheckRead, inputs: CheckInputs): boolean {
  return Object.keys(checkBody(read, inputs)).length > 0
}

// A line of the panel and of the review.
export type CheckLine = { row: "pins"; pins: readonly string[] } | { row: "clientCertificate"; on: boolean }

export function checkLines({ pins, clientCertificate }: Pick<CheckRead, "pins" | "clientCertificate">): CheckLine[] {
  return [
    { row: "pins", pins: pins ?? [] },
    { row: "clientCertificate", on: clientCertificate },
  ]
}

// The settings that the body changes, each with its old value from the read and its new value.
// After a 409 the old value is that of the other change.
export type CheckChange = { old: CheckLine; new: CheckLine }

export function checkReview(read: CheckRead, body: CheckBody): CheckChange[] {
  const { primary_pins: pins, primary_client_certificate: certificate } = body
  const after = checkLines({
    pins: pins === undefined ? read.pins : pins,
    clientCertificate: certificate ?? read.clientCertificate,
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
    pins: sameValue(linesOf(inputs.pins), linesOf(before.pins)) ? fresh.pins : inputs.pins,
    clientCertificate:
      inputs.clientCertificate === before.clientCertificate ? fresh.clientCertificate : inputs.clientCertificate,
  }
}

// Where the drawer shows the words of the server.
export type CheckPlace = "pins" | "clientCertificate" | "above"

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
    return { kind: "form", problem: outcome.problem, place: outcome.replay ? "above" : placeOf(outcome.problem) }
  }
  const step = transfersStep(outcome, name)
  return step.kind === "form" ? { kind: "form", problem: step.problem, place: "above" } : step
}

// `primary_pins` and one pin of it, such as `primary_pins[1]`, are the pins. The drawer has no
// field for any other setting, `primaries` included.
function placeOf({ setting }: Problem): CheckPlace {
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
