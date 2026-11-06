// The rules of the panel "NS records" on the page of one primary zone: the
// lifetime of a new NS set of the zone, and where that value comes from.
// Also the rules of its drawer: the check of the field, the body of the
// save, the review, the step after each answer, and the inputs over a new
// read. The save and the key rule are those of the transfers
// (transfersStep and transfersPendingAfter of transfers.ts). The component
// calls `t`, so this file gives keys of common.json and no English. The
// design is in docs/06-serve/01-zones.md, under "The NS records of a zone".
import { hasField } from "../../lib/api/capabilities.ts"
import type { OpenApiDocument } from "../../lib/api/openapi.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Applied } from "../../lib/api/settings.ts"
import type { NsTtlRow, ZoneRow } from "../../lib/api/zones.ts"
import { rulesOf } from "../../lib/drafts/rules.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { type TransfersStep, transfersStep } from "./transfers.ts"

// The row of the panel. The schema decides it, not the read (ADR-013), and
// a primary zone read by its id carries `ns_ttl`. A stub has none, so it
// gets no panel.
export function nsTtlRow(spec: OpenApiDocument, zone: Pick<ZoneRow, "ns_ttl">): NsTtlRow | null {
  if (!hasField(spec, "ZoneRow", "ns_ttl")) return null
  return zone.ns_ttl ?? null
}

// The value of the zone.toml of the zone, or "Not set" where the zone
// inherits it.
export function nsTtlValue(set: number | null): Phrase {
  return set === null ? { key: "settings.notSet", values: {} } : { key: "zones.nsTtl.seconds", values: { count: set } }
}

// The line under the value: the lifetime in force, from the zone itself, or
// from the chain of the server: `ns_ttl` of [zones], else the `default_ttl`
// of the zone, else that of [zones]. The read does not say which link of
// the chain gives it, so the line names the two places.
export function inForceLine(row: NsTtlRow): Phrase {
  const key = row.set === null ? "zones.nsTtl.inForceInherited" : "zones.nsTtl.inForceOwn"
  return { key, values: { count: row.in_force } }
}

// The text of the field. An empty text is "Not set": the save takes the key
// out of zone.toml, so the zone inherits the value.
export function nsTtlInput(set: number | null): string {
  return set === null ? "" : String(set)
}

// The range of the value. zone.toml takes the limits of [zones], so they
// are those of `zones.ns_ttl` in ServerPatch (ADR-031). A limit that the
// schema does not give is left to the server.
export type NsTtlLimits = { least?: number; most?: number }

export function nsTtlLimits(spec: OpenApiDocument): NsTtlLimits {
  const rules = rulesOf(spec, "server").get("zones.ns_ttl")
  const limits: NsTtlLimits = {}
  if (rules?.least !== undefined) limits.least = rules.least
  if (rules?.most !== undefined) limits.most = rules.most
  return limits
}

const WHOLE = /^-?\d+$/

type Parsed = { ok: true; value: number | null } | { ok: false; problem: Phrase }

function parse(input: string, limits: NsTtlLimits): Parsed {
  const text = input.trim()
  if (text === "") return { ok: true, value: null }
  if (!WHOLE.test(text)) return { ok: false, problem: { key: "settings.wholeNumber", values: {} } }
  // A number past 2^53 - 1 loses its last digits in JSON.
  const value = Number(text)
  if (!Number.isSafeInteger(value)) return { ok: false, problem: { key: "settings.wholeTooLarge", values: {} } }
  const { least, most } = limits
  if ((least !== undefined && value < least) || (most !== undefined && value > most)) {
    return { ok: false, problem: { key: "zones.nsTtl.range", values: { least: least ?? 0, most: most ?? value } } }
  }
  return { ok: true, value }
}

// The check before the review, or null where the text can go.
export function nsTtlError(input: string, limits: NsTtlLimits): Phrase | null {
  const parsed = parse(input, limits)
  return parsed.ok ? null : parsed.problem
}

// The body of PATCH /api/zones/{id}: the new value, null to take the key
// out, or no key where the value stays. A text that does not read gives no
// key, because the check stops it before the review.
export type NsTtlBody = { ns_ttl?: number | null }

export function nsTtlBody(read: NsTtlRow, input: string): NsTtlBody {
  const parsed = parse(input, {})
  if (!parsed.ok || parsed.value === read.set) return {}
  return { ns_ttl: parsed.value }
}

// True where the value of the text differs from the read, or where the
// text does not read, so the check can name it. A value that the user takes
// back is no change (ADR-049.4), also in another text, such as 03600 over a
// read of 3600.
export function nsTtlEdited(read: NsTtlRow, input: string): boolean {
  if (!parse(input, {}).ok) return true
  return Object.hasOwn(nsTtlBody(read, input), "ns_ttl")
}

// The line of the review: the old value of the read and the new value of
// the body. After a 409 the old value is that of the other change (ADR-051).
// After an unknown outcome, the body that went can hold the value of the new
// read, and the review then gives no line, as that of the transfers does.
// The save still sends the body again.
export type NsTtlChange = { old: number | null; new: number | null }

export function nsTtlReview(read: NsTtlRow, body: NsTtlBody): NsTtlChange | null {
  if (body.ns_ttl === undefined || body.ns_ttl === read.set) return null
  return { old: read.set, new: body.ns_ttl }
}

// The text over a new read, such as the read after a 409. A field that the
// user did not change takes the new value, so a save never sends back an
// old value over the change of another user (ADR-051).
export function nsTtlRebase(opened: NsTtlRow, read: NsTtlRow, input: string): string {
  return nsTtlEdited(opened, input) ? input : nsTtlInput(read.set)
}

// The body that "Save changes" sends. After an unknown outcome, `sent` goes
// again as it was, so its key gets the first answer (ADR-038.3).
export function nsTtlSaveBody(read: NsTtlRow, input: string, sent: NsTtlBody | null): NsTtlBody {
  return sent ?? nsTtlBody(read, input)
}

// What the drawer does with an answer: the steps of the transfers, with its
// own toast, and a refusal of `ns_ttl` under the field. A replay holds the
// first refusal in its detail, so it shows above the field.
export type NsTtlStep = Exclude<TransfersStep, { kind: "form" }> | { kind: "form"; problem: Problem; onField: boolean }

export function nsTtlStep(outcome: SentOutcome<Applied>, name: string): NsTtlStep {
  if (outcome.kind === "saved") {
    const { revision } = outcome.answer
    const phrase = { key: "zones.nsTtl.saved", values: { name, revision } }
    return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
  }
  if (outcome.kind === "refused") {
    const { problem, replay } = outcome
    return { kind: "form", problem, onField: !replay && problem.setting === "ns_ttl" }
  }
  const step = transfersStep(outcome, name)
  return step.kind === "form" ? { kind: "form", problem: step.problem, onField: false } : step
}
