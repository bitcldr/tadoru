// The rules of the panel "Zone defaults" on the page of one primary zone: the
// lifetime of a new record, the lifetime of a new NS set, and how the serial
// moves, each with the place that its value comes from. Also the rules of its
// drawer: the checks of the fields, the body of the save, the review, the step
// after each answer, and the inputs over a new read. The save and the key rule
// are those of the transfers (transfersStep and transfersPendingAfter of
// transfers.ts). The component calls `t`, so this file gives keys of
// common.json and no English.
import type { OpenApiDocument } from "../../lib/api/openapi.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Applied } from "../../lib/api/settings.ts"
import type { DefaultTtlRow, SerialScheme, SerialSchemeRow, ZoneRow } from "../../lib/api/zones.ts"
import { rulesOf } from "../../lib/drafts/rules.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { type TransfersStep, transfersStep } from "./transfers/transfers.ts"

// The settings of the panel, by their keys of zone.toml, which are the keys of
// PATCH, in the order of the panel. The read names the scheme `serial_scheme`,
// because `serial` of the read is the serial number.
export type DefaultsKey = "default_ttl" | "ns_ttl" | "serial"
export type TtlKey = Exclude<DefaultsKey, "serial">

export const DEFAULTS_KEYS: readonly DefaultsKey[] = ["default_ttl", "ns_ttl", "serial"]

// The rows of a read. The page gives the zone itself, so a read that changed
// nothing is the same object.
export type DefaultsRead = Pick<ZoneRow, "default_ttl" | "ns_ttl" | "serial_scheme">

// A lifetime in seconds: that of zone.toml or null, and the one in force.
export type TtlRow = DefaultTtlRow

// The settings that the panel shows, or none for a zone of another kind. A
// setting that the read does not carry has no row.
export function defaultsKeys(zone: Pick<ZoneRow, "kind"> & DefaultsRead): readonly DefaultsKey[] {
  if (zone.kind !== "primary") return []
  return DEFAULTS_KEYS.filter((key) => rowOf(zone, key) !== undefined)
}

function rowOf(read: DefaultsRead, key: DefaultsKey): TtlRow | SerialSchemeRow | undefined {
  return key === "serial" ? read.serial_scheme : read[key]
}

// The label of each setting. The DNS settings use the same words.
export const DEFAULTS_LABELS = {
  default_ttl: "zones.defaults.defaultTtl",
  ns_ttl: "zones.nsTtl.label",
  serial: "zones.serialScheme",
} as const satisfies Record<DefaultsKey, string>

export const DEFAULTS_HELP = {
  default_ttl: "zones.defaults.defaultTtlHelp",
  ns_ttl: "zones.nsTtl.help",
  serial: "zones.serialSchemeHelp",
} as const satisfies Record<DefaultsKey, string>

// A value of the zone.toml of the zone, or "Not set" where the zone inherits
// it. A scheme is a word of zone.toml, so it shows as it is.
export function defaultsValue(set: number | string | null | undefined): Phrase {
  if (set === null || set === undefined) return { key: "settings.notSet", values: {} }
  if (typeof set === "string") return { key: "zones.defaults.scheme", values: { scheme: set } }
  return { key: "zones.nsTtl.seconds", values: { count: set } }
}

// The value of one setting in the zone.toml of a read.
export function setOf(read: DefaultsRead, key: DefaultsKey): number | string | null {
  return rowOf(read, key)?.set ?? null
}

// The line under the value: the value in force, from the zone itself or from
// the DNS settings. The lifetime of the NS records has one more link in its
// chain, the default time to live of the zone, and the read does not say which
// link gives it, so its line names the two places.
export function inForceLine(read: DefaultsRead, key: DefaultsKey): Phrase | null {
  const row = rowOf(read, key)
  if (row === undefined) return null
  if (typeof row.in_force === "string") {
    const words = row.set === null ? "zones.defaults.schemeInherited" : "zones.defaults.schemeOwn"
    return { key: words, values: { scheme: row.in_force } }
  }
  const inherited = key === "ns_ttl" ? "zones.nsTtl.inForceInherited" : "zones.defaults.inForceDns"
  return { key: row.set === null ? inherited : "zones.nsTtl.inForceOwn", values: { count: row.in_force } }
}

// The inputs of the drawer. An empty text and the scheme "default" are "Not
// set": the save takes the key out of zone.toml, so the zone inherits.
export type DefaultsInputs = { default_ttl: string; ns_ttl: string; serial: "default" | SerialScheme }

export function defaultsInputs(read: DefaultsRead): DefaultsInputs {
  const text = (row: TtlRow | undefined) => String(row?.set ?? "")
  return {
    default_ttl: text(read.default_ttl),
    ns_ttl: text(read.ns_ttl),
    serial: read.serial_scheme?.set ?? "default",
  }
}

// The range of a lifetime. zone.toml takes the limits of [zones], so they
// are those of `zones.default_ttl` and `zones.ns_ttl` in ServerPatch. A limit
// that the schema does not give is left to the server.
export type TtlLimits = { least?: number; most?: number }
export type DefaultsLimits = Record<TtlKey, TtlLimits>

export function defaultsLimits(spec: OpenApiDocument): DefaultsLimits {
  const book = rulesOf(spec, "server")
  const limitsOf = (key: TtlKey) => {
    const rules = book.get(`zones.${key}`)
    const limits: TtlLimits = {}
    if (rules?.least !== undefined) limits.least = rules.least
    if (rules?.most !== undefined) limits.most = rules.most
    return limits
  }
  return { default_ttl: limitsOf("default_ttl"), ns_ttl: limitsOf("ns_ttl") }
}

const WHOLE = /^-?\d+$/

type Parsed = { ok: true; value: number | null } | { ok: false; problem: Phrase }

function parse(input: string, limits: TtlLimits): Parsed {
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

// The checks before the review, by setting. A scheme is a choice of the form,
// so it needs none.
export type DefaultsErrors = Partial<Record<TtlKey, Phrase>>

export function defaultsErrors(inputs: DefaultsInputs, limits: DefaultsLimits): DefaultsErrors {
  const errors: DefaultsErrors = {}
  for (const key of ["default_ttl", "ns_ttl"] as const) {
    const parsed = parse(inputs[key], limits[key])
    if (!parsed.ok) errors[key] = parsed.problem
  }
  return errors
}

// The body of PATCH /api/zones/{id}: each new value, null to take a key out,
// and no key where the value stays. A text that does not read gives no key,
// because the check stops it before the review.
export type DefaultsBody = { default_ttl?: number | null; ns_ttl?: number | null; serial?: SerialScheme | null }

export function defaultsBody(read: DefaultsRead, inputs: DefaultsInputs): DefaultsBody {
  const body: DefaultsBody = {}
  for (const key of ["default_ttl", "ns_ttl"] as const) {
    const parsed = parse(inputs[key], {})
    if (parsed.ok && parsed.value !== setOf(read, key)) body[key] = parsed.value
  }
  const serial = inputs.serial === "default" ? null : inputs.serial
  if (serial !== setOf(read, "serial")) body.serial = serial
  return body
}

// True where a value of the inputs differs from the read, or where a text does
// not read, so the check can name it. A value that the user takes back is no
// change, also in another text, such as 03600 over a read of 3600.
export function defaultsEdited(read: DefaultsRead, inputs: DefaultsInputs): boolean {
  if (Object.keys(defaultsErrors(inputs, { default_ttl: {}, ns_ttl: {} })).length > 0) return true
  return Object.keys(defaultsBody(read, inputs)).length > 0
}

// The lines of the review: the old value of the read and the new value of the
// body. After a 409 the old value is that of the other change. After an
// unknown outcome, the body that went can hold the value of the new read, and
// the review then gives no line for it. The save still sends the body again.
export type DefaultsChange = { key: DefaultsKey; old: Phrase; new: Phrase }

export function defaultsReview(read: DefaultsRead, body: DefaultsBody): DefaultsChange[] {
  return DEFAULTS_KEYS.flatMap((key) => {
    const next = body[key]
    const old = setOf(read, key)
    return next === undefined || next === old ? [] : [{ key, old: defaultsValue(old), new: defaultsValue(next) }]
  })
}

// True where the body gives the zone another serial scheme than the one in force. A new scheme can
// move the serial far at the next change, and a serial never goes back, so the review says it. `dns`
// is the scheme of the DNS settings, which a null takes. A scheme that the console did not read counts
// as another one.
export function schemeMoves(read: DefaultsRead, body: DefaultsBody, dns: SerialScheme | null | undefined): boolean {
  if (body.serial === undefined) return false
  return (body.serial ?? dns) !== read.serial_scheme?.in_force
}

// The inputs over a new read, such as the read after a 409. A field that the
// user did not change takes the new value, so a save never sends back an old
// value over the change of another user.
export function defaultsRebase(opened: DefaultsRead, read: DefaultsRead, inputs: DefaultsInputs): DefaultsInputs {
  const changed = defaultsBody(opened, inputs)
  const unread = defaultsErrors(inputs, { default_ttl: {}, ns_ttl: {} })
  const fresh = defaultsInputs(read)
  const keeps = (key: DefaultsKey) => Object.hasOwn(changed, key) || Object.hasOwn(unread, key)
  return {
    default_ttl: keeps("default_ttl") ? inputs.default_ttl : fresh.default_ttl,
    ns_ttl: keeps("ns_ttl") ? inputs.ns_ttl : fresh.ns_ttl,
    serial: keeps("serial") ? inputs.serial : fresh.serial,
  }
}

// Whether the new read holds another value for a setting that the user changed, so a save of the inputs
// writes over the change of another user.
export function defaultsClash(opened: DefaultsRead, read: DefaultsRead, inputs: DefaultsInputs): boolean {
  const before = defaultsInputs(opened)
  const now = defaultsInputs(read)
  return (["default_ttl", "ns_ttl", "serial"] as const).some(
    (key) => inputs[key] !== before[key] && inputs[key] !== now[key] && before[key] !== now[key],
  )
}

// The body that "Save changes" sends. After an unknown outcome, `sent` goes
// again as it was, so its key gets the first answer.
export function defaultsSaveBody(read: DefaultsRead, inputs: DefaultsInputs, sent: DefaultsBody | null): DefaultsBody {
  return sent ?? defaultsBody(read, inputs)
}

// What the drawer does with an answer: the steps of the transfers, with its
// own toast. A refusal of one of its settings has `field`, and shows under it.
// A replay holds the first refusal in its detail, so it shows above the
// fields, as every other refusal does. `onField` says whether `field` is
// there: the step of the panel "Expiry times", which has one field, holds it
// alone, and one save serves both panels.
export type NsTtlStep =
  Exclude<TransfersStep, { kind: "form" }> | { kind: "form"; problem: Problem; onField: boolean; field?: DefaultsKey }

export function nsTtlStep(outcome: SentOutcome<Applied>, name: string): NsTtlStep {
  if (outcome.kind === "saved") {
    const { revision } = outcome.answer
    const phrase = { key: "zones.defaults.saved", values: { name, revision } }
    return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
  }
  if (outcome.kind === "refused") {
    const { problem, replay } = outcome
    const field = replay ? undefined : DEFAULTS_KEYS.find((key) => key === problem.setting)
    return { kind: "form", problem, onField: field !== undefined, ...(field === undefined ? {} : { field }) }
  }
  const step = transfersStep(outcome, name)
  return step.kind === "form" ? { kind: "form", problem: step.problem, onField: false } : step
}
