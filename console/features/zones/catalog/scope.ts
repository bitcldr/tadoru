// The rules of "Edit" of the panel "Members" of a secondary catalog: the names at or below which the
// catalog makes its members, and the most members that it makes. The body of the save, the review
// with what the save does to the members of now, the step after each answer, and the inputs over a
// new read. The component calls `t`, so this file gives keys of common.json and no English.
import type { Problem } from "../../../lib/api/problem.ts"
import type { Applied } from "../../../lib/api/settings.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { sameValue } from "../../../lib/drafts/values.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { wholeOrEmpty } from "../add.ts"
import { linesOf, type TransfersStep, transfersStep } from "../transfers/transfers.ts"
import { insideZone } from "../view.ts"
import type { MadeMembers } from "./made-members.ts"

// The two settings, the names of the members of now, and the zones that the server answers itself.
export type ScopeRead = { names: string[]; limit: number; members: string[]; builtIn: string[] }

export function scopeRead({
  names,
  limit,
  rows,
  builtIn,
}: Pick<MadeMembers, "names" | "limit" | "rows" | "builtIn">): ScopeRead {
  return { names, limit, members: rows.map((row) => row.name), builtIn }
}

// What the server takes where zone.toml has no max_members. The help of the field names it.
const DEFAULT_LIMIT = 50

export type ScopeInputs = { names: string; limit: string }

export function scopeInputs({ names, limit }: ScopeRead): ScopeInputs {
  return { names: names.join("\n"), limit: String(limit) }
}

// The body of PATCH /api/zones/{id}, with the settings that changed alone. A null takes the limit out
// of zone.toml. An empty list of names goes as it is, and the server refuses it.
export type ScopeBody = { member_names?: string[]; max_members?: number | null }

export function scopeBody(read: ScopeRead, inputs: ScopeInputs): ScopeBody {
  const names = linesOf(inputs.names)
  const text = inputs.limit.trim()
  const limit = text === "" ? null : Number(text)
  return {
    ...(sameValue(names, read.names) ? {} : { member_names: names }),
    ...((limit ?? DEFAULT_LIMIT) === read.limit ? {} : { max_members: limit }),
  }
}

export type ScopeField = "names" | "limit"

// The one check before the review: the body cannot hold a limit that is no whole number. The server
// checks the rest as the review opens.
export function limitError(inputs: ScopeInputs): Phrase | null {
  return wholeOrEmpty(inputs.limit) ? null : { key: "zones.newSecondaryCatalog.maxMembersNumber", values: {} }
}

export function scopeEdited(read: ScopeRead, inputs: ScopeInputs): boolean {
  return limitError(inputs) !== null || Object.keys(scopeBody(read, inputs)).length > 0
}

export type ScopeLine = { row: "names"; names: readonly string[] } | { row: "limit"; limit: number }
export type ScopeChange = { old: ScopeLine; new: ScopeLine }

// The settings that the body changes. After a 409 the old value is that of the other change.
export function scopeReview(read: ScopeRead, body: ScopeBody): ScopeChange[] {
  const { member_names: names, max_members: limit } = body
  return [
    ...(names === undefined || sameValue(names, read.names)
      ? []
      : [{ old: { row: "names", names: read.names }, new: { row: "names", names } } satisfies ScopeChange]),
    ...(limit === undefined || (limit ?? DEFAULT_LIMIT) === read.limit
      ? []
      : [
          {
            old: { row: "limit", limit: read.limit },
            new: { row: "limit", limit: limit ?? DEFAULT_LIMIT },
          } satisfies ScopeChange,
        ]),
  ]
}

const EVERY_NAME = "."

// Why the names do not keep the member: null where none of them is at or above it, or the zone that
// the server answers itself and that the member is in or above. A member in such a zone needs one of
// those names in the zone too, and no name keeps a member above one. Undefined where the member stays.
function lossOf(member: string, names: readonly string[], builtIn: readonly string[]): string | null | undefined {
  const above = names.filter((name) => name === EVERY_NAME || insideZone(member, name))
  if (above.length === 0) return null
  return builtIn.find((zone) =>
    insideZone(member, zone) ? !above.some((name) => insideZone(name, zone)) : insideZone(zone, member),
  )
}

// The ochre lines of the review: what the save does to the members of now.
// - The next sync deletes each member that the names do not keep, also where the list of
//   the primary still has it. The words name the limit, because a sync that would end past it with
//   more members than before deletes none either.
// - A sync that deletes at least 3 members, and more than half of them, waits for a release.
// - Where a name is at or above such a member, a line says that the server can answer its zone itself,
//   and names the zone of the first one. The count then gives no name as the reason, because the
//   member is at or below one.
// - A lower limit deletes no member. A sync that would end past the limit with more members than
//   before changes nothing.
// - A dot takes every name. The server says so in its log alone, not in the answer to the check.
export function scopeLines(read: ScopeRead, body: ScopeBody): Phrase[] {
  const names = body.member_names ?? read.names
  const every = names.includes(EVERY_NAME)
  const losses =
    body.member_names === undefined
      ? []
      : read.members.map((member) => lossOf(member, names, read.builtIn)).filter((loss) => loss !== undefined)
  const deletes = losses.length
  const zone = losses.find((loss) => loss !== null)
  const left = read.members.length - deletes
  const limit = body.max_members === undefined ? null : (body.max_members ?? DEFAULT_LIMIT)
  return [
    ...(every && !read.names.includes(EVERY_NAME) ? [{ key: "zones.made.everyName", values: {} }] : []),
    ...(deletes > 0
      ? [{ key: `zones.made.scope.${zone === undefined ? "deletes" : "deletesNotKept"}`, values: { count: deletes } }]
      : []),
    ...(deletes >= 3 && deletes * 2 > read.members.length ? [{ key: "zones.made.scope.waits", values: {} }] : []),
    ...(zone === undefined ? [] : [{ key: "zones.made.scope.builtIn", values: { zone } }]),
    ...(limit !== null && left > limit ? [{ key: "zones.made.scope.overLimit", values: { count: left } }] : []),
  ]
}

// The inputs over a new read, such as the read after a 409. A setting that the user did not change
// takes the new value, so a save never sends an old value over the change of another user. Where the
// setting did not move, the text stays as typed, with its empty lines.
export function scopeRebase(opened: ScopeRead, read: ScopeRead, inputs: ScopeInputs): ScopeInputs {
  const fresh = scopeInputs(read)
  const untouched = {
    names: sameValue(linesOf(inputs.names), opened.names),
    limit: inputs.limit.trim() === scopeInputs(opened).limit,
  }
  return {
    names: !sameValue(read.names, opened.names) && untouched.names ? fresh.names : inputs.names,
    limit: read.limit !== opened.limit && untouched.limit ? fresh.limit : inputs.limit,
  }
}

// Whether the new read holds another value for a setting that the user changed, so a save of the inputs
// writes over the change of another user.
export function scopeClash(opened: ScopeRead, read: ScopeRead, inputs: ScopeInputs): boolean {
  const before = scopeBody(opened, inputs)
  const now = scopeBody(read, inputs)
  return (
    (before.member_names !== undefined && now.member_names !== undefined && !sameValue(opened.names, read.names)) ||
    (inputs.limit.trim() !== scopeInputs(opened).limit &&
      inputs.limit.trim() !== scopeInputs(read).limit &&
      opened.limit !== read.limit)
  )
}

export type ScopePlace = ScopeField | "above"

export type ScopeStep = Exclude<TransfersStep, { kind: "form" }> | { kind: "form"; problem: Problem; place: ScopePlace }

// What the drawer does with an answer: the steps of the transfers, with its own toast, and a refusal
// under the field that its setting names. A replay holds the first refusal in its detail, so it
// shows above the fields.
export function scopeStep(outcome: SentOutcome<Applied>, name: string): ScopeStep {
  if (outcome.kind === "saved") {
    const { revision } = outcome.answer
    const phrase = { key: "zones.made.scope.saved", values: { name, revision } }
    return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
  }
  if (outcome.kind === "refused") {
    return { kind: "form", problem: outcome.problem, place: outcome.replay ? "above" : scopePlace(outcome.problem) }
  }
  const step = transfersStep(outcome, name)
  return step.kind === "form" ? { kind: "form", problem: step.problem, place: "above" } : step
}

// `member_names` and one entry of it, such as `member_names[1]`, and `max_members` have a field.
export function scopePlace({ status, setting }: Problem): ScopePlace {
  if (status !== 422) return "above"
  if (/^member_names(\[\d+\])?$/.test(setting ?? "")) return "names"
  return setting === "max_members" ? "limit" : "above"
}
