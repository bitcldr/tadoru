// What a page shows after a change of a zone: the field of a refusal, the
// toast, and whether the page reads again. The component calls `t`, so
// this file gives keys of common.json and the problem of the server.
import type { Problem } from "../../lib/api/problem.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"

export type ZoneAction = "add" | "remove" | "turnOff" | "turnOn" | "freeze" | "thaw" | "replace"

// The field of the Add dialog that the server names.
export type ZoneField = "id" | "name"

export type ZoneResult =
  // The change landed. The page shows its own toast, which needs the answer.
  | { kind: "saved" }
  // The words of the server under the Id field of the Add dialog.
  | { kind: "field"; field: ZoneField; problem: Problem }
  // The words of the server above the fields of the Add dialog, or in the
  // Thaw or the Replace dialog.
  | { kind: "form"; problem: Problem }
  // The line of a form. The same action sends the same key.
  | { kind: "unknown"; problem: Problem }
  // No zone has this id: another change removed it. The notice is the toast
  // "{{name}} is gone". The list reads again, and the page goes back to the list.
  | { kind: "gone"; notice: Notice }
  // A toast, and a read of the list or of the zone where `reload` is true.
  | { kind: "toast"; notice: Notice; reload: boolean }
  // The list or the zone reads again, and the dialog keeps its values.
  | { kind: "reload" }
  | { kind: "aborted" }

const ZONE_EXISTS = "/problems/zone-exists"
const ZONE_FROZEN = "/problems/zone-frozen"
const ZONE_NOT_FROZEN = "/problems/zone-not-frozen"
const CATALOG_IN_USE = "/problems/catalog-in-use"

// The zones that the toast of a catalog zone in use names by their names.
// The rest it counts.
const IN_USE_NAMED = 3

// The field of the Add dialog that a problem belongs to: Id for `zone-exists`
// and for the setting `id`, and Name for the setting `name`, which the server
// names for the name of a catalog zone. Every other problem gives null and
// shows above the fields.
export function fieldOfZoneProblem(problem: Problem): ZoneField | null {
  if (problem.type === ZONE_EXISTS || problem.setting === "id") return "id"
  return problem.setting === "name" ? "name" : null
}

// What the page shows for the outcome of `action`. `name` is the name of the
// zone, for the toasts. `names` gives the name of a zone by its id, with no
// final dot, for the zones that a catalog zone in use names.
export function zoneOutcome(
  action: ZoneAction,
  outcome: SentOutcome<unknown>,
  name: string,
  names: ReadonlyMap<string, string> = new Map(),
): ZoneResult {
  switch (outcome.kind) {
    case "saved":
      return { kind: "saved" }
    case "aborted":
      return { kind: "aborted" }
    case "unknown":
      return { kind: "unknown", problem: outcome.problem }
    case "conflict":
      return { kind: "reload" }
    case "refused":
      return refused(action, outcome.problem, outcome.replay)
    case "failed":
      return failed(action, outcome.problem, name, names)
  }
}

function toastFailed(problem: Problem): ZoneResult {
  return { kind: "toast", notice: { kind: "failed", problem }, reload: false }
}

// A 422, or the replay of a first refusal, which holds the first one. A
// replay shows above the fields, never at the place of the first refusal.
function refused(action: ZoneAction, problem: Problem, replay: boolean): ZoneResult {
  const field = action === "add" && !replay ? fieldOfZoneProblem(problem) : null
  if (field !== null) return { kind: "field", field, problem }
  if (action === "add" || action === "thaw" || action === "replace") return { kind: "form", problem }
  return toastFailed(problem)
}

// A 409 or a 404 that the sequence does not know, and any other failure.
function failed(action: ZoneAction, problem: Problem, name: string, names: ReadonlyMap<string, string>): ZoneResult {
  if (action === "add") {
    const field = fieldOfZoneProblem(problem)
    return field === null ? { kind: "form", problem } : { kind: "field", field, problem }
  }
  const turn = action === "remove" || action === "turnOff" || action === "turnOn" || action === "replace"
  if (turn && problem.status === 409 && problem.type === ZONE_FROZEN) {
    return {
      kind: "toast",
      notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
      reload: false,
    }
  }
  if (action === "remove" && problem.status === 409 && problem.type === CATALOG_IN_USE && problem.zones) {
    return { kind: "toast", notice: inUseNotice(name, problem.zones, names), reload: false }
  }
  if (problem.status === 404) {
    return { kind: "gone", notice: { kind: "info", phrase: { key: "zones.gone", values: { name } } } }
  }
  if (action === "freeze" && problem.status === 409 && problem.type === ZONE_FROZEN) {
    return {
      kind: "toast",
      notice: { kind: "info", phrase: { key: "zones.frozenFirst", values: { name } } },
      reload: true,
    }
  }
  if (action === "thaw" && problem.status === 409 && problem.type === ZONE_NOT_FROZEN) {
    return {
      kind: "toast",
      notice: { kind: "info", phrase: { key: "zones.thawedFirst", values: { name } } },
      reload: true,
    }
  }
  return toastFailed(problem)
}

// The toast of a removal of a catalog zone that zones name: the first three by
// their names, an id with no name as itself, and a count of the rest. Up to
// three zones, the count is of the zones, so one zone gets its own words. The
// change read the list or the zone again already, so the toast reads nothing.
export function inUseNotice(name: string, zones: readonly string[], names: ReadonlyMap<string, string>): Notice {
  const named = zones.slice(0, IN_USE_NAMED).map((id) => names.get(id) ?? id)
  const more = zones.length - named.length
  const values = { name, zones: named.join(", "), count: more > 0 ? more : zones.length }
  const key = more > 0 ? "zones.catalog.inUseMore" : "zones.catalog.inUse"
  return { kind: "failedPhrase", phrase: { key, values } }
}
