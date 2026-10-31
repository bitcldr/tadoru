// What a page shows after a change of a zone: the field of a refusal, the
// toast, and whether the page reads again. The design is in
// docs/06-serve/01-zones.md, under "The outcome of a change". The component
// calls `t`, so this file gives keys of common.json and the problem of the
// server.
import type { Problem } from "../../lib/api/problem.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"

export type ZoneAction = "add" | "remove" | "turnOff" | "turnOn" | "freeze" | "thaw" | "replace"

// The field of the Add dialog that the server names.
export type ZoneField = "id"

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

// The field of the Add dialog that a problem belongs to: Id for `zone-exists`.
// The server sets no `setting` on the other refusals of an add, so every other
// problem gives null and shows above the fields.
export function fieldOfZoneProblem(problem: Problem): ZoneField | null {
  return problem.type === ZONE_EXISTS ? "id" : null
}

// What the page shows for the outcome of `action`. `name` is the name of the
// zone, for the toasts.
export function zoneOutcome(action: ZoneAction, outcome: SentOutcome<unknown>, name: string): ZoneResult {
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
      return refused(action, outcome.problem)
    case "failed":
      return failed(action, outcome.problem, name)
  }
}

function toastFailed(problem: Problem): ZoneResult {
  return { kind: "toast", notice: { kind: "failed", problem }, reload: false }
}

// A 422, or the replay of a first refusal, which holds the first one.
function refused(action: ZoneAction, problem: Problem): ZoneResult {
  if (action === "add" || action === "thaw" || action === "replace") return { kind: "form", problem }
  return toastFailed(problem)
}

// A 409 or a 404 that the sequence does not know, and any other failure.
function failed(action: ZoneAction, problem: Problem, name: string): ZoneResult {
  if (action === "add") {
    return problem.type === ZONE_EXISTS ? { kind: "field", field: "id", problem } : { kind: "form", problem }
  }
  const turn = action === "remove" || action === "turnOff" || action === "turnOn" || action === "replace"
  if (turn && problem.status === 409 && problem.type === ZONE_FROZEN) {
    return {
      kind: "toast",
      notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
      reload: false,
    }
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
