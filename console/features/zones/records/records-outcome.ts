// What the page of a zone does after a save of its records draft, and the key
// rule of that route. The route keeps its refusals under the key, so the key
// stays only where the server kept nothing. The component calls `t`, so this
// file gives keys of common.json and the problem of the server.
import type { Problem } from "../../../lib/api/problem.ts"
import type { RecordChange, RecordsChanged } from "../../../lib/api/zones.ts"
import type { Notice } from "../../../lib/feedback/toast.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import type { Pending } from "../../../lib/drafts/draft.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { editOfProblem, type Origin } from "./records-draft.ts"

export type RecordsStep =
  // The change landed, or every line was in effect. The draft empties, and
  // the zone and its records read again. `tone` is the kind of the toast.
  | { kind: "saved"; tone: "saved" | "info"; phrase: Phrase; description: Phrase | null }
  // The review stays open with the words of the server, or with the line of
  // no answer. `edit` is the id of the change that the problem names.
  | { kind: "review"; problem: Problem; edit: string | null; unknown: boolean }
  // The records changed since their read. The review closes, the records read
  // again, and the draft stays, with a line that says so.
  | { kind: "moved" }
  // No zone has this id. The page shows the toast and goes back to the list.
  | { kind: "gone"; notice: Notice }
  // A toast. The draft stays. `reload` reads the zone and its records again,
  // or the records alone.
  | { kind: "toast"; notice: Notice; reload: "zone" | "records" | null }
  | { kind: "aborted" }

const VERSION_MOVED = "/problems/version-moved"
const ZONE_FROZEN = "/problems/zone-frozen"
const RECOVERY_OWED = "/problems/recovery-owed"

// The 500s of a change that did not land, or whose outcome is not known. A
// read again then shows what landed, and a save under a new key is safe,
// because a line that landed reads in_effect.
const NOT_LANDED = new Set([
  "/problems/not-in-journal",
  "/problems/unknown",
  "/problems/append-refused",
  "/problems/unreplayable",
])

// The statuses of an answer that the server keeps under no key: no answer
// (0), a slow body (408), a full quota (429), and a server that cannot take
// the change now (503). The save of the transfers of a zone uses it too.
export const KEPT_NOWHERE: ReadonlySet<number> = new Set([0, 408, 429, 503])

// What the page shows for the outcome of a save. `origins` come from the
// body of the save, so a refusal finds the change of its line.
export function recordsStep(
  outcome: SentOutcome<RecordsChanged>,
  name: string,
  origins: readonly Origin[],
): RecordsStep {
  switch (outcome.kind) {
    case "saved":
      return savedStep(outcome.answer, name)
    case "aborted":
      return { kind: "aborted" }
    case "unknown":
      return { kind: "review", problem: outcome.problem, edit: null, unknown: true }
    case "refused":
      return review(outcome.problem, origins)
    case "conflict":
      return toast(outcome.problem, null)
    case "failed":
      return failedStep(outcome.problem, name, origins)
  }
}

function savedStep(answer: RecordsChanged, name: string): RecordsStep {
  if (answer.result === "unchanged") {
    return {
      kind: "saved",
      tone: "info",
      phrase: { key: "zones.edit.unchanged", values: { name } },
      description: null,
    }
  }
  // The outcomes of `replace` and `notes` are absent where the request holds
  // no such item.
  const { add, remove, turn_off, turn_on, set_ttl, replace, notes } = answer.outcomes
  const records = [...add, ...remove, ...turn_off, ...turn_on, ...set_ttl, ...(replace ?? [])]
  const lines = [...records, ...(notes ?? [])]
  const inEffect = lines.filter((line) => line === "in_effect")
  // Where only notes acted, the server keeps the serial, so the toast names
  // no new one.
  const notesAlone = records.every((line) => line === "in_effect")
  return {
    kind: "saved",
    tone: "saved",
    phrase: {
      key: notesAlone ? "zones.edit.savedSameSerial" : "zones.edit.saved",
      values: { name, serial: answer.serial },
    },
    description: inEffect.length > 0 ? { key: "zones.edit.inEffect", values: { count: inEffect.length } } : null,
  }
}

function failedStep(problem: Problem, name: string, origins: readonly Origin[]): RecordsStep {
  if (problem.status === 404) {
    return { kind: "gone", notice: { kind: "info", phrase: { key: "zones.gone", values: { name } } } }
  }
  if (problem.status === 409 && problem.type === VERSION_MOVED) return { kind: "moved" }
  if (problem.status === 409 && problem.type === ZONE_FROZEN) {
    return {
      kind: "toast",
      notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
      reload: "zone",
    }
  }
  // The zone is off, at its files, or without its journal: the header shows
  // why after the read again. A zone that became a catalog zone under the
  // same id names the rule `kind`, with no setting, and the read again shows
  // the page of a catalog zone.
  if (problem.status === 409) return toast(problem, "zone")
  if (problem.status === 400 || problem.status === 413 || problem.status === 415) return review(problem, origins)
  if (problem.status === 500 && NOT_LANDED.has(problem.type)) return toast(problem, "records")
  return toast(problem, null)
}

function review(problem: Problem, origins: readonly Origin[]): RecordsStep {
  return { kind: "review", problem, edit: editOfProblem(origins, problem), unknown: false }
}

function toast(problem: Problem, reload: "zone" | "records" | null): RecordsStep {
  return { kind: "toast", notice: { kind: "failed", problem }, reload }
}

// The pending save after an outcome. The key stays only where the
// server kept nothing under it: no known outcome, a closed page, and a
// failure with a status of KEPT_NOWHERE. After any other answer, a save of
// the same body sent with the same key would get the same stored answer, so
// the next save takes a new key. The save of the draft and the import of a
// file share the rule, each with its own pending send.
export function recordsPendingAfter<Sent = Pending<RecordChange>>(
  outcome: SentOutcome<unknown>,
  pending: Sent | null,
): Sent | null {
  switch (outcome.kind) {
    case "unknown":
    case "aborted":
      return pending
    case "failed":
      // A change under this key waits for its recovery, and the server says
      // to send the change again under a new key.
      if (outcome.problem.type === RECOVERY_OWED) return null
      return KEPT_NOWHERE.has(outcome.problem.status) ? pending : null
    default:
      return null
  }
}
