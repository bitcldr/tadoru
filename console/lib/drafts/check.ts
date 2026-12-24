// The dry run of "Review and save". As the review opens, the form
// sends its body to POST /api/server/check or /api/node/check, with the
// If-Match and the key that the save sends. A check records nothing, so the
// server answers it as it answers the save of the same key. The answer
// never locks the save: the user can still save and get the answer of the
// save.

import type { Result } from "../api/client.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../api/problem.ts"
import type { CheckedChange, Guard, SettingsBody } from "../api/settings.ts"
import type { Translate } from "../feedback/problem-message.ts"
import type { Phrase } from "../phrase.ts"
import type { Conflict } from "./conflicts.ts"
import { type Change, type Draft, fieldOfProblem, restartPhrase } from "./draft.ts"
import { type Refusal, saveRequest } from "./outcome.ts"
import type { Random } from "./key.ts"
import { TRY_DEADLINE_MS } from "./save.ts"
import type { SettingsFile } from "./fields.ts"

// The state of the check in the review.
// - checking: the check runs.
// - accepted: the save passes every check that binds nothing. `already` is
//   the revision of an earlier save of the same key, which the save gives
//   again. `waits` names the settings that wait for a restart after the
//   save, from the list of the server. `warnings` holds what the server
//   warns of in the file of the form (fileWarnings). A warning is no refusal.
// - refused: the save meets the same refusal. `field` is the key of the
//   setting that the server named, or null for a problem with no field of
//   this form.
// - unsettled: the check did not finish: a 503, such as still-checking or
//   too-many-changes, a network problem or the deadline. The answer of the
//   save is not known.
// - stale: a 409 stale-revision. Another change came first, and the save
//   reads the file again and keeps the edits on top.
// - failed: any other problem, such as a 500, a 429 or a 409 unfinished. The
//   review shows the words of the server, and says nothing of its own.
// A server with no dry run answers 404 or 405, and checkOutcome gives null:
// the review then shows no line about a check.
// `provisional` is true where a zone owes the result of a change of records,
// which the save tries first. The save can then answer otherwise.
export type Check =
  | { kind: "checking" }
  | { kind: "accepted"; provisional: boolean; already: number | null; waits: string[]; warnings: FileWarnings }
  | { kind: "refused"; field: string | null; problem: Problem; provisional: boolean }
  | { kind: "unsettled"; problem: Problem }
  | { kind: "stale"; problem: Problem }
  | { kind: "failed"; problem: Problem }

export type CheckedState = Exclude<Check, { kind: "checking" }>

const UNFINISHED = "/problems/unfinished"
const STALE_REVISION = "/problems/stale-revision"

// The check after the answer of the server, or null where the server has no
// dry run.
export function checkOutcome(file: SettingsFile, result: Result<CheckedChange>): CheckedState | null {
  return checkAnswer(result, {
    field: (problem) => fieldOfProblem(file, problem)?.key ?? null,
    warnings: (warnings) => fileWarnings(`${file}.toml`, warnings),
  })
}

// What a form reads out of the answer of a check: the field that a 422 names, or null, and the
// warnings that its review shows, as sentences.
export type CheckReader = {
  field: (problem: Problem) => string | null
  warnings: (warnings: CheckedChange["warnings"] | undefined) => FileWarnings
}

// checkOutcome for any form with a dry run, such as a drawer of zone.toml.
export function checkAnswer(result: Result<CheckedChange>, reader: CheckReader): CheckedState | null {
  if (result.ok) {
    const { unchanged, command, revision, waits_for_restart: waits, results_owed: owed, warnings } = result.data
    // With a key, unchanged and a command mean that the key names a change
    // that the server applied. The save then gives that revision again.
    const already = unchanged && typeof command === "string" && typeof revision === "number" ? revision : null
    return {
      kind: "accepted",
      provisional: owed === true,
      already,
      waits: waits ?? [],
      warnings: reader.warnings(warnings),
    }
  }
  const { problem } = result
  if (problem.status === 404 || problem.status === 405) return null
  if (problem.status === 503 || problem.type === NETWORK_PROBLEM_TYPE) return { kind: "unsettled", problem }
  if (problem.status === 409 && problem.type === STALE_REVISION) return { kind: "stale", problem }
  if (!refuses(problem)) return { kind: "failed", problem }
  const field = problem.status === 422 ? reader.field(problem) : null
  return { kind: "refused", field, problem, provisional: problem.results_owed === true }
}

// What the server warns of in one file: `words` holds each warning as a
// sentence, and `cut` is true where the server left warnings out of its list, so
// some of this file can be missing.
export type FileWarnings = { words: string[]; cut: boolean }

// The warnings of one file, such as node.toml. The answer holds the warnings of
// the whole configuration, so those of another file stay out. The entry `more`
// counts the warnings past the cap of the server, of any file. Its words point
// at entries that this filter takes out, so the review has its own line for it.
// The server never warns of blocking.toml, so there the cut loses nothing. A
// server that sends no list gives no warning.
export function fileWarnings(path: string, warnings: CheckedChange["warnings"] | undefined): FileWarnings {
  const list = warnings ?? []
  return {
    words: list
      .filter((warning) => warning.code !== "more" && warning.file === path)
      .map(({ detail }) => (/[.!?]$/.test(detail) ? detail : `${detail}.`)),
    cut: path !== "blocking.toml" && list.some((warning) => warning.code === "more"),
  }
}

// True where the problem is the answer that the save gives too: a 422, a
// 409 other than unfinished, and the refusals of the body or the headers
// (400, 403, 413, 415).
function refuses(problem: Problem): boolean {
  if (problem.status === 409) return problem.type !== UNFINISHED
  return REFUSALS.has(problem.status)
}

const REFUSALS = new Set([400, 403, 413, 415, 422])

// The refusal that the form shows under its field and marks on its tab, or
// null.
export function checkRefusal(check: Check | null): { field: string; problem: Problem } | null {
  if (check?.kind !== "refused" || check.field === null) return null
  return { field: check.field, problem: check.problem }
}

// The problem that the review shows above its list, with its title and its
// detail: a refusal with no row in the list, such as a setting of the other
// file, and a failed check. Else null.
export function shownProblem(check: Check | null, changes: readonly Change[]): Problem | null {
  if (check?.kind === "failed") return check.problem
  if (check?.kind !== "refused") return null
  return changes.some((change) => change.key === check.field) ? null : check.problem
}

// The problem of shownProblem, with the label of the refused field before the
// words of the server, where the refusal names a field of this form with no
// row in the list. An example is ecs_network, which the server names when
// ecs_send turns off alone. The words of the server start with a verb, such
// as "names a network, ...", so the label gives them their subject. Any other
// problem shows as shownProblem gives it.
export function labeledProblem(
  file: SettingsFile,
  check: Check | null,
  changes: readonly Change[],
  t: Translate,
): Problem | null {
  const shown = shownProblem(check, changes)
  if (shown === null || check?.kind !== "refused" || check.field === null) return shown
  const label = t(`settingsFields.${file}.${check.field}.label`)
  const detail = shown.detail ? t("settings.check.named", { label, detail: shown.detail }) : label
  return { ...shown, detail }
}

// The tone of a line of the review: the state color and its icon.
export type CheckTone = "busy" | "pine" | "crimson" | "ochre"

export type CheckLine = { tone: CheckTone; phrase: Phrase }

// The lines of the check above the list of the review, in order: the answer,
// then the line of a provisional answer.
export function checkLines(check: Check | null, count: number): CheckLine[] {
  if (check === null) return []
  switch (check.kind) {
    case "checking":
      return [{ tone: "busy", phrase: { key: "settings.check.checking", values: { count } } }]
    case "accepted": {
      const answer: CheckLine =
        check.already === null
          ? { tone: "pine", phrase: { key: "settings.check.accepted", values: { count } } }
          : { tone: "pine", phrase: { key: "settings.check.already", values: { revision: check.already } } }
      return check.provisional ? [answer, PROVISIONAL] : [answer]
    }
    case "refused": {
      const answer: CheckLine = { tone: "crimson", phrase: { key: "settings.check.refused", values: { count } } }
      return check.provisional ? [answer, PROVISIONAL] : [answer]
    }
    case "unsettled":
      return [{ tone: "ochre", phrase: { key: "settings.check.unsettled", values: {} } }]
    case "stale":
      return [{ tone: "ochre", phrase: { key: "settings.check.stale", values: {} } }]
    case "failed":
      return []
  }
}

const PROVISIONAL: CheckLine = { tone: "ochre", phrase: { key: "settings.check.provisional", values: {} } }

// The files whose accepted check gives the list of what waits for a restart:
// node.toml, and server.toml for the retention of the query log, which the
// server compares with the retention that the log started with.
function listsWaits(file: SettingsFile): boolean {
  return file === "node" || file === "server"
}

// The line of the restart above the list. The server knows best which
// settings wait for a restart, so an accepted check of node.toml or of
// server.toml gives its list. Else the line of the schema marks.
export function restartLine(file: SettingsFile, check: Check | null, changes: readonly Change[]): Phrase | null {
  if (check?.kind === "accepted" && check.waits.length > 0) {
    return { key: "settings.check.waits", values: { count: check.waits.length } }
  }
  if (check?.kind === "accepted" && listsWaits(file)) return null
  return restartPhrase(changes)
}

// Whether the row of a change says "Applies after a restart": from the list
// of an accepted check of node.toml or of server.toml, else from the schema
// mark.
export function waitsForRestart(file: SettingsFile, check: Check | null, change: Change): boolean {
  if (check?.kind === "accepted" && listsWaits(file)) return check.waits.includes(change.key)
  return change.restart
}

// The run of the check in the review. `token` names the check that runs, and
// each step that ends it gives a new token, so a late answer of an older
// check never shows. `open` is true while the dialog is open: a read then
// starts the check again.
export type CheckRun = { token: number; open: boolean; check: Check | null }

export const NO_CHECK: CheckRun = { token: 0, open: false, check: null }

// What the hook sends: the body and the guard of the save, with the token of
// the run.
export type CheckRequest = { token: number; body: SettingsBody; guard: Guard }

export type CheckStart = { run: CheckRun; draft: Draft | null; request: CheckRequest | null }

// The check as the review opens, or again after a read while it is open. It
// takes the key of draftKey, as the save does, and keeps it in `checked` of
// the draft, never in `pending`. A form that cannot save sends no check: the
// run is open with no check, and the draft stays.
export function checkStart(
  run: CheckRun,
  draft: Draft | null,
  conflicts: readonly Conflict[],
  random?: Random,
): CheckStart {
  const token = run.token + 1
  const request = saveRequest(draft, conflicts, random)
  if (request === null || draft === null) return { run: { token, open: true, check: null }, draft, request: null }
  // saveRequest puts the key in pending. The check keeps the draft that it
  // got, and puts the key in checked.
  const { body, key } = request.pending
  return {
    run: { token, open: true, check: { kind: "checking" } },
    draft: { ...draft, checked: { key, body } },
    request: { token, body, guard: { ifMatch: request.etag, idempotencyKey: key } },
  }
}

// The run after the answer of the check with this token. An answer of a
// check that an edit, a read, a close or a save ended is dropped.
export function afterCheck(run: CheckRun, token: number, file: SettingsFile, result: Result<CheckedChange>): CheckRun {
  if (token !== run.token || !run.open || run.check?.kind !== "checking") return run
  return { ...run, check: checkOutcome(file, result) }
}

// What a read does to the run: "again" runs the check again on the new
// revision, while the review is open and the new draft can still save. Else
// the run closes, so no read sends a check that nobody asked for: a read that
// leaves no change, or no tag, closes it.
export function afterReadRun(
  run: CheckRun,
  draft: Draft | null,
  conflicts: readonly Conflict[],
): { kind: "again" } | { kind: "closed"; run: CheckRun } {
  if (run.open && saveRequest(draft, conflicts) !== null) return { kind: "again" }
  return { kind: "closed", run: dropCheck(run, false) }
}

// The run after an edit or a save: the check that runs ends, and its answer
// goes, because it is for another body. A save also closes the dialog.
export function dropCheck(run: CheckRun, open: boolean): CheckRun {
  return { token: run.token + 1, open, check: null }
}

// The run after the dialog closes with no save, and the refusal of the form:
// the refused field of the check opens its tab and takes the focus, as a
// refusal of a save does. The check goes, so no copy of it stays behind.
export function closeCheck(run: CheckRun, refusal: Refusal | null): { run: CheckRun; refusal: Refusal | null } {
  return { run: dropCheck(run, false), refusal: checkRefusal(run.check) ?? refusal }
}

// The signal of one check: the life of the page, the stop of the run, and
// the deadline of one try of a save. The deadline gives the network problem,
// so the check is unsettled.
export function checkSignal(
  signals: readonly AbortSignal[],
  deadline: (ms: number) => AbortSignal = (ms) => AbortSignal.timeout(ms),
): AbortSignal {
  return AbortSignal.any([...signals, deadline(TRY_DEADLINE_MS)])
}
