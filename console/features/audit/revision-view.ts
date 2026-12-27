// The rules of the tab "Revisions": the rows of the table, the running
// revision, the rows that offer "Roll back to this" and the words of a
// rollback. The component calls `t`, so this file gives keys of common.json
// and no English. The server gives each time in seconds since the Unix
// epoch.
import type { Changes, Revision } from "../../lib/api/revisions.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import { type What, whatOf } from "./changes.ts"
import { formatDayClock } from "../../lib/format.ts"
import { SECOND_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { Pending } from "../../lib/drafts/draft.ts"
import { pendingAfter } from "../../lib/drafts/key.ts"
import { restartNotices, type Settled, stillStoredNotices } from "../../lib/drafts/outcome.ts"

export type StateWord = Phrase & { color: "pine" | "crimson" | "ochre" }

// One row of the table. `who` is the actor as the server gives it, or a text
// of common.json. `summary` and `problem` are the words of the server.
// `what` gives the files and the settings that the revision changed, and is
// null for a row without `changed`.
export type RevisionRow = {
  revision: number
  time: string
  who: Phrase | string
  summary: string
  what: What | null
  state: StateWord
  problem: string | null
  // The server applied it, so the audit can have its values.
  applied: boolean
  // The names of what changed, or null for a revision with none.
  changed: Changes | null
}

// The question of "Roll back to this".
export type Question = { title: Phrase; description: Phrase; action: Phrase }

// The server keeps this many generations before the one that runs
// (KEEP in crates/config/src/generation.rs).
const KEPT = 10

const STATES: Readonly<Record<string, StateWord>> = {
  activated: { key: "revisions.stateWord.applied", values: {}, color: "pine" },
  failed: { key: "revisions.stateWord.refused", values: {}, color: "crimson" },
  staged: { key: "revisions.stateWord.interrupted", values: {}, color: "ochre" },
  received: { key: "revisions.stateWord.interrupted", values: {}, color: "ochre" },
}

const RUNNING: StateWord = { key: "revisions.stateWord.running", values: {}, color: "pine" }

// The tip of a state word, as a key of common.json, or null for a word that
// needs none. "Refused" alone has a tip, because it does not say what the
// server refused, or what that means for the settings.
const STATE_INFO: Readonly<Record<string, string>> = {
  "revisions.stateWord.refused": "revisions.stateInfo.refused",
}

export function stateInfoKey(word: Phrase): string | null {
  return STATE_INFO[word.key] ?? null
}

// The rows in the order of the server. The running revision says "Running".
// A state that a newer server sends shows as it comes, in `ochre`.
export function revisionRows(revisions: readonly Revision[]): RevisionRow[] {
  const running = runningRevision(revisions)
  return revisions.map((revision) => ({
    revision: revision.revision,
    time: formatDayClock(revision.at * SECOND_MS),
    who: whoOf(revision),
    summary: revision.summary,
    what: revision.changed ? whatOf(revision.changed) : null,
    state: revision === running ? RUNNING : stateOf(revision.state),
    problem: revision.state === "failed" ? (revision.problem ?? null) : null,
    applied: revision.state === "activated",
    changed: revision.changed ?? null,
  }))
}

function stateOf(state: string): StateWord {
  return STATES[state] ?? { key: "revisions.stateWord.other", values: { state }, color: "ochre" }
}

// The origins with nobody behind them that have a word. A dynamic update,
// `dynamic-update`, changes the records of a zone over DNS. The server writes
// the record of an ACME check into a zone for its own certificate, `acme`.
// The serial witness, `witness`, writes a moved serial into the files of a
// zone. The sync of a secondary catalog zone, `catalog`, writes the members
// that the catalog lists, with the id of the catalog as the actor.
const NAMED_ORIGINS: ReadonlySet<string> = new Set([
  "filesystem",
  "cluster",
  "dynamic-update",
  "acme",
  "witness",
  "catalog",
])

// The actor of a change through the API, such as "dana" or "uid:998", as it
// comes. An origin with nobody behind it has a word. An origin that a newer
// server sends, or an API change with no actor, shows the word of the server.
function whoOf(revision: Revision): Phrase | string {
  if (revision.origin === "api" && revision.actor) return revision.actor
  if (NAMED_ORIGINS.has(revision.origin)) return { key: `revisions.origin.${revision.origin}`, values: {} }
  return { key: "revisions.origin.other", values: { origin: revision.origin } }
}

// The revision that runs is the row that the server marks `running`.
// With no such row in the rows loaded, nothing is known to run.
// An older server of contract 2 sends no `running` on any row. Then the
// newest `activated` row runs, as a guess: a newer row can be refused
// or interrupted, and then the older one still runs.
export function runningRevision(revisions: readonly Revision[]): Revision | null {
  if (marksRunning(revisions)) return revisions.find((revision) => revision.running) ?? null
  let running: Revision | null = null
  for (const revision of revisions) {
    if (revision.state === "activated" && (running === null || revision.revision > running.revision)) {
      running = revision
    }
  }
  return running
}

// Whether the server marks the running row: some row carries `running`.
// The type says that the field is always there, but an older server of
// contract 2 leaves it out. That server has no pages either.
export function marksRunning(revisions: readonly Revision[]): boolean {
  return revisions.some((revision) => typeof (revision.running as unknown) === "boolean")
}

// The tag that a rollback sends in If-Match: the `tag` of the running row,
// as the server gave it. With no running row, or a
// running row with no tag, it is null, and no row offers a rollback.
export function rollBackTag(revisions: readonly Revision[]): string | null {
  const tag = runningRevision(revisions)?.tag
  return tag === undefined || tag === null || tag === "" ? null : tag
}

// Whether the server says which rows a rollback can reach: some row carries
// `restorable`. The type says that the field is always there, but an older
// server of contract 2 leaves it out.
export function marksRestorable(revisions: readonly Revision[]): boolean {
  return revisions.some((revision) => typeof (revision.restorable as unknown) === "boolean")
}

// "Roll back to this" is for an account that `may` roll back, on a row that the
// server marks `restorable`. A running row with no tag leaves the
// rollback nothing to send in If-Match, so no row offers it.
// An older server sends no `restorable` on any row. Then the offer keeps
// the old guess: one of the 10 newest `activated` rows below the running
// revision, because the server keeps only those generations. Either way, a
// 422 of the server stays the fallback.
export function canRollBack(row: Revision, revisions: readonly Revision[], may: boolean): boolean {
  if (!may || rollBackTag(revisions) === null) return false
  if (marksRestorable(revisions)) return row.restorable === true
  if (row.state !== "activated") return false
  const running = runningRevision(revisions)
  if (running === null || row.revision >= running.revision) return false
  const newer = revisions.filter(
    (other) => other.state === "activated" && other.revision > row.revision && other.revision < running.revision,
  ).length
  return newer < KEPT
}

// "Roll back to revision 38?", with what a rollback does.
export function rollBackQuestion(revision: number): Question {
  return {
    title: { key: "revisions.askTitle", values: { revision } },
    description: { key: "revisions.askDescription", values: { revision } },
    action: { key: "revisions.askAction", values: {} },
  }
}

// The toast after a rollback: "Rolled back to revision 38 as revision 44".
export function rolledBackPhrase(revision: number, created: number): Phrase {
  return { key: "revisions.rolledBack", values: { revision, created } }
}

// The toast after a 409 of type /problems/stale-revision.
export function stalePhrase(): Phrase {
  return { key: "revisions.stale", values: {} }
}

// The rollback that waits for its outcome: its key, with the revision as its
// body. The key follows the rule of the form: keyFor of
// lib/drafts/key.ts keeps it until the outcome is known, so a second "Roll
// back" of the same revision sends the same key, and the server answers with
// the first outcome.
export type PendingRollBack = Pending<number>

// The pending rollback and the toasts after an outcome. The page reads the
// list again after each one.
export function afterRollBack(
  sent: PendingRollBack,
  outcome: Settled,
): { pending: PendingRollBack | null; notices: Notice[] } {
  const pending = pendingAfter(outcome, sent)
  switch (outcome.kind) {
    case "saved":
      return {
        pending,
        notices: [
          { kind: "saved", phrase: rolledBackPhrase(sent.body, outcome.revision), revision: outcome.revision },
          ...stillStoredNotices(outcome.stillStored),
          ...restartNotices(outcome.waits),
        ],
      }
    case "conflict":
      return { pending, notices: [{ kind: "info", phrase: stalePhrase() }] }
    case "refused":
    case "unknown":
    case "failed":
      return { pending, notices: [{ kind: "failed", problem: outcome.problem }] }
  }
}

// The revision of ?revision= in the address, which the toast of a save
// links to. A value that is not a whole number gives null.
export function markedRevision(value: string | null): number | null {
  if (value === null || !/^\d+$/.test(value)) return null
  return Number(value)
}

// The line when the marked revision is not in the answer.
export function notInListPhrase(revision: number): Phrase {
  return { key: "revisions.notInList", values: { revision } }
}
