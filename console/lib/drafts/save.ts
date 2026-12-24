// The guarded send of a settings form, of a rollback and of a change of a
// zone: one try, and two resends with the same key and body while the outcome
// is not known. The server hashes the key with the body, so a resend never
// applies the change twice. The rollback uses it too.
// The zones pages send their changes with sendKeyed.

import type { Result } from "../api/client.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../api/problem.ts"
import type { Applied, Guard, KeyGuard } from "../api/settings.ts"

export type StillStored = NonNullable<Applied["still_stored"]>[number]

// The one outcome of a save. A 200 replay is saved too, with an empty
// stillStored, because the server keeps no list for a replay. `waits` names
// the settings of node.toml that wait for a restart after the save, from
// waits_for_restart, and is there only when one waits. A refused
// replay (already-refused) holds the first refusal in its detail, so the form
// shows it above the fields, and never under the field of its setting.
export type SaveOutcome = { kind: "saved"; revision: number; stillStored: StillStored[]; waits?: string[] } | Unsaved

// The outcome of sendKeyed: the answer of the server, or the same outcomes
// as a save that did not land.
export type SentOutcome<T> = { kind: "saved"; answer: T } | Unsaved

type Unsaved =
  | { kind: "refused"; problem: Problem; replay: boolean }
  | { kind: "conflict"; problem: Problem }
  | { kind: "unknown"; problem: Problem }
  | { kind: "failed"; problem: Problem }
  | { kind: "aborted" }

// One try of the change with the guard: a PATCH of a settings file with its
// body, a rollback, or a stand-in in a test. The caller closes the body over,
// so each resend sends the same body.
export type GuardedChange = (guard: Guard) => Promise<Result<Applied>>

export type SaveOptions = {
  // The signal of the page. An abort gives aborted, never a resend.
  signal?: AbortSignal
  // Waits before a resend. A test gives one that returns at once.
  wait?: (ms: number, signal?: AbortSignal) => Promise<void>
  // The signal that ends one try after its deadline.
  deadline?: (ms: number) => AbortSignal
}

// The server answers still-writing after 20 seconds. A try waits 5 more.
export const TRY_DEADLINE_MS = 25_000
export const RESEND_WAIT_MS = 2_000
export const RESENDS = 2

const STILL_WRITING = "/problems/still-writing"
const STALE_REVISION = "/problems/stale-revision"
const ALREADY_REFUSED = "/problems/already-refused"
const UNFINISHED = "/problems/unfinished"

// Sends the change with If-Match and the key. A 503 still-writing, a network
// problem or the deadline makes the outcome unknown: the sequence waits 2
// seconds and sends the same change with the same key, at most twice. Every
// other answer to the first try settles the outcome at once. After an unknown
// try, an answer that says nothing of the change (leavesUnknown) leaves it
// unknown.
export async function sendGuarded(
  change: GuardedChange,
  etag: string,
  key: string,
  options: SaveOptions = {},
): Promise<SaveOutcome> {
  const outcome = await sendKeyed(change, etag, key, options)
  if (outcome.kind !== "saved") return outcome
  const { revision, still_stored, waits_for_restart: waits } = outcome.answer
  const saved = { kind: "saved" as const, revision, stillStored: still_stored ?? [] }
  return waits && waits.length > 0 ? { ...saved, waits } : saved
}

// sendGuarded for any answer. With an etag, each try sends it in If-Match.
// Without one, the change takes a KeyGuard and sends no If-Match.
export function sendKeyed<T>(
  change: (guard: Guard) => Promise<Result<T>>,
  etag: string,
  key: string,
  options?: SaveOptions,
): Promise<SentOutcome<T>>
export function sendKeyed<T>(
  change: (guard: KeyGuard) => Promise<Result<T>>,
  etag: undefined,
  key: string,
  options?: SaveOptions,
): Promise<SentOutcome<T>>
export async function sendKeyed<T>(
  change: (guard: Guard) => Promise<Result<T>>,
  etag: string | undefined,
  key: string,
  options: SaveOptions = {},
): Promise<SentOutcome<T>> {
  const { signal: page, wait = delay, deadline = (ms) => AbortSignal.timeout(ms) } = options
  for (let attempt = 0; ; attempt += 1) {
    if (attempt > 0) await wait(RESEND_WAIT_MS, page)
    // A page that closed sends nothing more, also before the first try.
    if (page?.aborted) return { kind: "aborted" }
    const limit = deadline(TRY_DEADLINE_MS)
    const signal = page === undefined ? limit : AbortSignal.any([page, limit])
    // The overloads tie a missing etag to a change that takes a KeyGuard, so
    // that change never reads ifMatch.
    const guard =
      etag === undefined ? ({ idempotencyKey: key, signal } as Guard) : { ifMatch: etag, idempotencyKey: key, signal }
    const result = await change(guard)
    // The client turns any abort into the network problem, so the signal of
    // the page tells a closed page from a deadline.
    if (page?.aborted) return { kind: "aborted" }
    if (result.ok) return { kind: "saved", answer: result.data }
    const outcome = settled(result.problem)
    if (outcome !== null) {
      return attempt > 0 && leavesUnknown(outcome) ? { kind: "unknown", problem: result.problem } : outcome
    }
    if (attempt === RESENDS) return { kind: "unknown", problem: result.problem }
  }
}

// True for an answer that came before the server looked at the change: a slow body, a full quota, a
// server that cannot take the change now or that failed, no session and no right. A first try with no
// answer can still have landed after it.
export function leavesUnknown(outcome: SentOutcome<unknown>): boolean {
  if (outcome.kind !== "failed") return false
  const { status } = outcome.problem
  return status === 0 || status >= 500 || [401, 403, 408, 429].includes(status)
}

// The outcome of a problem, or null when the outcome is still unknown and
// the sequence sends again.
function settled(problem: Problem): Unsaved | null {
  if (problem.type === NETWORK_PROBLEM_TYPE) return null
  if (problem.status === 503 && problem.type === STILL_WRITING) return null
  if (problem.status === 422) return { kind: "refused", problem, replay: false }
  if (problem.status === 409) {
    if (problem.type === STALE_REVISION) return { kind: "conflict", problem }
    // The replay of a first try that the server refused, as a 422 or as a
    // stale revision. Its detail holds the first refusal.
    if (problem.type === ALREADY_REFUSED) return { kind: "refused", problem, replay: true }
    // Only the recovery of the server settles it, so no resend helps.
    if (problem.type === UNFINISHED) return { kind: "unknown", problem }
  }
  return { kind: "failed", problem }
}

// Waits, and returns early when the page aborts.
function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(done, ms)
    signal?.addEventListener("abort", done, { once: true })
    function done() {
      clearTimeout(timer)
      signal?.removeEventListener("abort", done)
      resolve()
    }
  })
}
