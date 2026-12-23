// The row "Transfer identity" of This node, as pure functions, so a test holds each state: what the
// row shows by role and by the read of GET /api/node/transfer-identity, and what the page does with
// the answer of a make or a replace. The read takes an operator or an admin, and the make an admin.
// No answer holds the key, so the row shows the pin alone.

import type { MutationFunctionContext, QueryClient, QueryFunctionContext } from "@tanstack/query-core"

import type { Result } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import {
  makeTransferIdentity,
  readTransferIdentity,
  type TransferIdentity,
  type TransferIdentityMade,
} from "../../lib/api/transfer-identity.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { Role } from "../../lib/session/store.ts"

// Where the row stands: in the section of the encrypted listeners of This node, right after the
// PKCS #12 file and its password. `key` is the key of ?setting= that opens it, as for a setting.
export const IDENTITY_ROW = {
  file: "node",
  key: "transfer_identity",
  section: "encrypted",
  after: "tls_pkcs12_file",
} as const

const ABSENT = "/problems/transfer-identity-absent"
const EXISTS = "/problems/transfer-identity-exists"
const UNREADABLE = "/problems/transfer-identity-unreadable"
const UNOPENED = "/problems/transfer-identity-unopened"
const BUSY = "/problems/transfer-identity-busy"
const UNWRITTEN = "/problems/transfer-identity-unwritten"
const UNCERTAIN = "/problems/transfer-identity-uncertain"
// Another make runs (429), with no change of the identity.
const MAKE_BUSY = "/problems/busy"

// The read as the query gives it: the identity in force, or none made yet (404 absent). Each other
// answer is the error of the query.
export type IdentityAnswer = { kind: "made"; identity: TransferIdentity } | { kind: "absent" }

export type IdentityRead =
  { kind: "loading" } | { kind: "failed"; problem: Problem } | { kind: "ready"; answer: IdentityAnswer }

export type IdentityAction = "make" | "replace"

// "hidden": a server without the route (a 404 of another type). "viewer": the line that says who
// sees the identity, with no read. "busy": a change of the store is not settled yet, so the read
// names no pin. "unreadable" and "unopened" carry the problem, whose detail gives the reason to an
// admin and fixed words to an operator. An operator gets no button and the line that an admin can
// make or replace the identity (`adminOnly`).
export type IdentityRow =
  | { kind: "hidden" }
  | { kind: "viewer" }
  | { kind: "loading" }
  | { kind: "failed"; problem: Problem }
  | { kind: "busy" }
  | { kind: "unopened"; problem: Problem }
  | {
      kind: "state"
      state: "made" | "absent" | "unreadable"
      identity: TransferIdentity | null
      problem: Problem | null
      actions: IdentityAction[]
      adminOnly: boolean
    }

// A viewer sends no read: the route refuses the role.
export function readsIdentity(role: Role): boolean {
  return role === "admin" || role === "operator"
}

export function identityRow(role: Role, read: IdentityRead): IdentityRow {
  if (!readsIdentity(role)) return { kind: "viewer" }
  if (read.kind === "loading") return { kind: "loading" }
  const admin = role === "admin"
  const shown = (
    state: "made" | "absent" | "unreadable",
    identity: TransferIdentity | null,
    problem: Problem | null,
  ) => {
    // A make takes only a node with no identity. A replace takes the one in force, readable or not.
    const actions: IdentityAction[] = !admin ? [] : state === "absent" ? ["make"] : ["replace"]
    return { kind: "state", state, identity, problem, actions, adminOnly: !admin } as const
  }
  if (read.kind === "ready") {
    return read.answer.kind === "made" ? shown("made", read.answer.identity, null) : shown("absent", null, null)
  }
  const { problem } = read
  if (problem.type === UNREADABLE) return shown("unreadable", null, problem)
  if (problem.type === UNOPENED) return { kind: "unopened", problem }
  if (problem.type === BUSY) return { kind: "busy" }
  if (problem.status === 404) return { kind: "hidden" }
  return { kind: "failed", problem }
}

// The read of the identity. A 404 absent is a state of the row, not an error.
export function identityQuery(send?: typeof fetch) {
  return {
    queryKey: keys.transferIdentity,
    queryFn: async ({ signal }: QueryFunctionContext): Promise<IdentityAnswer> => {
      const result = await readTransferIdentity(signal, send)
      if (result.ok) return { kind: "made", identity: result.data }
      if (result.problem.type === ABSENT) return { kind: "absent" }
      throw result.problem
    },
  }
}

// The read as the query gives it: its data, or else its error, or else it loads. A read again that
// fails shows its error, because a pin of before can be the pin of an identity that a replace took.
export function identityRead(data: IdentityAnswer | undefined, error: Problem | null): IdentityRead {
  if (error !== null) return { kind: "failed", problem: error }
  if (data !== undefined) return { kind: "ready", answer: data }
  return { kind: "loading" }
}

// The mark of the identity that a read gives, to compare two reads: the pin of the identity in
// force, "" where the node has none that reads (absent or unreadable), and null where the read did
// not say (it loads, it is busy or it failed).
export function identityMark(read: IdentityRead): string | null {
  if (read.kind === "ready") return read.answer.kind === "made" ? read.answer.identity.public_key_sha256 : ""
  if (read.kind === "failed" && read.problem.type === UNREADABLE) return ""
  return null
}

// A make or a replace whose answer did not settle what the server holds: its outcome is not known,
// another make ran, or a change before it can still take. `before` is the mark of the identity that
// the page showed when the change went out, and `reads` the count of the reads of the identity that
// had ended at its answer. The page never takes the pin that it holds for the pin in force until a
// read that ended after the answer says so. A count, not a time, so no read in the same millisecond
// counts on the wrong side. `bound` is the count past which a read started after DOUBT_BOUND_MS
// (doubtBound): a change of before has ended by then, so such a read settles the doubt.
export type Doubt = { before: string; reads: number; bound?: number }

// The time after the answer at which no change of before can still take: the server ends each
// request, and the make in it, within 35 seconds of its start, which comes before the answer.
export const DOUBT_BOUND_MS = 35_000

// The count of the reads of the identity that ended, with data or with an error.
export function identityReads(client: QueryClient): number {
  const state = client.getQueryState(keys.transferIdentity)
  return state ? state.dataUpdateCount + state.errorUpdateCount : 0
}

// The count past which a read started now or later: a read in flight now ends as the next count, so
// it does not pass.
export function doubtBound(client: QueryClient): number {
  return identityReads(client) + (client.isFetching({ queryKey: keys.transferIdentity }) > 0 ? 1 : 0)
}

// What a read says about a doubt. "unknown": no read ended after the answer, or the read did not
// say. "changed": the identity is not the one of before. "unchanged": it is the one of before, and a
// change that the server did not confirm can still take. "settled": it is the one of before, from a
// read that started past the bound, so the doubt is over.
export type DoubtState = "unknown" | "changed" | "unchanged" | "settled"

// `reads` is the count of the reads that ended now (identityReads).
export function doubtState(doubt: Doubt, read: IdentityRead, reads: number): DoubtState {
  const mark = identityMark(read)
  if (reads <= doubt.reads || mark === null) return "unknown"
  if (mark !== doubt.before) return "changed"
  return doubt.bound !== undefined && reads > doubt.bound ? "settled" : "unchanged"
}

// The words of the line of a doubt. A change to no identity that reads has no pin above to name.
export function doubtWords(state: Exclude<DoubtState, "settled">, read: IdentityRead): string {
  if (state === "changed" && identityMark(read) === "") return "changedNone"
  return state
}

// A make and a replace wait while a change runs, and while a doubt waits for a read.
export function actionsHeld(running: boolean, doubt: Doubt | null, state: DoubtState | null): boolean {
  return running || (doubt !== null && state === "unknown")
}

// The question before a replace reads the identity again first, so the key that goes is the key in
// force, not the one that the page read earlier. "reading": the read runs, and the action waits.
// "ready": the pin that goes, null for an identity that does not read, and whether it differs from
// the one that the row showed (`asked`). "blocked": the read did not name an identity to replace.
export type ReplaceQuestion =
  { kind: "reading" } | { kind: "ready"; pin: string | null; changed: boolean } | { kind: "blocked" }

export function replaceQuestion(asked: string, read: IdentityRead | null): ReplaceQuestion {
  if (read === null) return { kind: "reading" }
  const mark = identityMark(read)
  if (mark === null || (read.kind === "ready" && read.answer.kind === "absent")) return { kind: "blocked" }
  return { kind: "ready", pin: mark === "" ? null : mark, changed: mark !== asked }
}

export type IdentityOutcome = {
  notices: Notice[]
  // "set": the answer leaves what the server holds open, so the row holds a doubt until a new read.
  // "clear": the answer says what the server holds, so a doubt of before is over. "keep": the
  // answer settles this request alone, and a doubt of before stays.
  doubt: "set" | "clear" | "keep"
  // The identity that a make or a replace put in force, which the cache takes before the read again.
  made: TransferIdentity | null
}

const phrase = (key: string) => ({ key: `settings.transferIdentity.${key}`, values: {} })

// An answer whose outcome is not known: the server says so, no answer came, the body does not read,
// or a proxy answered 5xx with no problem document of the server.
function unknownOutcome(problem: Problem): boolean {
  if (problem.type === UNCERTAIN || problem.type === NETWORK_PROBLEM_TYPE || problem.type === BAD_BODY_PROBLEM_TYPE) {
    return true
  }
  return problem.type === "about:blank" && problem.status >= 500
}

// What the page does with the answer of a make or a replace. Each answer shows as a toast, because
// the row has no form, and each one reads the identity and the health again. A 201 puts its identity
// in the cache first, so the new pin shows at once. An answer that leaves the server open sets the
// doubt of the row: another admin made one (409 exists), another make runs (429), the store was
// busy, where a change before can still take (503), or the outcome is not known.
export function identityOutcome(result: Result<TransferIdentityMade>): IdentityOutcome {
  if (result.ok) {
    const { replaced, ...identity } = result.data
    return {
      notices: [{ kind: "done", phrase: phrase(replaced ? "replaced" : "made") }],
      doubt: "clear",
      made: identity,
    }
  }
  const { problem } = result
  const doubt = (notice: Notice): IdentityOutcome => ({ notices: [notice], doubt: "set", made: null })
  const settled = (notice: Notice): IdentityOutcome => ({ notices: [notice], doubt: "keep", made: null })
  if (problem.type === EXISTS) return doubt({ kind: "info", phrase: phrase("exists") })
  if (problem.type === MAKE_BUSY && problem.status === 429) {
    return doubt({ kind: "failedPhrase", phrase: phrase("makeBusy") })
  }
  if (problem.type === BUSY) return doubt({ kind: "failedPhrase", phrase: phrase("storeBusy") })
  if (unknownOutcome(problem)) return doubt({ kind: "warning", phrase: phrase("uncertain") })
  // The store put the identity of before back, so no change of before can still take.
  if (problem.type === UNWRITTEN) {
    return { notices: [{ kind: "failedPhrase", phrase: phrase("unwritten") }], doubt: "clear", made: null }
  }
  // A make where the identity in force does not read. The words of the server give the API call,
  // so the console gives its own.
  if (problem.type === UNREADABLE) return settled({ kind: "failedPhrase", phrase: phrase("makeUnreadable") })
  // A store that did not open, and each other refusal, give the words of the server.
  return settled({ kind: "failed", problem })
}

type Apply = ReturnType<typeof startChange>

// The variables of a change: a replace or a make, and the mark of the identity that the page showed.
export type IdentityChange = { replace: boolean; before: string }

// The make, or with `replace` the replace. It keeps the session of its start (startChange). At the
// answer, it first stops a read of the identity that runs, because that read started before the
// answer, and a read again would join it where the query holds no data. Then it gives the row its
// doubt (identityOutcome). Then each answer reads the identity and the health again, and a 201 first
// puts its identity in the cache, under the same check of the session.
export function identityChange(onDoubt: (doubt: Doubt | null) => void, send?: typeof fetch) {
  return {
    mutationFn: ({ replace }: IdentityChange) => makeTransferIdentity(replace, send),
    onMutate: (_variables: IdentityChange, { client }: MutationFunctionContext): Apply => startChange(client),
    onSuccess: async (
      answer: Result<TransferIdentityMade>,
      { before }: IdentityChange,
      apply: Apply | undefined,
      { client }: MutationFunctionContext,
    ) => {
      if (!apply) return
      await client.cancelQueries({ queryKey: keys.transferIdentity })
      const { doubt, made } = identityOutcome(answer)
      if (doubt === "set") onDoubt({ before, reads: identityReads(client) })
      else if (doubt === "clear") onDoubt(null)
      const data: IdentityAnswer | undefined = made ? { kind: "made", identity: made } : undefined
      void apply({ kind: "transfer-identity", ...(data ? { data } : {}) })
    },
  }
}
