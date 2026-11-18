// What the page does with the answer of a write or a clear of a secret, as a pure function, so a
// test holds each row of the table of answers (docs/07-parity/01-new-settings.md, "The secret").
// It never sees the value: the answer holds none.

import type { Result } from "../../lib/api/client.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import type { SecretChanged } from "../../lib/api/secrets.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { Phrase } from "../../lib/phrase.ts"

export type SecretChange = "write" | "clear"

// What shows in the drawer of a write that stays open. "server": the words of the server under
// the input. "phrase": the words of the console, with "Try again" where `retry` is true. "failure":
// the problem with "Try again".
export type SecretError =
  | { kind: "server"; problem: Problem }
  | { kind: "phrase"; phrase: Phrase; retry: boolean }
  | { kind: "failure"; problem: Problem }

export type SecretOutcome = {
  // The drawer of a write closes. A clear has no drawer.
  close: boolean
  // The state can have changed, so the read of the secrets runs again.
  reread: boolean
  notices: Notice[]
  // What the drawer of a write shows. A clear shows each failure as a toast, so it has none.
  error: SecretError | null
}

const SECRET_REFUSED = "/problems/secret-refused"
const SECRET_UNWRITTEN = "/problems/secret-unwritten"
const SECRET_UNCERTAIN = "/problems/secret-uncertain"

const RELOADS: Readonly<Record<string, string>> = {
  served: "served",
  failed: "failed",
  next_request: "nextRequest",
  none: "none",
}
const REASONS = new Set(["does_not_open", "refused", "moved"])

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key, values })

export function secretOutcome(change: SecretChange, result: Result<SecretChanged>): SecretOutcome {
  if (result.ok) return { close: true, reread: true, notices: [changedNotice(change, result.data)], error: null }
  const { problem } = result
  const clear = change === "clear"
  // A 503 secret-uncertain can mean that the change is in place, or that the server does not know
  // whether it took. So the words claim neither, and a write keeps its drawer and its value.
  if (problem.type === SECRET_UNCERTAIN) {
    if (clear)
      return {
        close: false,
        reread: true,
        notices: [{ kind: "warning", phrase: phrase("settings.secret.uncertainClear") }],
        error: null,
      }
    return {
      close: false,
      reread: true,
      notices: [],
      error: { kind: "phrase", phrase: phrase("settings.secret.uncertain"), retry: false },
    }
  }
  // After a network problem, a timeout or a 200 whose body does not read, the server can have
  // written or cleared the value.
  if (problem.type === NETWORK_PROBLEM_TYPE || problem.type === BAD_BODY_PROBLEM_TYPE) {
    const words = phrase(clear ? "settings.secret.unknownClear" : "settings.secret.unknown")
    return failure(change, { kind: "phrase", phrase: words, retry: false }, true)
  }
  if (problem.type === SECRET_UNWRITTEN) {
    const words = phrase(clear ? "settings.secret.unwrittenClear" : "settings.secret.unwritten")
    return failure(change, { kind: "phrase", phrase: words, retry: true }, false)
  }
  const server = problem.type === SECRET_REFUSED || problem.status === 413 || problem.status === 422
  return failure(change, server ? { kind: "server", problem } : { kind: "failure", problem }, false)
}

// The toast of a change that took: the words of its reload, with the reason of a failed reload.
function changedNotice(change: SecretChange, answer: SecretChanged): Notice {
  const verb = change === "clear" ? "cleared" : "saved"
  const reload = RELOADS[answer.reload] ?? "other"
  if (reload !== "failed") return { kind: "done", phrase: phrase(`settings.secret.${verb}.${reload}`) }
  const reason = answer.reason ?? null
  const description =
    reason === null
      ? undefined
      : REASONS.has(reason)
        ? phrase(`settings.secret.reason.${reason}`)
        : phrase("settings.secret.reason.other", { reason })
  return { kind: "warning", phrase: phrase(`settings.secret.${verb}.failed`), ...(description ? { description } : {}) }
}

// A write keeps its drawer open with the error in it. A clear has no drawer, so the error becomes
// an error toast: the words of the server, or the words of the console.
function failure(change: SecretChange, error: SecretError, reread: boolean): SecretOutcome {
  if (change === "write") return { close: false, reread, notices: [], error }
  const notice: Notice =
    error.kind === "phrase"
      ? { kind: "failedPhrase", phrase: error.phrase }
      : { kind: "failed", problem: error.problem }
  return { close: false, reread, notices: [notice], error: null }
}
