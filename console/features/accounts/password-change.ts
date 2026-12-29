// The change of the own password on Your account. The server ends every
// session of the account, this one too, so a change that worked ends
// the session of the console.
// The page gives the functions of lib/api/, and a test gives its own.
import type { NewPassword, PasswordSet } from "../../lib/api/accounts.ts"
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import * as store from "../../lib/session/store.ts"
import { tell } from "../../lib/session/tabs.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { type OwnPasswordPlace, ownPasswordPhrase, ownPasswordPlace } from "./view.ts"

// - changed: the session has ended with the reason "logout", so the login
//   page opens with no next. `tokensEnded` counts the API tokens of the
//   account that the new password ended.
// - refused: the problem, and the place where it shows.
export type OwnPasswordOutcome =
  { kind: "changed"; tokensEnded: number } | { kind: "refused"; problem: Problem; place: OwnPasswordPlace }

export async function changeOwnPassword(
  id: string,
  password: NewPassword,
  set: (id: string, password: NewPassword) => Promise<Result<PasswordSet>>,
  // One read with the handler of an ended session on. A 401 can also be a
  // session that ended. The page reads nothing on a timer, so this read
  // ends the session of the console then. With a live session it changes
  // nothing.
  check: () => Promise<unknown>,
): Promise<OwnPasswordOutcome> {
  // The session that sent the change. A newer session must not end.
  const sentUnder = store.generation()
  const ends = store.get()?.expiresAt
  const answer = await set(id, password)
  if (answer.ok) {
    store.clear(sentUnder, "logout")
    tell("logout", ends)
    return { kind: "changed", tokensEnded: answer.data.tokens_ended }
  }
  const place = ownPasswordPlace(answer.problem)
  if (place === "current") void check()
  return { kind: "refused", problem: answer.problem, place }
}

// What the form does after a submission. Each answer of the server clears the three fields, so no
// password stays in the state of the form: a change that worked, every refusal, and a send that
// threw (null). The check of the console ("checked", a password too short or two that differ)
// keeps them, so the user can fix them. `current` and `fresh` are the problems under "Current
// password" and "New password". `toast` is the words of a change, which count the API tokens
// that ended, the problem of the failed toast, or null.
export type OwnPasswordStep = {
  clear: boolean
  current: Problem | null
  fresh: Problem | null
  toast: { changed: Phrase } | Problem | null
}

export function ownPasswordStep(outcome: OwnPasswordOutcome | { kind: "checked" } | null): OwnPasswordStep {
  const step: OwnPasswordStep = { clear: true, current: null, fresh: null, toast: null }
  if (outcome === null) return step
  if (outcome.kind === "checked") return { ...step, clear: false }
  if (outcome.kind === "changed") return { ...step, toast: { changed: ownPasswordPhrase(outcome.tokensEnded) } }
  // The form takes a refusal of the code itself, and keeps the passwords.
  if (outcome.place === "current") return { ...step, current: outcome.problem }
  if (outcome.place === "new") return { ...step, fresh: outcome.problem }
  return { ...step, toast: outcome.problem }
}
