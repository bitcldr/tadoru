// The change of the own password on Your account. The server ends every
// session of the account, this one too, so a change that worked ends the
// session of the console. The design is in docs/04-server/05-accounts.md.
// The page gives the functions of lib/api/, and a test gives its own.
import type { NewPassword } from "../../lib/api/accounts.ts"
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import * as store from "../../lib/session/store.ts"
import { type OwnPasswordPlace, ownPasswordPlace } from "./view.ts"

// - changed: the session has ended with the reason "logout", so the login
//   page opens with no next.
// - refused: the problem, and the place where it shows.
export type OwnPasswordOutcome = { kind: "changed" } | { kind: "refused"; problem: Problem; place: OwnPasswordPlace }

export async function changeOwnPassword(
  id: string,
  password: NewPassword,
  set: (id: string, password: NewPassword) => Promise<Result<undefined>>,
  // One read with the handler of an ended session on. A 401 can also be a
  // session that ended. The page reads nothing on a timer, so this read
  // ends the session of the console then. With a live session it changes
  // nothing.
  check: () => Promise<unknown>,
): Promise<OwnPasswordOutcome> {
  // The session that sent the change. A newer session must not end.
  const sentUnder = store.generation()
  const answer = await set(id, password)
  if (answer.ok) {
    store.clear(sentUnder, "logout")
    return { kind: "changed" }
  }
  const place = ownPasswordPlace(answer.problem)
  if (place === "current") void check()
  return { kind: "refused", problem: answer.problem, place }
}
