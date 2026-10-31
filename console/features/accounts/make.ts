// "New account" takes two requests: the server makes an account with no
// password, then the console sets its password. The design is in
// docs/04-server/05-accounts.md. The page gives the two functions of
// lib/api/accounts.ts, and a test gives its own.
import type { AccountRow, NewAccount, NewPassword } from "../../lib/api/accounts.ts"
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"

// - made: the account exists and has its password.
// - refused: the server made no account. The dialog shows the problem and
//   keeps its values.
// - noPassword: the account exists, but the server refused its password.
//   Its row shows "None" and offers "Set password".
export type MakeOutcome =
  | { kind: "made"; account: AccountRow }
  | { kind: "refused"; problem: Problem }
  | { kind: "noPassword"; account: AccountRow; problem: Problem }

export async function makeAccount(
  account: NewAccount,
  password: string,
  create: (account: NewAccount) => Promise<Result<AccountRow>>,
  set: (id: string, password: NewPassword) => Promise<Result<undefined>>,
): Promise<MakeOutcome> {
  const made = await create(account)
  if (!made.ok) return { kind: "refused", problem: made.problem }
  // An admin sets the password of another account with no current one.
  const done = await set(made.data.id, { password })
  if (!done.ok) return { kind: "noPassword", account: made.data, problem: done.problem }
  return { kind: "made", account: made.data }
}
