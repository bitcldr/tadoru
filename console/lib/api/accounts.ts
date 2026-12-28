// The account routes: list, make, change and remove accounts, read the history
// of the account changes, set a password, and read and set the rights of an
// account. Every route needs an admin, but for the password and the read of the
// rights of the own account. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import {
  accountHistory,
  createAccount as postAccount,
  deleteAccount,
  patchAccount,
  readAccounts as listAccounts,
  readAccountRights as getAccountRights,
  setAccountRights as putAccountRights,
  setPassword as putPassword,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { PROOF_META } from "./proof.ts"

export type AccountRow = Gen.AccountRow
export type AccountChangeRow = Gen.AccountChangeRow
export type NewAccount = Gen.NewAccount
export type ChangeAccount = Gen.ChangeAccount
export type ChangedAccount = Gen.ChangedAccount
export type NewPassword = Gen.NewPassword
export type PasswordSet = Gen.PasswordSet
export type AccountRights = Gen.AccountRights

// One page of the history, as the query of the route. `before` asks for the
// changes with a smaller `seq`, and no `before` starts at the newest change.
// `limit` is from 1 to 1000, and the server takes 200 without it.
export type AccountHistoryPage = NonNullable<Gen.AccountHistoryData["query"]>

export function readAccounts(signal?: AbortSignal, send?: typeof fetch): Promise<Result<AccountRow[]>> {
  return call(listAccounts({ signal, fetch: send }))
}

// The server answers 201 with the new row. A body with a first password makes an account that can log
// in, and needs the proof of the user (proof.ts).
export function createAccount(account: NewAccount, send?: typeof fetch): Promise<Result<AccountRow>> {
  return call(postAccount({ body: account, meta: PROOF_META, fetch: send }))
}

// Send only the changed fields. An empty display clears it. `disabled` turns the account off or on, and
// the answer counts the sessions that ended or the tokens that work again. A role that becomes admin needs
// the proof of the user, and so does an account with administrator rights that turns on again.
export function changeAccount(id: string, change: ChangeAccount, send?: typeof fetch): Promise<Result<ChangedAccount>> {
  return call(patchAccount({ path: { account: id }, body: change, meta: PROOF_META, fetch: send }))
}

// The server answers 204. The tokens and the sessions of the account go too.
export function removeAccount(id: string, send?: typeof fetch): Promise<Result<void>> {
  return call(deleteAccount({ path: { account: id }, fetch: send }))
}

// One page, the newest first. An empty page is the end of the history. An
// older server gives the newest 200 changes, with no `seq` and no pages.
export function readAccountHistory(
  page: AccountHistoryPage,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<AccountChangeRow[]>> {
  return call(accountHistory({ query: page, signal, fetch: send }))
}

// The server answers 200 with the count of the API tokens of the account
// that ended, and ends every session and every API token of the account. In
// the change of the own password, a wrong current password answers 401,
// which must not end the session of the console, so the 401 handler does
// not run then. An admin who sets the password of another account sends no
// current password, but the proof of the user, and a 401 that names it keeps
// the session.
export function setPassword(id: string, password: NewPassword, send?: typeof fetch): Promise<Result<PasswordSet>> {
  const meta = password.current === undefined ? PROOF_META : { ignoreUnauthorized: true }
  return call(putPassword({ path: { account: id }, body: password, meta, fetch: send }))
}

// What the account can do, with each giver: its role, its own rights and each of its groups.
export function readAccountRights(
  id: string,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<AccountRights>> {
  return call(getAccountRights({ path: { account: id }, signal, fetch: send }))
}

// The body is the whole set of the own rights. `tag` is the one of `own` of the read, as it came: the server
// refuses the change where the own rights moved since (`stale-rights`).
export function setAccountRights(
  id: string,
  rights: Gen.RightsList,
  tag: string,
  send?: typeof fetch,
): Promise<Result<Gen.TaggedRights>> {
  return call(putAccountRights({ path: { account: id }, headers: { "if-match": tag }, body: rights, fetch: send }))
}
