// The account routes: list, make, change and remove accounts, read the history
// of the account changes, and set a password. Every route but the password
// route needs an admin. Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import { withQuery } from "./query-string.ts"
import type { components, operations } from "./schema.d.ts"

export type AccountRow = components["schemas"]["AccountRow"]
export type AccountChangeRow = components["schemas"]["AccountChangeRow"]
export type NewAccount = components["schemas"]["NewAccount"]
export type ChangeAccount = components["schemas"]["ChangeAccount"]
export type NewPassword = components["schemas"]["NewPassword"]

// One page of the history, as the query of the route. `before` asks for the
// changes with a smaller `seq`, and no `before` starts at the newest change.
// `limit` is from 1 to 1000, and the server takes 200 without it.
export type AccountHistoryPage = NonNullable<operations["account_history"]["parameters"]["query"]>

export function readAccounts(signal?: AbortSignal, send?: typeof fetch): Promise<Result<AccountRow[]>> {
  return request<AccountRow[]>("GET", "/api/accounts", { signal }, send)
}

// The server answers 201 with the new row. The account has no password yet.
export function createAccount(account: NewAccount, send?: typeof fetch): Promise<Result<AccountRow>> {
  return request<AccountRow>("POST", "/api/accounts", { body: account }, send)
}

// Send only the changed fields. An empty display clears it.
export function changeAccount(id: string, change: ChangeAccount, send?: typeof fetch): Promise<Result<AccountRow>> {
  return request<AccountRow>("PATCH", accountPath(id), { body: change }, send)
}

// The server answers 204. The tokens and the sessions of the account go too.
export function removeAccount(id: string, send?: typeof fetch): Promise<Result<undefined>> {
  return request<undefined>("DELETE", accountPath(id), {}, send)
}

// One page, the newest first. An empty page is the end of the history. An
// older server gives the newest 200 changes, with no `seq` and no pages.
export function readAccountHistory(
  page: AccountHistoryPage,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<AccountChangeRow[]>> {
  const path = withQuery("/api/accounts/history", page)
  return request<AccountChangeRow[]>("GET", path, { signal }, send)
}

// The server answers 204 and ends every session of the account. In the
// change of the own password, a wrong current password answers 401, which
// must not end the session of the console, so the 401 handler does not run
// then. An admin who sets the password of another account sends no current
// password, so a 401 there means that the session ended.
export function setPassword(id: string, password: NewPassword, send?: typeof fetch): Promise<Result<undefined>> {
  const ignoreUnauthorized = password.current !== undefined
  return request<undefined>("PUT", `${accountPath(id)}/password`, { body: password, ignoreUnauthorized }, send)
}

function accountPath(id: string): string {
  return `/api/accounts/${encodeURIComponent(id)}`
}
