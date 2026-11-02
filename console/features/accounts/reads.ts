// The reads and the changes of the Accounts page and of Your account on the cache of queries
// (07-server-state.md, "Query keys" and "Changes"). The history is an infinite query, newest
// first, with `before` as the page parameter. Each change is a mutation. Tests give their own
// fetch as the last parameter.
import type { MutationFunctionContext, QueryFunctionContext, QueryKey } from "@tanstack/query-core"

import {
  type AccountChangeRow,
  type ChangeAccount,
  createAccount,
  type NewAccount,
  readAccountHistory,
  type NewPassword,
  readAccounts,
  removeAccount,
  setPassword,
  changeAccount,
} from "../../lib/api/accounts.ts"
import { type Result, unwrap } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { NETWORK_PROBLEM_TYPE } from "../../lib/api/problem.ts"
import { type Created, createToken, readTokens, revokeToken } from "../../lib/api/tokens.ts"
import { makeAccount, type MakeOutcome } from "./make.ts"
import { changeOwnPassword, type OwnPasswordOutcome } from "./password-change.ts"
import { pageBelow } from "../../lib/older-pages.ts"
import { FIRST_HISTORY_PAGE, HISTORY_PAGE, pagesHistory } from "./paging.ts"

// send is the fetch of a test. It does not change what a read means, so it stays out of each key.

export function accountsQuery(send?: typeof fetch) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.accounts,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readAccounts(signal, send)),
  }
}

// An admin gets the tokens of every account, and Your account keeps those of the user.
export function tokensQuery(send?: typeof fetch) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.tokens,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readTokens(signal, send)),
  }
}

export const seqOf = (change: AccountChangeRow) => change.seq

// The pages of the history. A server that sends no `seq` gives no pages.
export function accountHistoryQuery(send?: typeof fetch) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.accountHistory,
    queryFn: async ({ pageParam, signal }: QueryFunctionContext<QueryKey, number | undefined>) => {
      const page = pageParam === undefined ? FIRST_HISTORY_PAGE : { before: pageParam, limit: HISTORY_PAGE }
      return unwrap(await readAccountHistory(page, signal, send))
    },
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (_last: AccountChangeRow[], pages: AccountChangeRow[][]) =>
      pageBelow(pages, seqOf, pagesHistory(pages[0] ?? [])),
  }
}

type Apply = ReturnType<typeof startChange>

// One change of an account or a token. It keeps the session of its start (startChange), and the
// answer of a later session changes nothing. Where `changed` holds, it marks the accounts, the
// tokens and the history stale ("account" and "token" of keys.ts give all three).
function change<V, R>(kind: "account" | "token", run: (variables: V) => Promise<R>, changed: (answer: R) => boolean) {
  return {
    mutationFn: run,
    onMutate: (_variables: V, { client }: MutationFunctionContext): Apply => startChange(client),
    onSuccess: (answer: R, _variables: V, apply: Apply | undefined) => {
      if (apply && changed(answer)) void apply({ kind })
    },
  }
}

// The options of a change, of which only the run is needed.
type Options<V, R> = Pick<ReturnType<typeof change<V, R>>, "mutationFn"> & Partial<ReturnType<typeof change<V, R>>>

// A change whose variables hold a password, or whose answer holds the secret of a token. It never
// waits in the cache: it leaves it as it settles, by the identity of its variables, so no timer
// keeps the secret (gcTime 0 is the fallback). Its variables are an object of their own.
function secret<V extends object, R>(options: Options<V, R>) {
  return {
    ...options,
    gcTime: 0,
    onSettled: (
      _answer: R | undefined,
      _error: unknown,
      variables: V,
      _apply: unknown,
      { client }: MutationFunctionContext,
    ) => {
      const cache = client.getMutationCache()
      for (const mutation of cache.findAll({ predicate: (found) => found.state.variables === variables })) {
        cache.remove(mutation)
      }
    },
  }
}

const ok = (answer: Result<unknown>) => answer.ok
// A removal changed the lists where it worked, where the row was gone already (404), and where no
// answer came, because the removal may have applied, as the rule of a rollback says. A refusal
// changed nothing.
const gone = (answer: Result<unknown>) =>
  answer.ok || answer.problem.status === 404 || answer.problem.type === NETWORK_PROBLEM_TYPE

export type NewAccountInput = { account: NewAccount; password: string }

// "New account": the account, then its password (makeAccount). A refusal made no account.
export function makeChange(send?: typeof fetch) {
  const options = change(
    "account",
    ({ account, password }: NewAccountInput): Promise<MakeOutcome> =>
      makeAccount(
        account,
        password,
        (body) => createAccount(body, send),
        (id, body) => setPassword(id, body, send),
      ),
    (outcome: MakeOutcome) => outcome.kind !== "refused",
  )
  return secret(options)
}

export function editChange(send?: typeof fetch) {
  return change(
    "account",
    ({ id, change: body }: { id: string; change: ChangeAccount }) => changeAccount(id, body, send),
    ok,
  )
}

// An admin sets the password of another account, with no current password.
export function passwordChange(send?: typeof fetch) {
  const options = change(
    "account",
    ({ id, password }: { id: string; password: string }) => setPassword(id, { password }, send),
    ok,
  )
  return secret(options)
}

// The change of your own password, with the current password (changeOwnPassword). A change that
// worked ends the session, so it marks nothing: the login page opens. A refusal changed nothing.
// setPassword sends it with ignoreUnauthorized, so a 401 for a wrong current password does not end
// the session. The one read of the tokens after a 401 runs with the handler on.
export function ownPasswordChange(send?: typeof fetch) {
  return secret({
    mutationFn: ({ id, password }: { id: string; password: NewPassword }): Promise<OwnPasswordOutcome> =>
      changeOwnPassword(
        id,
        password,
        (account, body) => setPassword(account, body, send),
        () => readTokens(undefined, send),
      ),
  })
}

export function removeChange(send?: typeof fetch) {
  return change("account", (id: string) => removeAccount(id, send), gone)
}

// The server shows the secret of a new token once.
export function tokenAdd(send?: typeof fetch) {
  return secret(change("token", ({ label }: { label: string | undefined }) => createToken(label, send), ok))
}

// The secret of a new token, out of the mutation: the dialog keeps it in its own state alone. The
// cache dropped the mutation as it settled, and the reset drops the answer from the observer.
export function takeSecret(answer: { data: Created }, reset: () => void): string {
  reset()
  return answer.data.token
}

export function tokenRevoke(send?: typeof fetch) {
  return change("token", (id: string) => revokeToken(id, send), gone)
}
