// The reads and the changes of the Accounts page and of Your account on the cache of queries.
// The history is an infinite query, newest first, with `before` as the page parameter. Each
// change is a mutation. Tests give their own fetch as the last parameter.
import type { MutationFunctionContext, QueryFunctionContext, QueryKey } from "@tanstack/query-core"

import {
  type AccountChangeRow,
  type ChangeAccount,
  createAccount,
  type AccountRow,
  type NewAccount,
  readAccountHistory,
  readAccountRights,
  type NewPassword,
  readAccounts,
  removeAccount,
  setAccountRights,
  setPassword,
  changeAccount,
} from "../../lib/api/accounts.ts"
import {
  addMember,
  type ChangeAccountGroup,
  changeGroup,
  createGroup,
  deleteGroup,
  type NewAccountGroup,
  type NewGroupMember,
  type RightsList,
  setGroupRights,
  readAccountGroups,
  removeMember,
} from "../../lib/api/account-groups.ts"
import { type Result, unwrap } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { isUnknown, NETWORK_PROBLEM_TYPE } from "../../lib/api/problem.ts"
import type { ProofPart } from "../../lib/api/proof.ts"
import { readOwnRights } from "../../lib/api/session.ts"
import {
  beginFactor,
  type FactorOffAnswer,
  FACTOR_OFF_PROBLEM_TYPE,
  type FirstCode,
  type FirstCodeAnswer,
  isOpenEnd,
  renewCodes,
  takeFactor,
  takeOwnFactor,
  turnFactorOn,
} from "../../lib/api/second-factor.ts"
import { ENDS_SESSION } from "../../lib/api/query-client.ts"
import { secretChange } from "../../lib/api/secret-change.ts"
import { isOfAnother } from "../../lib/session/store.ts"
import { endSession, endSessions, readSessions } from "../../lib/api/sessions.ts"
import {
  createAccountToken,
  type Created,
  createToken,
  readTokens,
  revokeToken,
  type TokenInput,
} from "../../lib/api/tokens.ts"
import { changeOwnPassword, type OwnPasswordOutcome } from "./password-change.ts"
import { pageBelow } from "../../lib/older-pages.ts"
import { isStale } from "./rights-draft.ts"
import { FIRST_HISTORY_PAGE, HISTORY_PAGE, pagesHistory } from "./paging.ts"

// send is the fetch of a test. It does not change what a read means, so it stays out of each key.

export function accountsQuery(send?: typeof fetch) {
  return {
    queryKey: keys.accounts,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readAccounts(signal, send)),
  }
}

// What one account can do. An account reads its own, and an admin reads each one.
export function accountRightsQuery(id: string, send?: typeof fetch) {
  return {
    queryKey: keys.accountRights(id),
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readAccountRights(id, signal, send)),
  }
}

export function groupsQuery(send?: typeof fetch) {
  return {
    queryKey: keys.accountGroups,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readAccountGroups(signal, send)),
  }
}

// An admin gets the tokens of every account, and Your account keeps those of the user.
export function tokensQuery(send?: typeof fetch) {
  return {
    queryKey: keys.tokens,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readTokens(signal, send)),
  }
}

// "own" holds the sessions of the user, and "all" those of every account, which only an admin reads.
export function sessionsQuery(of: "own" | "all", send?: typeof fetch) {
  return {
    queryKey: keys.sessionsOf(of),
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readSessions(of, signal, send)),
  }
}

export const seqOf = (change: AccountChangeRow) => change.seq

// The pages of the history. A server that sends no `seq` gives no pages.
export function accountHistoryQuery(send?: typeof fetch) {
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
type Kind = "account" | "account-rights" | "account-group" | "token" | "sessions"

// One change of an account, a group, a token or the sessions. It keeps the session of its start (startChange), and the
// answer of a later session changes nothing. Where `changed` holds, it marks the lists of its
// kind stale (keys.ts).
function change<V, R>(
  kind: Kind | ((answer: R) => Kind),
  run: (variables: V) => Promise<R>,
  changed: (answer: R) => boolean,
  // The fetch of a test, for the read of the own rights.
  send: typeof fetch | undefined,
) {
  return {
    mutationFn: run,
    onMutate: (_variables: V, { client }: MutationFunctionContext): Apply => startChange(client),
    onSuccess: (answer: R, _variables: V, apply: Apply | undefined) => {
      if (!apply || !changed(answer)) return
      const what = typeof kind === "function" ? kind(answer) : kind
      void apply({ kind: what })
      // The user can be the account, or a member of the group.
      if (what !== "token" && what !== "sessions") void readOwnRights(send)
    },
  }
}

const ok = (answer: Result<unknown>) => answer.ok
// A removal changed the lists where it worked, where the row was gone already (404), and where no
// answer came, because the removal may have applied, as the rule of a rollback says. A refusal
// changed nothing.
export const changedLists = (answer: Result<unknown>) =>
  answer.ok || answer.problem.status === 404 || answer.problem.type === NETWORK_PROBLEM_TYPE

// "New account": the account with its first password, in one request. The variables hold that
// password and the one of the user.
export function makeChange(send?: typeof fetch) {
  return secretChange(
    change("account", (account: NewAccount): Promise<Result<AccountRow>> => createAccount(account, send), ok, send),
  )
}

// The variables hold the password of the user where the edit gives the role admin.
export function editChange(send?: typeof fetch) {
  return secretChange(
    change(
      "account",
      ({ id, change: body }: { id: string; change: ChangeAccount }) => changeAccount(id, body, send),
      ok,
      send,
    ),
  )
}

// Turns an account off or on, with the proof of the user where the switch needs one.
export type AccountSwitch = { id: string; off: boolean } & ProofPart

export function accountSwitch(send?: typeof fetch) {
  return secretChange(
    change(
      "account",
      ({ id, off, ...proof }: AccountSwitch) => changeAccount(id, { disabled: off, ...proof }, send),
      changedLists,
      send,
    ),
  )
}

// An admin sets the password of another account, with the password of the admin as the proof and no
// current password.
export function passwordChange(send?: typeof fetch) {
  return secretChange(
    change(
      "account",
      ({ id, password }: { id: string; password: NewPassword }) => setPassword(id, password, send),
      ok,
      send,
    ),
  )
}

// The change of your own password, with the current password (changeOwnPassword). A change that
// worked ends the session, so it marks nothing: the login page opens. A refusal changed nothing.
// setPassword sends it with ignoreUnauthorized, so a 401 for a wrong current password does not end
// the session. The one read of the tokens after a 401 runs with the handler on.
export function ownPasswordChange(send?: typeof fetch) {
  return secretChange({
    mutationFn: ({ id, password }: { id: string; password: NewPassword }): Promise<OwnPasswordOutcome> =>
      changeOwnPassword(
        id,
        password,
        (account, body) => setPassword(account, body, send),
        () => readTokens(undefined, send),
      ),
    meta: ENDS_SESSION,
  })
}

// The two steps that turn on the second factor of the user. The variables hold the password or the code, and
// the answers hold the secret or the recovery codes, so both leave the cache as they settle.
export function factorBegin(send?: typeof fetch) {
  return secretChange({
    mutationFn: ({ account, ...mine }: { account: string } & ProofPart) => beginFactor(account, mine, send),
  })
}

export function factorTurnOn(send?: typeof fetch) {
  return secretChange({
    mutationFn: ({ account, ...first }: { account: string } & FirstCode) => turnFactorOn(account, first, send),
    onSuccess: factorChanged(send, (answer) => answer.ok || ("found" in answer && answer.found === "on")),
  })
}

// Takes the second factor of another account away, with the proof of the user. A factor that is off already, and
// a removal whose outcome is not known, make the lists old too.
export function factorRemove(send?: typeof fetch) {
  return secretChange(
    change(
      "account",
      ({ id, ...part }: { id: string } & ProofPart) => takeFactor(id, part, send),
      (answer) =>
        changedLists(answer) ||
        (!answer.ok && (answer.problem.type === FACTOR_OFF_PROBLEM_TYPE || isUnknown(answer.problem))),
      send,
    ),
  )
}

// Ten new recovery codes. The variables hold the password, and the answer holds the codes.
export function codesRenew(send?: typeof fetch) {
  return secretChange({
    mutationFn: ({ account, ...mine }: { account: string } & ProofPart) => renewCodes(account, mine, send),
    onSuccess: factorChanged(send, touchesFactor),
  })
}

export function ownFactorOff(send?: typeof fetch) {
  return secretChange({
    mutationFn: ({ account, ...mine }: { account: string } & ProofPart) => takeOwnFactor(account, mine, send),
    onSuccess: factorChanged(send, touchesFactor),
  })
}

type OwnFactorAnswer = Result<unknown> | FirstCodeAnswer | FactorOffAnswer

// True where the change is done or can be done, or where another one took the factor away before.
const touchesFactor = (answer: OwnFactorAnswer) =>
  answer.ok || answer.problem.type === FACTOR_OFF_PROBLEM_TYPE || isOpenEnd(answer.problem)

// After a change of the own factor: the other sessions can have ended, and the history has a new row. The
// answer can renew the session, so the marks belong to the session of now and not to the one of the start.
// But where another account logged in since, they say nothing of it. The new read of the session takes the
// place of one that began before the change. An answer with `found` had its read already.
function factorChanged(send: typeof fetch | undefined, isOld: (answer: OwnFactorAnswer) => boolean) {
  return (
    answer: OwnFactorAnswer,
    { account }: { account: string },
    _apply: unknown,
    context: MutationFunctionContext,
  ) => {
    if (!isOld(answer) || isOfAnother(account)) return
    void startChange(context.client)({ kind: "account" })
    if (!("found" in answer)) void readOwnRights(send)
  }
}

export function removeChange(send?: typeof fetch) {
  return change("account", (id: string) => removeAccount(id, send), changedLists, send)
}

// The variables of the two hold the password of the user where the group gets the role admin.
export function groupAdd(send?: typeof fetch) {
  return secretChange(change("account-group", (group: NewAccountGroup) => createGroup(group, send), changedLists, send))
}

export function groupEdit(send?: typeof fetch) {
  return secretChange(
    change(
      "account-group",
      ({ id, change: body }: { id: string; change: ChangeAccountGroup }) => changeGroup(id, body, send),
      changedLists,
      send,
    ),
  )
}

export function groupRemove(send?: typeof fetch) {
  return change("account-group", (id: string) => deleteGroup(id, send), changedLists, send)
}

export type NewRights = { id: string; rights: RightsList; tag: string }

// A set of rights that somebody changed meanwhile makes the page old too, and so does a save whose outcome is
// not known.
const changedRights = (answer: Result<unknown>) =>
  changedLists(answer) || (!answer.ok && (isStale(answer.problem) || isUnknown(answer.problem)))

// The whole set of the rights of a group.
export function groupRights(send?: typeof fetch) {
  return change(
    "account-group",
    ({ id, rights, tag }: NewRights) => setGroupRights(id, rights, tag, send),
    changedRights,
    send,
  )
}

// The whole set of the own rights of an account. A 404 says that the account is gone, so every list is old.
export function accountRights(send?: typeof fetch) {
  return change(
    (answer: Result<unknown>) => (!answer.ok && answer.problem.status === 404 ? "account" : "account-rights"),
    ({ id, rights, tag }: NewRights) => setAccountRights(id, rights, tag, send),
    changedRights,
    send,
  )
}

// One account of one group, by their ids.
export type Member = { group: string; account: string }

// The variables hold the password of the user where the group has the role admin. A 404 can say that the
// account is gone, so the list of the accounts is old too.
export function memberAdd(send?: typeof fetch) {
  return secretChange(
    change(
      (answer: Result<void>) => (!answer.ok && answer.problem.status === 404 ? "account" : "account-group"),
      ({ group, account, body }: Member & { body: NewGroupMember }) => addMember(group, account, body, send),
      changedLists,
      send,
    ),
  )
}

export function memberRemove(send?: typeof fetch) {
  return change("account-group", ({ group, account }: Member) => removeMember(group, account, send), changedLists, send)
}

// The server shows the secret of a new token once. The variables hold the password of the user,
// so the change leaves the cache as it settles, and the form resets it after each answer.
// Where the outcome is unknown, the server can have made the token, so the list reads again. `account` is the
// account that the token acts as, and without it the token acts as the user.
export function tokenAdd(send?: typeof fetch) {
  return secretChange(
    change(
      // An account that is gone took its sessions and its groups with it.
      (answer: Result<Created>) => (!answer.ok && answer.problem.status === 404 ? "account" : "token"),
      ({ account, ...token }: TokenInput & { account?: string }) =>
        account === undefined ? createToken(token, send) : createAccountToken(account, token, send),
      (answer) => changedLists(answer) || (!answer.ok && isUnknown(answer.problem)),
      send,
    ),
  )
}

// The answer with its secret, such as a new token, out of the mutation: the form keeps it in its own state
// alone. The cache dropped the mutation as it settled, and the reset drops the answer from the observer.
export function takeSecret<T>(answer: { data: T }, reset: () => void): T {
  reset()
  return answer.data
}

export function tokenRevoke(send?: typeof fetch) {
  return change("token", (id: string) => revokeToken(id, send), changedLists, send)
}

export function sessionEnd(send?: typeof fetch) {
  return change("sessions", (id: string) => endSession(id, send), changedLists, send)
}

// "keepThis" ends each session of the user but the one of this page.
export type SessionsEnd = { account: string; keepThis: boolean }

// A 404 says that the account is gone, so the list of the accounts is old too.
export function sessionsEnd(send?: typeof fetch) {
  return change(
    (answer: Result<void>) => (!answer.ok && answer.problem.status === 404 ? "account" : "sessions"),
    ({ account, keepThis }: SessionsEnd) => endSessions(account, keepThis, send),
    changedLists,
    send,
  )
}
