// The reads of the Accounts page and of Your account.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { InfiniteQueryObserver, MutationObserver, QueryObserver } from "@tanstack/query-core"

import {
  accountHistoryQuery,
  accountRights,
  accountRightsQuery,
  accountSwitch,
  accountsQuery,
  groupAdd,
  groupEdit,
  groupRemove,
  groupRights,
  groupsQuery,
  memberAdd,
  memberRemove,
  editChange,
  factorRemove,
  makeChange,
  ownPasswordChange,
  passwordChange,
  removeChange,
  sessionEnd,
  sessionsEnd,
  sessionsQuery,
  takeSecret,
  tokenAdd,
  tokenRevoke,
  tokensQuery,
} from "../../../features/accounts/reads.ts"
import type { AccountChangeRow } from "../../../lib/api/accounts.ts"
import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

afterEach(() => {
  session.clear()
  setUnauthorizedHandler(null)
})

const change = (seq?: number) =>
  ({ ...(seq === undefined ? {} : { seq }), at: 0, actor: "a", action: "password", account: "b" }) as AccountChangeRow

// A server that answers each call with the next answer of its list, and keeps each call.
function server(...answers: (() => Response)[]) {
  const { calls, send } = stubFetch(() => (answers.shift() ?? (() => json([])))())
  return { lines: () => calls.map((call) => `${call.init.method} ${call.url}`), send }
}

const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

test("the accounts and the tokens read under their keys", async () => {
  const { lines, send } = server(
    () => json([{ id: "1", name: "ada" }]),
    () => json([{ id: "t1" }]),
  )
  const client = makeQueryClient()
  assert.deepEqual(accountsQuery(send).queryKey, ["accounts", "list"])
  assert.deepEqual(tokensQuery(send).queryKey, ["tokens"])
  assert.deepEqual(await client.query(accountsQuery(send)), [{ id: "1", name: "ada" }])
  assert.deepEqual(await client.query(tokensQuery(send)), [{ id: "t1" }])
  assert.deepEqual(lines(), ["GET /api/accounts", "GET /api/tokens"])
})

test("a failed read of the tokens throws its problem", async () => {
  const { send } = server(() => problem(403, { type: "/problems/forbidden", title: "No" }))
  await assert.rejects(makeQueryClient().query(tokensQuery(send)), (error: { status: number }) => error.status === 403)
})

test("the history reads the newest page, then the page below the smallest seq, until the end", async () => {
  const { lines, send } = server(
    () => json([change(3), change(2)]),
    () => json([change(1)]),
    () => json([]),
  )
  const history = new InfiniteQueryObserver(makeQueryClient(), accountHistoryQuery(send))
  const stop = history.subscribe(() => undefined)
  await pause()
  assert.deepEqual(accountHistoryQuery(send).queryKey, ["accounts", "history"])
  await history.fetchNextPage()
  await history.fetchNextPage()
  assert.equal(history.getCurrentResult().hasNextPage, false)
  assert.deepEqual(lines(), [
    "GET /api/accounts/history?limit=200",
    "GET /api/accounts/history?before=2&limit=200",
    "GET /api/accounts/history?before=1&limit=200",
  ])
  stop()
})

test("the history of a server with no seq offers no older page", async () => {
  const { send } = server(() => json([change(), change()]))
  const history = new InfiniteQueryObserver(makeQueryClient(), accountHistoryQuery(send))
  const stop = history.subscribe(() => undefined)
  await pause()
  assert.equal(history.getCurrentResult().hasNextPage, false)
  stop()
})

const ADMIN = { identity: { id: "1", user: "ada", role: "admin" as const }, csrf: "token-1" }

// The Accounts page: the four lists, watched and read once, on a server that answers each change
// with `answers` and each read again with an empty list.
async function accountsPage(...answers: (() => Response)[]) {
  session.set(ADMIN)
  const reads = [() => json([]), () => json([]), () => json([]), () => json({ sessions: [] })]
  const { lines, send } = server(...reads, ...answers)
  const client = makeQueryClient()
  const stops = [
    new QueryObserver(client, accountsQuery(send)).subscribe(() => undefined),
    new QueryObserver(client, tokensQuery(send)).subscribe(() => undefined),
    new InfiniteQueryObserver(client, accountHistoryQuery(send)).subscribe(() => undefined),
    new QueryObserver(client, sessionsQuery("all", send)).subscribe(() => undefined),
  ]
  await pause()
  const stop = () => stops.forEach((end) => end())
  // The reads after the changes, in a fixed order.
  const after = () =>
    lines()
      .slice(4 + answers.length)
      .sort()
  return { client, send, lines, after, stop }
}

const ALL_THREE = ["GET /api/accounts", "GET /api/accounts/history?limit=200", "GET /api/tokens"]
const SESSIONS = "GET /api/sessions?account=all"
// A change of an account can touch the rights of the user, so the session reads again too.
const ALL_AGAIN = [...ALL_THREE.slice(0, 2), "GET /api/session", SESSIONS, "GET /api/tokens"]
const ROW = { id: "2", name: "bob", role: "viewer" }
const refused = () => problem(422, { type: "/problems/invalid-account", title: "Bad" })
const gone = () => problem(404, { type: "about:blank", title: "Gone" })
const noContent = () => new Response(null, { status: 204 })
// The answer of a new password: the count of the API tokens that it ended.
const passwordSet = () => json({ tokens_ended: 1 })
const offline = (): Response => {
  throw new TypeError("Failed to fetch")
}
// The answers that do not say whether the change reached the store.
const late = () => new Response(null, { status: 503 })
const unreadable = () => new Response("{", { headers: { "content-type": "application/json" } })
const busy = () => problem(503, { type: "/problems/busy", title: "Busy" })

const PROOF = { password: "the password of ada" }
const NEW_ACCOUNT = { name: "bob", role: "viewer", password: "a long password", proof: PROOF }
const TO_ADMIN = { id: "2", change: { role: "admin", proof: PROOF } }
const TURN_OFF = { id: "2", off: true }
const TURN_ON = { id: "2", off: false, proof: PROOF }
const SET = { id: "2", password: { password: "a long password", proof: PROOF } }
const NEW_TOKEN = { days: 90, proof: PROOF }
const OFF_FACTOR = { id: "2", proof: PROOF }
const wrongPassword = () =>
  problem(401, { type: "/problems/unauthenticated", title: "That is not the password", setting: "proof" })

// Each change of an account marks the four lists stale: a removed account takes its tokens and its
// sessions, and the history holds each change. A change of a token leaves the sessions, and the end
// of a session changes only them. A change that the server refused changes nothing.
const CHANGES: [string, (() => Response)[], (send: typeof fetch) => object, unknown, string[]][] = [
  ["a new account", [() => json(ROW, 201)], makeChange, NEW_ACCOUNT, ALL_AGAIN],
  ["a new account that the server refused", [refused], makeChange, NEW_ACCOUNT, []],
  ["a new account with a wrong password of the user", [wrongPassword], makeChange, NEW_ACCOUNT, []],
  ["an edit", [() => json(ROW)], editChange, { id: "2", change: { role: "operator" } }, ALL_AGAIN],
  ["an edit that the server refused", [refused], editChange, { id: "2", change: { role: "operator" } }, []],
  ["an account that goes off", [() => json({ ...ROW, sessions_ended: 1 })], accountSwitch, TURN_OFF, ALL_AGAIN],
  ["an account that comes on", [() => json({ ...ROW, tokens_again: 1 })], accountSwitch, TURN_ON, ALL_AGAIN],
  ["a switch of an account that is gone", [gone], accountSwitch, TURN_OFF, ALL_AGAIN],
  ["a switch with no answer", [offline], accountSwitch, TURN_OFF, ALL_AGAIN],
  ["a switch that the server refused", [refused], accountSwitch, TURN_OFF, []],
  ["a switch with a wrong password of the user", [wrongPassword], accountSwitch, TURN_ON, []],
  ["a password", [passwordSet], passwordChange, SET, ALL_AGAIN],
  ["a second factor taken away", [() => json({ sessions_ended: 1 })], factorRemove, OFF_FACTOR, ALL_AGAIN],
  ["a second factor of an account that is gone", [gone], factorRemove, OFF_FACTOR, ALL_AGAIN],
  [
    "a second factor that is off already",
    [() => problem(409, { type: "/problems/factor-off", title: "Off" })],
    factorRemove,
    OFF_FACTOR,
    ALL_AGAIN,
  ],
  ["a second factor with no answer", [offline], factorRemove, OFF_FACTOR, ALL_AGAIN],
  ["a second factor with a late 503", [late], factorRemove, OFF_FACTOR, ALL_AGAIN],
  ["a second factor that the server refused to take", [wrongPassword], factorRemove, OFF_FACTOR, []],
  ["a removal", [noContent], removeChange, "2", ALL_AGAIN],
  ["a removal of an account that is gone", [gone], removeChange, "2", ALL_AGAIN],
  [
    "a removal that the server refused",
    [() => problem(409, { type: "/problems/last-admin", title: "No" })],
    removeChange,
    "2",
    [],
  ],
  ["a removal with no answer", [offline], removeChange, "2", ALL_AGAIN],
  [
    "a new token",
    [() => json({ id: "t2", token: "secret" }, 201)],
    tokenAdd,
    { label: "label", days: null, proof: { password: "a long password" } },
    ALL_THREE,
  ],
  ["a new token that the server refused", [wrongPassword], tokenAdd, NEW_TOKEN, []],
  ["a new token with no answer", [offline], tokenAdd, NEW_TOKEN, ALL_THREE],
  ["a new token with a late 503", [late], tokenAdd, NEW_TOKEN, ALL_THREE],
  ["a new token with a 503 of the server", [busy], tokenAdd, NEW_TOKEN, ALL_THREE],
  ["a new token with an answer that does not read", [unreadable], tokenAdd, NEW_TOKEN, ALL_THREE],
  [
    "a new token of another account",
    [() => json({ id: "t2", token: "secret" })],
    tokenAdd,
    { ...NEW_TOKEN, account: "2" },
    ALL_THREE,
  ],
  ["a new token of an account that is gone", [gone], tokenAdd, { ...NEW_TOKEN, account: "2" }, ALL_AGAIN],
  ["a revoke", [noContent], tokenRevoke, "t2", ALL_THREE],
  ["a revoke of a token that is gone", [gone], tokenRevoke, "t2", ALL_THREE],
  [
    "a revoke that the server refused",
    [() => problem(403, { type: "/problems/forbidden", title: "No" })],
    tokenRevoke,
    "t2",
    [],
  ],
  ["the end of a session", [noContent], sessionEnd, "s2", [SESSIONS]],
  ["the end of a session that is gone", [gone], sessionEnd, "s2", [SESSIONS]],
  ["the end of a session with no answer", [offline], sessionEnd, "s2", [SESSIONS]],
  ["the end of a session that the server refused", [refused], sessionEnd, "s2", []],
  ["the end of every session of an account", [noContent], sessionsEnd, { account: "2", keepThis: false }, [SESSIONS]],
  [
    "the end of every session of an account that is gone",
    [gone],
    sessionsEnd,
    { account: "2", keepThis: false },
    ALL_AGAIN,
  ],
  ["the end of every session with no answer", [offline], sessionsEnd, { account: "2", keepThis: false }, [SESSIONS]],
]

for (const [name, answers, options, variables, reads] of CHANGES) {
  test(`${name} makes ${reads.length} reads again`, async () => {
    const { client, send, after, stop } = await accountsPage(...answers)
    const change = new MutationObserver(client, options(send) as never)
    await change.mutate(variables as never)
    await pause()
    assert.deepEqual(after(), reads)
    stop()
  })
}

// The groups and the history, watched and read once. A change of a group marks both, and a change of an
// account marks the groups, because they name their members. Each of them can touch the rights of the user,
// so the session reads again too.
const RIGHTS = { id: "g1", rights: { sections: [], zones: [] }, tag: '"t1"' }
const stale = () => problem(409, { type: "/problems/stale-rights", title: "The rights changed" })
const failedSave = () => problem(500, { type: "about:blank", title: "The store failed" })
// The own rights leave the groups as they are.
const RIGHTS_AGAIN = ["GET /api/session", "GET /api/accounts/history?limit=200"]
const GROUPS_AGAIN = ["GET /api/session", "GET /api/account-groups", "GET /api/accounts/history?limit=200"]
const GROUP_CHANGES: [string, () => Response, (send: typeof fetch) => object, unknown, string[]][] = [
  ["a new group", () => json({ id: "g1" }, 201), groupAdd, { name: "a", role: "admin", proof: PROOF }, GROUPS_AGAIN],
  ["a refused new group", refused, groupAdd, { name: "a", role: "admin", proof: PROOF }, []],
  ["an edit of a group", () => json({ id: "g1" }), groupEdit, { id: "g1", change: { name: "b" } }, GROUPS_AGAIN],
  ["an edit of a group that is gone", gone, groupEdit, { id: "g1", change: { name: "b" } }, GROUPS_AGAIN],
  ["the removal of a group", noContent, groupRemove, "g1", GROUPS_AGAIN],
  ["the removal of a group with no answer", offline, groupRemove, "g1", GROUPS_AGAIN],
  ["a new member", noContent, memberAdd, { group: "g1", account: "2", body: { proof: PROOF } }, GROUPS_AGAIN],
  ["a new member that is gone", gone, memberAdd, { group: "g1", account: "2", body: { proof: PROOF } }, GROUPS_AGAIN],
  ["a refused new member", refused, memberAdd, { group: "g1", account: "2", body: { proof: PROOF } }, []],
  ["a member taken out", noContent, memberRemove, { group: "g1", account: "2" }, GROUPS_AGAIN],
  ["a member that is not in the group", gone, memberRemove, { group: "g1", account: "2" }, GROUPS_AGAIN],
  ["a removed account", noContent, removeChange, "2", GROUPS_AGAIN],
  ["new rights of a group", () => json({ rights: RIGHTS.rights, tag: '"t2"' }), groupRights, RIGHTS, GROUPS_AGAIN],
  ["new rights over rights that changed", stale, groupRights, RIGHTS, GROUPS_AGAIN],
  ["refused new rights", refused, groupRights, RIGHTS, []],
  ["new own rights", () => json({ rights: RIGHTS.rights, tag: '"t2"' }), accountRights, RIGHTS, RIGHTS_AGAIN],
  ["own rights over rights that changed", stale, accountRights, RIGHTS, RIGHTS_AGAIN],
  ["own rights with no answer", offline, accountRights, RIGHTS, RIGHTS_AGAIN],
  ["own rights that the server failed on", failedSave, accountRights, RIGHTS, RIGHTS_AGAIN],
  ["own rights of an account that is gone", gone, accountRights, RIGHTS, GROUPS_AGAIN],
  ["refused own rights", refused, accountRights, RIGHTS, []],
]
for (const [name, answer, options, variables, reads] of GROUP_CHANGES) {
  test(`${name} makes ${reads.length} reads again, and keeps no password`, async () => {
    session.set(ADMIN)
    const { lines, send } = server(
      () => json([]),
      () => json([]),
      answer,
    )
    const client = makeQueryClient()
    const stops = [
      new QueryObserver(client, groupsQuery(send)).subscribe(() => undefined),
      new InfiniteQueryObserver(client, accountHistoryQuery(send)).subscribe(() => undefined),
    ]
    await pause()
    await new MutationObserver(client, options(send) as never).mutate(variables as never)
    await pause()
    assert.deepEqual(lines().slice(3).sort(), [...reads].sort())
    const kept = client.getMutationCache().getAll()
    assert.equal(JSON.stringify(kept.map((each) => each.state.variables)).includes(PROOF.password), false)
    stops.forEach((end) => end())
  })
}

test("the dialog takes the secret of a new token out of the mutation, which leaves the cache", async () => {
  const { client, send, stop } = await accountsPage(() => json({ id: "t2", token: "secret" }, 201))
  const change = new MutationObserver(client, tokenAdd(send))
  const answer = await change.mutate({ label: "label", days: 90, proof: { password: "the password of the test" } })
  assert.ok(answer.ok)
  assert.deepEqual(
    takeSecret(answer, () => change.reset()),
    { id: "t2", token: "secret" },
  )
  // No timer: the cache holds no mutation right after.
  assert.equal(client.getMutationCache().getAll().length, 0)
  assert.equal(change.getCurrentResult().data, undefined)
  stop()
})

// The variables of these changes hold a password. Saved or refused, the change leaves the cache as
// it settles, with no timer.
const PASSWORDS: [string, (() => Response)[], (send: typeof fetch) => object, unknown][] = [
  ["a new account", [() => json(ROW, 201)], makeChange, NEW_ACCOUNT],
  ["a refused new account", [refused], makeChange, NEW_ACCOUNT],
  ["an edit that makes an administrator", [() => json(ROW)], editChange, TO_ADMIN],
  ["a refused edit that makes an administrator", [wrongPassword], editChange, TO_ADMIN],
  ["an administrator who comes on", [() => json(ROW)], accountSwitch, TURN_ON],
  ["a refused switch", [wrongPassword], accountSwitch, TURN_ON],
  ["a password", [passwordSet], passwordChange, SET],
  ["a refused password", [refused], passwordChange, SET],
  ["a new token", [() => json({ id: "t2", token: "secret" }, 201)], tokenAdd, NEW_TOKEN],
  ["a new token with a wrong password", [wrongPassword], tokenAdd, NEW_TOKEN],
  [
    "a new token of another account",
    [() => json({ id: "t2", token: "secret" })],
    tokenAdd,
    { ...NEW_TOKEN, account: "2" },
  ],
]

for (const [name, answers, options, variables] of PASSWORDS) {
  test(`${name} leaves the cache with its password as it settles`, async () => {
    const { client, send, stop } = await accountsPage(...answers)
    const change = new MutationObserver(client, options(send) as never)
    const watching = change.subscribe(() => undefined)
    await change.mutate(variables as never)
    watching()
    assert.equal(client.getMutationCache().getAll().length, 0)
    stop()
  })
}

test("a change that answers after the end of the session reads nothing", async () => {
  let release: () => void = () => undefined
  const held = new Promise<Response>((resolve) => (release = () => resolve(noContent())))
  const { client, send, after, stop } = await accountsPage(() => held as unknown as Response)
  const change = new MutationObserver(client, tokenRevoke(send))
  const revoking = change.mutate("t2")
  await pause()
  session.clear()
  session.set(ADMIN)
  release()
  await revoking
  await pause()
  assert.deepEqual(after(), [])
  stop()
})

// The change of your own password: its variables hold the current and the new password.
const OWNER = { identity: { id: "u-1", user: "dana", role: "viewer" as const }, csrf: "token-1" }
const OWN = { id: "u-1", password: { password: "a long new password", current: "the old password" } }

test("your own password, saved, ends the session as a logout, reads nothing and leaves the cache", async () => {
  session.set(OWNER)
  const { lines, send } = server(() => json({ tokens_ended: 3 }))
  const client = makeQueryClient()
  const own = new MutationObserver(client, ownPasswordChange(send))
  const watching = own.subscribe(() => undefined)
  assert.deepEqual(await own.mutate(OWN), { kind: "changed", tokensEnded: 3 })
  assert.equal(client.getMutationCache().getAll().length, 0)
  own.reset()
  assert.equal(own.getCurrentResult().variables, undefined)
  watching()
  assert.deepEqual(lines(), ["PUT /api/accounts/u-1/password"])
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

test("your own password, refused with a 401, keeps the session, reads the tokens once and leaves the cache", async () => {
  session.set(OWNER)
  // The handler of the console: a 401 of a call with the handler on ends the session. The PUT of a
  // wrong current password goes with ignoreUnauthorized, so it must not reach it.
  setUnauthorizedHandler((generation) => session.clear(generation, "expired"))
  const { lines, send } = server(
    () => problem(401, { type: "/problems/unauthenticated", title: "Wrong password" }),
    () => json([]),
  )
  const client = makeQueryClient()
  const own = new MutationObserver(client, ownPasswordChange(send))
  const watching = own.subscribe(() => undefined)
  const outcome = await own.mutate(OWN)
  assert.equal(outcome.kind === "refused" && outcome.place, "current")
  await pause()
  watching()
  assert.equal(client.getMutationCache().getAll().length, 0)
  assert.deepEqual(lines(), ["PUT /api/accounts/u-1/password", "GET /api/tokens"])
  assert.deepEqual(session.get(), OWNER)
})

test("the rights of an account read under its id", async () => {
  const { lines, send } = server(() => json({ role: "viewer" }))
  const query = accountRightsQuery("a/1", send)
  assert.deepEqual(query.queryKey, ["accounts", "rights", "a/1"])
  await makeQueryClient().query(query)
  assert.deepEqual(lines(), ["GET /api/accounts/a%2F1/rights"])
})
