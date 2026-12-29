import assert from "node:assert/strict"
import { test } from "node:test"

import type { AccountGroup } from "../../../lib/api/account-groups.ts"
import type { AccountChangeRow, AccountRow } from "../../../lib/api/accounts.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { TokenRow } from "../../../lib/api/tokens.ts"
import {
  accountChange,
  accountRows,
  factorPhrase,
  factorRemovedPhrase,
  FIRST_TOKEN_ENDS,
  givesAdmin,
  hasAdminRights,
  historyRows,
  newAccountBody,
  newTokenEdited,
  newTokenEnd,
  TOKEN_ARMED,
  TOKEN_ENDS,
  tokenDays,
  ownPasswordPhrase,
  ownPasswordPlace,
  ownTokens,
  passwordProblem,
  passwordSetPhrase,
  roleChoices,
  rolePhrase,
  tokenRows,
  turnedOffPhrase,
  turnedOnPhrase,
} from "../../../features/accounts/view.ts"
import { armedLine, cancelWord } from "../../../lib/form-close.ts"
import { english, laterWord, readFixture, withZone } from "../../helpers.ts"

// 2026-10-19 01:40:12 UTC, which is 10-18 21:40:12 in New York.
const AT = Date.UTC(2026, 9, 19, 1, 40, 12) / 1000

function account(parts: Partial<AccountRow> = {}): AccountRow {
  return {
    id: "7de6046c6554b95c",
    name: "bob",
    role: "operator",
    display: "Bob Smith",
    can_log_in: true,
    created_at: AT,
    updated_at: AT,
    ...parts,
  }
}

function change(parts: Partial<AccountChangeRow> = {}): AccountChangeRow {
  return {
    seq: 1,
    at: AT,
    actor: "b470dfe3a6d01b92",
    actor_name: "dana",
    action: "password",
    account: "7de6046c6554b95c",
    name: "bob",
    ...parts,
  }
}

function token(parts: Partial<TokenRow> = {}): TokenRow {
  return { id: "7a9282af6cc6", label: "a dashboard", account: "7de6046c6554b95c", created_at: AT, ...parts }
}

const DANA = "b470dfe3a6d01b92"
const BOB = "7de6046c6554b95c"

test("accountRows sorts the rows by name", () => {
  const rows = accountRows(
    [account({ id: "3", name: "carol" }), account({ id: "1", name: "alice" }), account({ id: "2", name: "bob" })],
    DANA,
  )
  assert.deepEqual(
    rows.map((row) => row.name),
    ["alice", "bob", "carol"],
  )
})

test("accountRows marks the row of the user by its id", () => {
  const rows = accountRows([account({ id: DANA, name: "dana" }), account({ id: BOB, name: "bob" })], DANA)
  const [bob, dana] = rows
  assert.ok(bob && dana)
  assert.equal(dana.mine, true)
  assert.deepEqual(dana.label, { key: "accounts.you", values: { name: "dana" } })
  assert.equal(bob.mine, false)
  assert.equal(bob.label, "bob")
})

test("accountRows gives the words of the role, the password, the shown name and the time", () => {
  withZone("America/New_York", () => {
    const [row] = accountRows([account({ can_log_in: true })], DANA)
    assert.ok(row)
    assert.deepEqual(row.role, { key: "role.operator", values: {} })
    assert.deepEqual(row.password, { key: "accounts.passwordSet", values: {} })
    assert.equal(row.display, "Bob Smith")
    assert.equal(row.changed, "10-18 21:40:12")
  })
})

test("accountRows says None for an account with no password and no shown name", () => {
  const [row] = accountRows([account({ can_log_in: false, display: null })], DANA)
  assert.ok(row)
  assert.deepEqual(row.password, { key: "accounts.passwordNone", values: {} })
  assert.equal(row.display, null)
})

test("accountRows says that an account is off by the time at which it went off", () => {
  const rows = accountRows([account(), account({ id: "2", name: "carol", disabled_at: AT })], DANA)
  assert.deepEqual(
    rows.map((row) => row.off),
    [false, true],
  )
})

test("an account has administrator rights by its role or by a group of administrators that holds it", () => {
  const group = (role: AccountGroup["role"], ...ids: string[]): AccountGroup => ({
    id: "g1",
    name: "team",
    role,
    members: ids.map((id) => ({ id, name: id })),
    rights: { sections: [], zones: [] },
    tag: "",
    created_at: AT,
    updated_at: AT,
  })
  assert.equal(hasAdminRights(account({ role: "admin" })), true)
  assert.equal(hasAdminRights(account()), false)
  assert.equal(hasAdminRights(account(), [group("operator", BOB), group("admin", DANA)]), false)
  assert.equal(hasAdminRights(account(), [group("admin", DANA, BOB)]), true)
})

test("accountRows gives the word of the server for an unknown role", () => {
  const [row] = accountRows([account({ role: laterWord("auditor") })], DANA)
  assert.ok(row)
  assert.deepEqual(row.role, { key: "accounts.roleOther", values: { role: "auditor" } })
})

test("rolePhrase names each known role", () => {
  assert.deepEqual(rolePhrase("admin"), { key: "role.admin", values: {} })
  assert.deepEqual(rolePhrase("viewer"), { key: "role.viewer", values: {} })
  assert.deepEqual(rolePhrase("limited"), { key: "role.limited", values: {} })
  assert.deepEqual(rolePhrase(""), { key: "accounts.roleOther", values: { role: "" } })
})

test("historyRows gives the words of each action", () => {
  const what = (parts: Partial<AccountChangeRow>) => {
    const [row] = historyRows([change(parts)])
    assert.ok(row)
    return row.what
  }
  assert.deepEqual(what({ action: "create", detail: "operator" }), {
    key: "accounts.action.create",
    values: { name: "bob" },
    role: { key: "role.operator", values: {} },
  })
  assert.deepEqual(what({ action: "rename", detail: "robert" }), {
    key: "accounts.action.rename",
    values: { name: "bob", detail: "robert" },
  })
  assert.deepEqual(what({ action: "role", detail: "viewer" }), {
    key: "accounts.action.role",
    values: { name: "bob" },
    role: { key: "role.viewer", values: {} },
  })
  assert.deepEqual(what({ action: "display", detail: "Bob S." }), {
    key: "accounts.action.display",
    values: { name: "bob" },
  })
  assert.deepEqual(what({ action: "password" }), { key: "accounts.action.password", values: { name: "bob" } })
  assert.deepEqual(what({ action: "delete" }), { key: "accounts.action.delete", values: { name: "bob" } })
  assert.deepEqual(what({ action: "token", detail: "a dashboard" }), {
    key: "accounts.action.token",
    values: { name: "bob", detail: "a dashboard" },
  })
  assert.deepEqual(what({ action: "token", detail: null }), {
    key: "accounts.action.tokenNoLabel",
    values: { name: "bob" },
  })
  assert.deepEqual(what({ action: "revoke-token", detail: "7a9282af6cc6" }), {
    key: "accounts.action.revokeToken",
    values: { name: "bob" },
  })
  const group = { name: "dns-team" }
  assert.deepEqual(what({ action: "group-create", detail: "limited", ...group }), {
    key: "accounts.action.groupCreate",
    values: group,
    role: { key: "role.limited", values: {} },
  })
  assert.deepEqual(what({ action: "group-role", detail: "limited -> admin", ...group }), {
    key: "accounts.action.groupRole",
    values: group,
    role: { key: "role.admin", values: {} },
  })
  assert.deepEqual(what({ action: "group-rename", detail: "names", ...group }), {
    key: "accounts.action.groupRename",
    values: { name: "dns-team", detail: "names" },
  })
  assert.deepEqual(what({ action: "group-right", detail: "zone home.lan.: none -> view", ...group }), {
    key: "accounts.action.groupRight",
    values: group,
  })
  assert.deepEqual(what({ action: "member-add", detail: "g1 dns-team", name: "grace" }), {
    key: "accounts.action.memberAdd",
    values: { name: "grace", group: "dns-team" },
  })
  assert.deepEqual(what({ action: "member-remove", detail: "g1 dns-team", name: "grace" }), {
    key: "accounts.action.memberRemove",
    values: { name: "grace", group: "dns-team" },
  })
  assert.deepEqual(what({ action: "right", detail: "blocking: none -> view", name: "grace" }), {
    key: "accounts.action.right",
    values: { name: "grace" },
  })
  assert.deepEqual(what({ action: "group-delete", ...group }), {
    key: "accounts.action.groupDelete",
    values: group,
  })
  for (const action of ["disable", "enable"] as const) {
    assert.deepEqual(what({ action }), { key: `accounts.action.${action}`, values: { name: "bob" } })
  }
  assert.deepEqual(what({ action: "totp-on" }), { key: "accounts.action.totpOn", values: { name: "bob" } })
  assert.deepEqual(what({ action: "totp-off" }), { key: "accounts.action.totpOff", values: { name: "bob" } })
  assert.deepEqual(what({ action: "recovery-codes" }), {
    key: "accounts.action.recoveryCodes",
    values: { name: "bob" },
  })
  const mapped = { detail: "https://login.example.org dns-admins", ...group }
  assert.deepEqual(what({ action: "group-map", ...mapped }), { key: "accounts.action.groupMap", values: group })
  assert.deepEqual(what({ action: "group-unmap", ...mapped }), { key: "accounts.action.groupUnmap", values: group })
  assert.deepEqual(what({ action: "link-remove", detail: "https://login.example.org" }), {
    key: "accounts.action.linkRemove",
    values: { name: "bob" },
  })
  assert.deepEqual(what({ action: "link-add", detail: "https://login.example.org" }), {
    key: "accounts.action.linkAdd",
    values: { name: "bob" },
  })
  assert.deepEqual(what({ action: "provider-groups", detail: "+family -guests" }), {
    key: "accounts.action.providerGroups",
    values: { name: "bob", detail: "+family -guests" },
  })
  assert.deepEqual(what({ action: "unknown" }), { key: "accounts.action.unknown", values: { name: "bob" } })
})

test("historyRows has words for each action that the server can write", () => {
  const { enum: written } = readFixture().components?.schemas?.AccountChangeAction as { enum: string[] }
  for (const action of written) {
    const [row] = historyRows([change({ action: laterWord(action) })])
    assert.notEqual(row?.what.key, "accounts.action.other", action)
  }
})

test("historyRows gives the word of a later server for an action and a role", () => {
  const [other, role] = historyRows([
    change({ action: laterWord("lock") }),
    change({ action: "role", detail: "auditor" }),
  ])
  assert.ok(other && role)
  assert.deepEqual(other.what, { key: "accounts.action.other", values: { action: "lock", name: "bob" } })
  assert.deepEqual(role.what.role, { key: "accounts.roleOther", values: { role: "auditor" } })
})

test("historyRows says Setup and Command line, and the name of any other actor", () => {
  const rows = historyRows([
    change({ actor: "setup", actor_name: "setup" }),
    change({ actor: "cli", actor_name: "cli" }),
    change({ actor: DANA, actor_name: "dana" }),
  ])
  assert.deepEqual(
    rows.map((row) => row.who),
    [{ key: "accounts.actor.setup", values: {} }, { key: "accounts.actor.cli", values: {} }, "dana"],
  )
})

test("historyRows keeps the order of the writes, not of the times, and gives each time", () => {
  withZone("America/New_York", () => {
    // A clock that stepped back gave the newer change an older time.
    const rows = historyRows([
      change({ seq: 2, at: AT - 60, name: "newer" }),
      change({ seq: 1, at: AT, name: "older" }),
    ])
    assert.deepEqual(
      rows.map((row) => row.what.values.name),
      ["newer", "older"],
    )
    assert.equal(rows[1]?.time, "10-18 21:40:12")
  })
})

test("historyRows keeps the order of the server for changes of the same second", () => {
  const rows = historyRows([change({ name: "first" }), change({ name: "second" }), change({ name: "third" })])
  assert.deepEqual(
    rows.map((row) => row.what.values.name),
    ["first", "second", "third"],
  )
})

test("historyRows names no role for a create with no detail", () => {
  const [row] = historyRows([change({ action: "create", detail: null })])
  assert.ok(row)
  assert.deepEqual(row.what, { key: "accounts.action.createNoRole", values: { name: "bob" } })
})

const NOW = AT * 1000
const DAY = 24 * 60 * 60

test("tokenRows names the account of each token, or keeps its id, and gives each time", () => {
  withZone("America/New_York", () => {
    const rows = tokenRows(
      [
        token({ id: "a1", account: BOB, expires_at: AT + 365 * DAY, last_used_at: AT + 60 }),
        token({ id: "b2", account: "0000gone0000", label: null }),
      ],
      [account({ id: BOB, name: "bob" })],
      NOW,
    )
    const itself = { key: "tokens.madeByItself", values: {} }
    const noEnd = { key: "tokens.noEnd", values: {} }
    const notUsed = { key: "tokens.notUsed", values: {} }
    assert.deepEqual(rows, [
      {
        id: "a1",
        label: "a dashboard",
        account: "bob",
        made: "2026-10-18 21:40",
        ends: "2027-10-18 21:40",
        mark: null,
        lastUsed: "2026-10-18 21:41",
        madeBy: itself,
        detail: { made: "2026-10-18 21:40:12", ends: "2027-10-18 21:40:12", lastUsed: "2026-10-18 21:41:12" },
      },
      {
        id: "b2",
        label: null,
        account: "0000gone0000",
        made: "2026-10-18 21:40",
        ends: noEnd,
        mark: null,
        lastUsed: notUsed,
        madeBy: itself,
        detail: { made: "2026-10-18 21:40:12", ends: noEnd, lastUsed: notUsed },
      },
    ])
  })
})

test("a token has a mark from 14 days before its end, and another one from the second of its end", () => {
  const cases: [string, number | null | undefined, "ended" | "soon" | null][] = [
    ["ended a day ago", AT - DAY, "ended"],
    ["ends this second", AT, "ended"],
    ["ends in one second", AT + 1, "soon"],
    ["ends one second before the bound", AT + 14 * DAY - 1, "soon"],
    ["ends in 14 days", AT + 14 * DAY, "soon"],
    ["ends one second after the bound", AT + 14 * DAY + 1, null],
    ["has no end", undefined, null],
    ["has the end null", null, null],
  ]
  for (const zone of ["UTC", "America/New_York"])
    withZone(zone, () => {
      for (const [name, expires_at, mark] of cases)
        assert.equal(tokenRows([token({ expires_at })], [], NOW)[0]?.mark, mark, `${name} in ${zone}`)
    })
})

test("the tokens that end soon come first, the first end at the top, and the others keep their order", () => {
  const ends: [string, number | undefined][] = [
    ["new", undefined],
    ["ended", AT - DAY],
    ["soon-late", AT + 9 * DAY],
    ["later", AT + 60 * DAY],
    ["soon-first", AT + DAY],
    ["soon-late-older", AT + 9 * DAY],
    ["ended-first", AT - 9 * DAY],
  ]
  const tokens = ends.map(([id, expires_at]) => token({ id, expires_at }))
  const order = (now: number) => tokenRows(tokens, [], now).map(({ id }) => id)
  const rest = ["new", "ended", "later", "ended-first"]
  assert.deepEqual(order(NOW), ["soon-first", "soon-late", "soon-late-older", ...rest])
  // The list of the read stays as it was.
  assert.deepEqual(
    tokens.map(({ id }) => id),
    ends.map(([id]) => id),
  )
})

test("a token names its maker, or says that the account of the maker is gone", () => {
  withZone("UTC", () => {
    const makerOf = (made_by: TokenRow["made_by"]) => tokenRows([token({ made_by })], [], NOW)[0]?.madeBy
    assert.equal(makerOf({ id: DANA, name: "dana" }), "dana")
    assert.deepEqual(makerOf({ id: DANA }), { key: "tokens.madeByGone", values: {} })
    assert.deepEqual(makerOf(undefined), { key: "tokens.madeByItself", values: {} })
  })
})

test("each choice of Ends gives its number of days, or none", () => {
  assert.deepEqual(
    TOKEN_ENDS.filter((ends) => ends !== "other").map((ends) => tokenDays(ends, "7")),
    [{ days: 30 }, { days: 90 }, { days: 365 }, { days: null }],
  )
  assert.equal(FIRST_TOKEN_ENDS, "90")
})

test("another number of days is a whole number from 1 to 3650", () => {
  for (const [typed, days] of [
    ["1", 1],
    ["3650", 3650],
    [" 45 ", 45],
  ] as const)
    assert.deepEqual(tokenDays("other", typed), { days })
  for (const typed of ["", " ", "0", "3651", "1.5", "-1", "+5", "1e2", "0x10", "ten"])
    assert.deepEqual(tokenDays("other", typed), { error: { key: "tokens.badDays", values: {} } }, typed)
})

test("a new token says when it ends", () => {
  withZone("UTC", () => {
    assert.deepEqual(newTokenEnd(AT), { key: "tokens.newEnds", values: { time: "2026-10-19 01:40" } })
    for (const none of [undefined, null]) assert.deepEqual(newTokenEnd(none), { key: "tokens.newNoEnd", values: {} })
  })
})

test("ownTokens keeps only the tokens of the user", () => {
  const tokens = [
    token({ id: "a1", account: BOB }),
    token({ id: "b2", account: DANA }),
    token({ id: "c3", account: DANA }),
  ]
  assert.deepEqual(
    ownTokens(tokens, DANA).map((row) => row.id),
    ["b2", "c3"],
  )
  assert.deepEqual(ownTokens(tokens, "nobody"), [])
})

test("passwordProblem asks for at least 12 characters", () => {
  assert.deepEqual(passwordProblem("short", "short"), {
    field: "password",
    phrase: { key: "accounts.tooShort", values: {} },
  })
  assert.deepEqual(passwordProblem("", ""), { field: "password", phrase: { key: "accounts.tooShort", values: {} } })
  // Eleven characters, one of them outside the basic plane, as the server
  // counts them.
  assert.deepEqual(passwordProblem("abcdefghij😀", "abcdefghij😀"), {
    field: "password",
    phrase: { key: "accounts.tooShort", values: {} },
  })
})

test("passwordProblem says that the two passwords do not match", () => {
  assert.deepEqual(passwordProblem("correct horse battery", "correct horse battery!"), {
    field: "again",
    phrase: { key: "accounts.noMatch", values: {} },
  })
})

test("passwordProblem names a short password before a mismatch", () => {
  assert.deepEqual(passwordProblem("short", "other"), {
    field: "password",
    phrase: { key: "accounts.tooShort", values: {} },
  })
})

test("passwordProblem gives nothing for a good pair", () => {
  assert.equal(passwordProblem("correct horse battery", "correct horse battery"), null)
  assert.equal(passwordProblem("abcdefghijk😀", "abcdefghijk😀"), null)
})

test("roleChoices gives the four roles, and keeps a role of the server that the console does not know", () => {
  assert.deepEqual(roleChoices(), ["admin", "operator", "viewer", "limited"])
  assert.deepEqual(roleChoices("operator"), ["admin", "operator", "viewer", "limited"])
  assert.deepEqual(roleChoices("limited"), ["admin", "operator", "viewer", "limited"])
  assert.deepEqual(roleChoices("auditor"), ["admin", "operator", "viewer", "limited", "auditor"])
})

test("newAccountBody holds the first password and the proof, and leaves out an empty shown name", () => {
  const proof = { password: "mine" }
  assert.deepEqual(newAccountBody({ name: "bob", role: "viewer", display: "" }, "first", { proof }), {
    name: "bob",
    role: "viewer",
    password: "first",
    proof,
  })
  assert.deepEqual(newAccountBody({ name: "bob", role: "viewer", display: "Bob Smith" }, "first", { proof }), {
    name: "bob",
    role: "viewer",
    display: "Bob Smith",
    password: "first",
    proof,
  })
  assert.equal("proof" in newAccountBody({ name: "bob", role: "viewer", display: "" }, "first", {}), false)
})

test("only a role that becomes admin needs the password of the user", () => {
  assert.equal(givesAdmin("viewer", "admin"), true)
  assert.equal(givesAdmin("a role of a later server", "admin"), true)
  assert.equal(givesAdmin("admin", "admin"), false)
  assert.equal(givesAdmin("admin", "viewer"), false)
  assert.equal(givesAdmin("viewer", "operator"), false)
})

test("accountChange gives only the changed fields", () => {
  const before = account()
  assert.deepEqual(accountChange(before, { name: "robert", role: "operator", display: "Bob Smith" }), {
    name: "robert",
  })
  assert.deepEqual(accountChange(before, { name: "bob", role: "viewer", display: "Robert" }), {
    role: "viewer",
    display: "Robert",
  })
})

test("accountChange sends an empty shown name to clear it", () => {
  assert.deepEqual(accountChange(account(), { name: "bob", role: "operator", display: "" }), { display: "" })
})

test("accountChange gives null when nothing changed", () => {
  assert.equal(accountChange(account(), { name: "bob", role: "operator", display: "Bob Smith" }), null)
  assert.equal(accountChange(account({ display: undefined }), { name: "bob", role: "operator", display: "" }), null)
})

function problem(status: number, type: string): Problem {
  return { type, title: "Refused", status, detail: "The server words." }
}

test("ownPasswordPlace puts a 401 under the current password", () => {
  assert.equal(ownPasswordPlace(problem(401, "/problems/unauthenticated")), "current")
})

test("ownPasswordPlace puts a 422 under the new password", () => {
  assert.equal(ownPasswordPlace(problem(422, "/problems/weak-password")), "new")
})

test("ownPasswordPlace gives a toast for every other problem", () => {
  assert.equal(ownPasswordPlace(problem(429, "/problems/too-many-attempts")), "toast")
  assert.equal(ownPasswordPlace(problem(503, "/problems/busy")), "toast")
  assert.equal(ownPasswordPlace(problem(403, "/problems/forgery-token")), "toast")
  assert.equal(ownPasswordPlace(problem(0, "console/network")), "toast")
})

test("ownPasswordPlace puts each refusal of the code under the code, whatever its status", () => {
  assert.equal(ownPasswordPlace(problem(401, "/problems/code-needed")), "code")
  assert.equal(ownPasswordPlace(problem(401, "/problems/code-wrong")), "code")
  assert.equal(ownPasswordPlace(problem(422, "/problems/invalid-code")), "code")
  assert.equal(ownPasswordPlace(problem(429, "/problems/too-many-codes")), "code")
  assert.equal(ownPasswordPlace(problem(503, "/problems/clock-wrong")), "code")
})

const EMPTY = { label: "", ends: FIRST_TOKEN_ENDS, days: "", password: "" }
const LABELED = { ...EMPTY, label: "a dashboard" }

test("New token asks before a close once a field changed, or the token shows", () => {
  assert.equal(newTokenEdited(EMPTY, null), false)
  assert.equal(newTokenEdited(LABELED, null), true)
  assert.equal(newTokenEdited({ ...EMPTY, password: "a long password" }, null), true)
  assert.equal(newTokenEdited({ ...EMPTY, ends: "none" }, null), true)
  assert.equal(newTokenEdited({ ...EMPTY, days: "7" }, null), true)
  assert.equal(newTokenEdited(EMPTY, "tdr_7a9282af6cc6.secret"), true)
  assert.equal(newTokenEdited(LABELED, "tdr_7a9282af6cc6.secret"), true)
})

test("New token closes at once after Copy worked", () => {
  assert.equal(newTokenEdited(EMPTY, "tdr_7a9282af6cc6.secret", true), false)
  assert.equal(newTokenEdited(LABELED, "tdr_7a9282af6cc6.secret", true), false)
  assert.equal(newTokenEdited(LABELED, null, false), true)
})

test("the toast of a new password counts the tokens that it ended", () => {
  assert.deepEqual(passwordSetPhrase("grace", 0), { key: "accounts.passwordDone", values: { name: "grace" } })
  assert.deepEqual(passwordSetPhrase("grace", 2), {
    key: "accounts.passwordDoneTokens",
    values: { name: "grace", count: 2 },
  })
  assert.deepEqual(ownPasswordPhrase(0), { key: "yourAccount.changed", values: {} })
  assert.deepEqual(ownPasswordPhrase(1), { key: "yourAccount.changedTokens", values: { count: 1 } })
})

test("the toast of a switch counts the sessions that ended or the tokens that work again", () => {
  const values = { name: "grace" }
  for (const none of [undefined, 0]) {
    assert.deepEqual(turnedOffPhrase("grace", none), { key: "accounts.turnedOff", values })
    assert.deepEqual(turnedOnPhrase("grace", none), { key: "accounts.turnedOn", values })
  }
  assert.deepEqual(turnedOffPhrase("grace", 1), { key: "accounts.turnedOffSessions", values: { ...values, count: 1 } })
  assert.deepEqual(turnedOnPhrase("grace", 2), { key: "accounts.turnedOnTokens", values: { ...values, count: 2 } })
  assert.deepEqual(turnedOnPhrase("grace", 2, 2), { key: "accounts.turnedOnResting", values: { ...values, count: 2 } })
})

test("the shown token arms Close with its own words, not with Discard changes", () => {
  assert.equal(cancelWord("idle", "close", TOKEN_ARMED), "feedback.close")
  assert.equal(cancelWord("armed", "close", TOKEN_ARMED), "yourAccount.closeUncopied")
  assert.equal(armedLine("armed", TOKEN_ARMED), "yourAccount.closeAgain")
  assert.equal(english(cancelWord("armed", "close", TOKEN_ARMED)), "Close without copying")
  assert.equal(
    english(armedLine("armed", TOKEN_ARMED) ?? ""),
    "The server shows this token only once. Click again to close. The token still works.",
  )
  assert.notEqual(english(cancelWord("armed", "close", TOKEN_ARMED)), english("feedback.discardChanges"))
  assert.notEqual(english(armedLine("armed", TOKEN_ARMED) ?? ""), english("feedback.discardAgain"))
})

test("the second factor of an account says since when it is on, and only then the row offers its removal", () => {
  const on = account({ second_factor_since: AT })
  assert.deepEqual(factorPhrase(on), { key: "accounts.factorOn", values: { time: "2026-10-19 01:40:12" } })
  assert.deepEqual(factorPhrase(account()), { key: "accounts.factorOff", values: {} })
  assert.deepEqual(
    accountRows([on, account({ id: "2", name: "carol" })], DANA).map((row) => row.factor),
    [true, false],
  )
})

test("the toast of a removed second factor counts the sessions that ended", () => {
  assert.deepEqual(factorRemovedPhrase("grace", 0), { key: "accounts.removedFactor", values: { name: "grace" } })
  assert.deepEqual(factorRemovedPhrase("grace", 2), {
    key: "accounts.removedFactorSessions",
    values: { name: "grace", count: 2 },
  })
})
