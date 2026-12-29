// The words of a row of the audit: each action, who, how they came in, on what, more about it, and how it
// ended. Each text of the server here has the form that the server writes.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  ACTIONS,
  actionWords,
  moreWords,
  onWords,
  problemWords,
  resultOf,
  timeWords,
  wayWords,
  whoWords,
} from "../../../features/audit/rows.ts"
import type { AuditRow } from "../../../lib/api/audit.ts"
import { AUDIT_LEDGERS } from "../../../lib/audit-filters.ts"
import { english, readFixture, withZone } from "../../helpers.ts"
import { auditRow as row, enT as t } from "./audit-row.ts"

const more = (parts: Partial<AuditRow>) => moreWords(row(parts), t)
const on = (parts: Partial<AuditRow>, names = new Map<string, string>()) => onWords(row(parts), names, t)

test("each action has its words, and no two are the same", () => {
  const actions = AUDIT_LEDGERS.flatMap((ledger) => ACTIONS[ledger].map((action) => ({ ledger, action })))
  const texts = actions.map(({ ledger, action }) => actionWords(action, t, ledger))
  assert.equal(new Set(texts).size, actions.length)
  for (const { action } of actions) assert.equal(typeof english(`audit.action.${action}`), "string", action)
})

test("each action of an account that the server can write has its words", () => {
  const { enum: written } = readFixture().components?.schemas?.AccountChangeAction as { enum: string[] }
  assert.deepEqual(new Set(ACTIONS.accounts), new Set(written))
  assert.equal(actionWords("totp-on", t, "accounts"), "Turned a second factor on")
  assert.equal(actionWords("totp-off", t, "accounts"), "Took a second factor away")
  assert.equal(actionWords("recovery-codes", t, "accounts"), "Made new recovery codes")
  assert.equal(actionWords("group-map", t, "accounts"), "Mapped a group of the login provider")
  assert.equal(actionWords("group-unmap", t, "accounts"), "Took a group of the login provider out of the map")
  assert.equal(actionWords("link-remove", t, "accounts"), "Took a link to a login provider away")
  assert.equal(actionWords("link-add", t, "accounts"), "Linked an account to a login provider")
  assert.equal(actionWords("provider-groups", t, "accounts"), "A login changed the groups from the login provider")
})

// The API document gives no closed set for these two ledgers, so the words of the server stand here.
test("each login act and each override that the server writes has its words", () => {
  const texts = (ledger: "sessions" | "overrides", actions: string[]) => {
    assert.deepEqual(new Set(ACTIONS[ledger]), new Set(actions))
    return actions.map((action) => actionWords(action, t, ledger))
  }
  assert.deepEqual(texts("sessions", ["login", "logout", "end-session", "login-guessed", "codes-guessed"]), [
    "Logged in",
    "Logged out",
    "Ended a session",
    "Many failed logins",
    "Many wrong codes",
  ])
  const overrides = ["serve", "leave", "delete", "resume", "finish", "cancel-rollover", "state-server", "state-parent"]
  assert.deepEqual(texts("overrides", overrides), [
    "Ended the hold of a signed zone",
    "Stopped the signing of a zone",
    "Removed a zone that was signed",
    "Signed a zone again",
    "Set a key change to end with the new key",
    "Set a key change to keep the old key",
    "Stated that a server has the new version",
    "Stated which key the parent zone names",
  ])
})

test("an action of a newer server shows as it comes", () => {
  assert.equal(actionWords("node-join", t, "acts"), "node-join")
})

test("the word that accounts and zones share says which one it is, and both where no kind is on", () => {
  assert.equal(actionWords("delete", t, "accounts"), "Removed an account")
  assert.equal(actionWords("delete", t, "overrides"), "Removed a zone that was signed")
  assert.equal(actionWords("delete", t, null), "Removed an account or a signed zone")
})

test("the server, the first setup and an account each have their name", () => {
  assert.equal(whoWords(row({ how: "server", actor_name: undefined }), t), "The server")
  assert.equal(whoWords(row({ how: "cli", actor: "setup" }), t), "First setup")
  assert.equal(whoWords(row({ actor_name: "dana" }), t), "dana")
  assert.equal(whoWords(row({ actor_name: undefined }), t), "Not named")
  assert.equal(whoWords(row({ actor_name: null }), t), "Not named")
})

test("the way in has its words, and a row of an older version has none", () => {
  assert.equal(wayWords("token", t), "API token")
  assert.equal(wayWords("passkey", t), "passkey")
  assert.equal(wayWords(undefined, t), null)
})

test("each outcome has its words and its color, and an act with no end says so", () => {
  const words = (outcome: AuditRow["outcome"]) => {
    const { key, color } = resultOf(row({ outcome }))
    return [t(key), color]
  }
  assert.deepEqual(words("done"), ["Done", "pine"])
  assert.deepEqual(words("failed"), ["Failed", "crimson"])
  assert.deepEqual(words("started"), ["Began, and the end is not known", "ochre"])
  assert.deepEqual(words("unknown"), ["Not known if it was done", "ochre"])
  assert.deepEqual(readFixture().components?.schemas?.AuditOutcome, {
    ...(readFixture().components?.schemas?.AuditOutcome as object),
    enum: ["started", "done", "failed", "unknown"],
  })
})

test("a code of an act has its words, and the reason of a refused change shows as it comes", () => {
  assert.equal(problemWords(row({ problem: "refresh-running" }), t), "A refresh of the zone ran already.")
  assert.equal(problemWords(row({ problem: "new-code" }), t), "new-code")
  assert.equal(problemWords(row({ ledger: "configuration", problem: "busy" }), t), "busy")
  assert.equal(problemWords(row({}), t), null)
})

test("the thing that a row is about has its name", () => {
  assert.deepEqual(on({ ledger: "configuration", action: "change", revision: 43 }), {
    text: "Revision 43",
    mono: false,
  })
  assert.deepEqual(on({ ledger: "configuration", action: "records", object: "example.com" }), {
    text: "example.com",
    mono: true,
  })
  assert.equal(on({ ledger: "accounts", action: "create", object: "a2", name: "kim" })?.text, "kim")
  assert.equal(on({ action: "cache-flush", object: "one name and below" })?.text, "One name and the names below it")
  assert.equal(on({ action: "list-refresh", object: "all" })?.text, "All blocklists")
  assert.equal(on({ action: "secret-set", object: "outbound_proxy_password" })?.text, "Proxy password")
  assert.equal(on({ action: "log-redact", object: "client" })?.text, "Devices")
  assert.equal(on({ action: "clock-resume", object: undefined }), null)
  assert.equal(on({ action: "clock-resume", object: null }), null)
})

test("a login has the name of its account, and a row with the identifier alone takes it from the accounts", () => {
  const login = { ledger: "sessions", action: "login", actor: "a1", actor_name: "dana", object: "a1" } as const
  assert.equal(on(login)?.text, "dana")
  const guessed = { ledger: "sessions", action: "login-guessed", actor: undefined, object: "a2" } as const
  assert.equal(on(guessed, new Map([["a2", "kim"]]))?.text, "kim")
  assert.equal(on(guessed)?.text, "a2")
})

test("the short texts of the server for an account have words", () => {
  const account = (action: string, detail: string, was?: string) => more({ ledger: "accounts", action, detail, was })
  assert.equal(account("create", "viewer"), "as Viewer")
  assert.equal(account("rename", "kim"), "to kim")
  assert.equal(account("role", "admin", "viewer"), "from Viewer to Administrator")
  assert.equal(account("role", "admin"), "to Administrator")
  assert.equal(account("display", "Kim", ""), "from no shown name to Kim")
  assert.equal(account("group-role", "admin -> viewer"), "from Administrator to Viewer")
  assert.equal(account("member-add", "g1 Night shift"), "the group Night shift")
  assert.equal(account("right", "section dns_client: none -> view"), "DNS client: from no access to view")
  assert.equal(account("group-right", "zone example.com: view -> modify"), "example.com: from view to modify")
  assert.equal(account("token", "backup job"), "backup job")
})

test("the short texts of the server for an act and a login have words", () => {
  assert.equal(more({ action: "blocking-off", detail: "600 seconds" }), "for 10 min")
  assert.equal(more({ action: "blocking-off", detail: "until an enable" }), "until somebody turns it on, or a restart")
  assert.equal(more({ action: "log-redact", detail: "purge" }), "with the top lists of the overview")
  assert.equal(
    more({ ledger: "sessions", action: "login-guessed", detail: "25 failed logins in an hour" }),
    "25 logins in an hour",
  )
  const codes = (detail: string) => more({ ledger: "sessions", action: "codes-guessed", detail })
  assert.equal(codes("10 wrong codes since the last good one"), "10 codes since the last good one")
  assert.equal(codes("1 wrong codes since the last good one"), "1 code since the last good one")
  // The identifier of a session says nothing in the table.
  assert.equal(more({ ledger: "sessions", action: "login", detail: "s1" }), null)
})

test("a text of another form shows as it comes", () => {
  assert.equal(more({ action: "blocking-off", detail: "a while" }), "a while")
  assert.equal(more({ ledger: "accounts", action: "right", detail: "all" }), "all")
  assert.equal(more({ ledger: "accounts", action: "group-role", detail: "x" }), "x")
  assert.equal(more({ ledger: "sessions", action: "login-guessed", detail: "many" }), "many")
  assert.equal(more({ ledger: "sessions", action: "codes-guessed", detail: "many" }), "many")
})

test("the time has its year, in the zone of the reader", () => {
  const at = Date.UTC(2025, 0, 1, 2) / 1000
  assert.match(
    withZone("UTC", () => timeWords(row({ at }))),
    /2025/,
  )
  assert.match(
    withZone("America/New_York", () => timeWords(row({ at }))),
    /2024/,
  )
})
