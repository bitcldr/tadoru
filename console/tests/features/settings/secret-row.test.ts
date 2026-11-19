// What the row of a secret shows, by role and by its read (docs/07-parity/01-new-settings.md, "The
// secret"). An admin gets the buttons, an operator the state alone, and a viewer no read.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import {
  missingValue,
  readsSecrets,
  type SecretRead,
  secretRead,
  secretRow,
} from "../../../features/settings/secret-row.ts"
import { consoleProblem, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import type { NodeSecret } from "../../../lib/api/secrets.ts"
import { SECRETS } from "../../../lib/drafts/fields.ts"
import { english, ROOT } from "../../helpers.ts"

const NAME = "tls_pkcs12_password" as const
const SET: NodeSecret = { name: NAME, set: true, readable: true, changed_at: 1_762_524_120 }
const NOT_SET: NodeSecret = { name: NAME, set: false, readable: true }
const UNREADABLE: NodeSecret = {
  name: NAME,
  set: true,
  readable: false,
  reason: "wrong_mode",
  changed_at: 1_762_524_120,
}
const ready = (secret: NodeSecret) => ({ kind: "ready" as const, secrets: [secret] })

test("an admin sees Set password where it is not set, and Change and Clear where it is set", () => {
  assert.deepEqual(secretRow(NAME, "admin", ready(NOT_SET)), {
    kind: "state",
    state: "notSet",
    changedAt: null,
    why: null,
    actions: ["set"],
    adminOnly: false,
  })
  assert.deepEqual(secretRow(NAME, "admin", ready(SET)), {
    kind: "state",
    state: "set",
    changedAt: 1_762_524_120_000,
    why: null,
    actions: ["change", "clear"],
    adminOnly: false,
  })
})

test("an operator sees the state and the line that an admin can change it, and no button", () => {
  for (const secret of [SET, NOT_SET, UNREADABLE]) {
    const row = secretRow(NAME, "operator", ready(secret))
    assert.equal(row.kind, "state")
    assert.deepEqual(row.kind === "state" && [row.actions, row.adminOnly], [[], true])
  }
})

// The route refuses a viewer, so the query does not run, and the row says who sees the state.
test("a viewer sends no read, and sees the line for a viewer whatever the read", () => {
  assert.equal(readsSecrets("viewer"), false)
  assert.equal(readsSecrets("operator"), true)
  assert.equal(readsSecrets("admin"), true)
  for (const read of [{ kind: "loading" } as const, ready(SET)]) {
    assert.deepEqual(secretRow(NAME, "viewer", read), { kind: "viewer" })
  }
})

test("a secret that is set but does not read is unreadable, and its time does not show", () => {
  assert.deepEqual(secretRow(NAME, "admin", ready(UNREADABLE)), {
    kind: "state",
    state: "unreadable",
    changedAt: null,
    why: "file",
    actions: ["change", "clear"],
    adminOnly: false,
  })
})

test("a set secret with no time of change shows no time", () => {
  const row = secretRow(NAME, "admin", ready({ name: NAME, set: true, readable: true }))
  assert.equal(row.kind === "state" && row.changedAt, null)
})

test("the row loads, shows a failed read, and hides on a 404 or a list without the secret", () => {
  const failed = consoleProblem(NETWORK_PROBLEM_TYPE, "Failed to fetch")
  assert.deepEqual(secretRow(NAME, "admin", { kind: "loading" }), { kind: "loading" })
  assert.deepEqual(secretRow(NAME, "operator", { kind: "failed", problem: failed }), {
    kind: "failed",
    problem: failed,
  })
  const gone = { type: "/problems/not-found", title: "Not found", status: 404 }
  assert.deepEqual(secretRow(NAME, "admin", { kind: "failed", problem: gone }), { kind: "hidden" })
  assert.deepEqual(secretRow(NAME, "admin", { kind: "ready", secrets: [] }), { kind: "hidden" })
})

test("secretRead keeps the data of a read again that fails, and loads with neither", () => {
  const failed = consoleProblem(NETWORK_PROBLEM_TYPE, "Failed to fetch")
  assert.deepEqual(secretRead([SET], failed), { kind: "ready", secrets: [SET] })
  assert.deepEqual(secretRead(undefined, failed), { kind: "failed", problem: failed })
  assert.deepEqual(secretRead(undefined, null), { kind: "loading" })
})

// "Type a password." sends nothing. The server checks the rest, so a space is a value.
test("only an empty input is missing", () => {
  assert.equal(missingValue(""), true)
  assert.equal(missingValue(" "), false)
  assert.equal(missingValue("p"), false)
})

// The component wires the rules. Its input is a password that no browser fills in from an old one,
// the write goes through runSecret, so no observer keeps the value, and the row takes the classes of
// a field, so it has the same two columns (ADR-025, ADR-067).
test("the drawer has one password input, sends through runSecret, and the row takes the classes of a field", () => {
  const source = readFileSync(join(ROOT, "features/settings/secret.tsx"), "utf8")
  assert.equal(source.match(/<Input\b/g)?.length, 1)
  assert.match(source, /type="password"\s+autoComplete="new-password"/)
  assert.match(source, /runSecret\(mutateAsync, reset, \{ name: secret\.name, value \}\)/)
  assert.match(source, /import \{ CONTROL, LABEL, ROW, TEXT \} from "@\/features\/settings\/field"/)
  assert.match(source, /enabled: reads/)
})

// The words of an unreadable secret follow its reason: the last change that did not end in a known
// state, the directory of the secrets, or the file itself, also for a word this console does not know.
test("an unreadable secret carries why: unsettled, the directory, or the file", () => {
  const why = (reason: string) => {
    const row = secretRow(NAME, "operator", ready({ ...UNREADABLE, reason: reason as NodeSecret["reason"] }))
    return row.kind === "state" ? row.why : undefined
  }
  assert.equal(why("unsettled"), "unsettled")
  for (const reason of ["directory_link", "directory_wrong_mode", "directory_unread"])
    assert.equal(why(reason), "directory")
  for (const reason of ["wrong_mode", "empty", "a later word"]) assert.equal(why(reason), "file")
})

// 07.01 task 14: the proxy password is a second row of the same kind. Each row reads its own entry
// of the one list, so an admin sets it where it is not set, and changes or clears it where it is,
// whatever the state of the other secret. Its drawer and its question take the words of its name.
test("each secret row reads its own entry: set where not set, change and clear where set", () => {
  const PROXY = "outbound_proxy_password" as const
  const pkcs12: NodeSecret = { name: NAME, set: true, readable: true, changed_at: 1_762_524_120 }
  const both = { kind: "ready" as const, secrets: [pkcs12, { name: PROXY, set: false, readable: true }] }
  const row = (name: typeof NAME | typeof PROXY, read: SecretRead) => {
    const shown = secretRow(name, "admin", read)
    return shown.kind === "state" ? [shown.state, shown.actions] : shown.kind
  }
  assert.deepEqual(row(PROXY, both), ["notSet", ["set"]])
  assert.deepEqual(row(NAME, both), ["set", ["change", "clear"]])
  const after = { kind: "ready" as const, secrets: [pkcs12, { name: PROXY, set: true, readable: true, changed_at: 1 }] }
  assert.deepEqual(row(PROXY, after), ["set", ["change", "clear"]])
  const operator = secretRow(PROXY, "operator", after)
  assert.ok(operator.kind === "state" && operator.actions.length === 0 && operator.adminOnly)
  assert.equal(secretRow(PROXY, "admin", ready(SET)).kind, "hidden")
})

test("each secret has the help of its drawer, the question of its clear and its description", () => {
  assert.deepEqual(
    SECRETS.map((secret) => secret.name),
    ["outbound_proxy_password", "tls_pkcs12_password"],
  )
  for (const { name } of SECRETS) {
    for (const part of ["formHelp", "clearAsk", "clearDescription"]) {
      const text = english(`settings.secret.${part}.${name}`)
      assert.equal(typeof text, "string", `${part}.${name}`)
      assert.notEqual(String(text).trim(), "", `${part}.${name}`)
    }
  }
  assert.equal(english("settings.secret.clearAsk.outbound_proxy_password"), "Clear the password of the proxy?")
})
