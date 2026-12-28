// The filters of the audit: what each role can pick, which ones are on, and the filters without one. The
// tab of the address is here too.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  actionsFor,
  activeFilters,
  anyFilter,
  closedTo,
  ledgersFor,
  withLedger,
  withObjectOf,
  withoutFilters,
} from "../../../features/audit/choices.ts"
import { auditTab } from "../../../features/audit/tabs.ts"
import { type AuditFilters, parseAudit } from "../../../lib/audit-filters.ts"
import { auditRow, enT as t } from "./audit-row.ts"

const filters = (parts: Partial<AuditFilters> = {}): AuditFilters => ({ ...parseAudit({}), ...parts })

test("an administrator alone picks the accounts and the logins", () => {
  assert.deepEqual(ledgersFor(true), ["configuration", "accounts", "sessions", "acts", "overrides"])
  assert.deepEqual(ledgersFor(false), ["configuration", "acts", "overrides"])
  assert.equal(closedTo(false, filters({ ledger: "sessions" })), true)
  assert.equal(actionsFor(false, null).includes("login"), false)
  assert.equal(closedTo(true, filters({ ledger: "sessions" })), false)
  assert.equal(closedTo(false, filters()), false)
  assert.equal(actionsFor(true, null).includes("login"), true)
  assert.equal(actionsFor(true, null).filter((action) => action === "delete").length, 1)
})

test("another kind drops an action that it does not have, and keeps one that it has", () => {
  const on = filters({ ledger: "acts", action: "cache-flush", who: "dana" })
  assert.deepEqual(withLedger(on, "accounts"), filters({ ledger: "accounts", who: "dana" }))
  assert.equal(withLedger(on, null).action, "cache-flush")
  assert.equal(withLedger(filters({ action: "cache-flush" }), "acts").action, "cache-flush")
})

test("each filter that is on says its value, and goes alone", () => {
  const on = filters({ ledger: "sessions", action: "login", object: "a2", who: "dana" })
  const active = activeFilters(on, new Map([["a2", "kim"]]), t)
  assert.deepEqual(
    active.map(({ text }) => text),
    ["Kind: Logins", "Action: Logged in", "On: kim"],
  )
  assert.deepEqual(active[2]?.without, { ...on, object: null })
})

test("the filter of what a row was done to keeps its ledger, and its action for a shared word", () => {
  const flush = auditRow({ action: "cache-flush", object: "all" })
  assert.deepEqual(withObjectOf(filters(), flush), filters({ ledger: "acts", action: "cache-flush", object: "all" }))
  for (const [action, object] of [
    ["list-refresh", "all"],
    ["cache-flush", "one name"],
    ["log-redact", "client"],
  ] as const) {
    assert.equal(withObjectOf(filters(), auditRow({ action, object })).action, action)
  }
  const zone = auditRow({ action: "zone-refresh", object: "example.com" })
  assert.deepEqual(
    withObjectOf(filters({ who: "dana" }), zone),
    filters({ who: "dana", ledger: "acts", object: "example.com" }),
  )
})

test("clear takes each filter off, and keeps the time and the size", () => {
  const on = filters({ range: "7d", size: 50, ledger: "acts", who: "dana", machines: true })
  assert.deepEqual(withoutFilters(on), filters({ range: "7d", size: 50 }))
  assert.equal(anyFilter(on), true)
  assert.equal(anyFilter(filters({ machines: true, range: "24h" })), false)
})

test("an address with no tab, or a tab that is not there, opens everything", () => {
  assert.equal(auditTab(null), "everything")
  assert.equal(auditTab("x"), "everything")
  assert.equal(auditTab("revisions"), "revisions")
})
