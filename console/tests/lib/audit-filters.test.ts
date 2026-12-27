// The address of the Audit page: what its route keeps, the filters that it gives, the link of each set of
// filters, and the redirect of the old address of the revisions.
import assert from "node:assert/strict"
import { test } from "node:test"

import { type AuditFilters, auditHref, auditSearch, oldHistoryRedirect, parseAudit } from "../../lib/audit-filters.ts"

const NONE: AuditFilters = {
  range: "all",
  ledger: null,
  action: null,
  who: null,
  object: null,
  machines: false,
  size: 100,
}

test("an address with no key gives every row, and its link has no key", () => {
  assert.deepEqual(parseAudit(auditSearch({})), NONE)
  assert.deepEqual(auditHref(NONE), { to: "/settings/audit/", search: {} })
})

test("each filter goes through the address and back", () => {
  const filters: AuditFilters = {
    range: "7d",
    ledger: "acts",
    action: "cache-flush",
    who: "dana",
    object: "all",
    machines: true,
    size: 50,
  }
  const { search } = auditHref(filters)
  assert.deepEqual(search, {
    range: "7d",
    ledger: "acts",
    action: "cache-flush",
    who: "dana",
    object: "all",
    machines: "true",
    size: "50",
  })
  assert.deepEqual(parseAudit(auditSearch(search)), filters)
})

test("a value that the page does not know and an empty text stay out", () => {
  const search = { range: "1y", ledger: "queries", size: "7", machines: "yes", who: "", action: "", object: "", x: "1" }
  assert.deepEqual(auditSearch(search), {})
})

test("a name with spaces around it is the name that the field sends", () => {
  assert.deepEqual(auditSearch({ who: " dana " }), { who: "dana" })
  assert.deepEqual(auditSearch({ who: "  " }), {})
})

test("the tab and the marked revision stay in the address", () => {
  assert.deepEqual(auditSearch({ tab: "revisions", revision: "42" }), { tab: "revisions", revision: "42" })
})

test("the old address opens the revisions with its marked one, and takes its own place", () => {
  assert.deepEqual(oldHistoryRedirect({ revision: "42" }), {
    to: "/settings/audit/",
    search: { tab: "revisions", revision: "42" },
    replace: true,
  })
  assert.deepEqual(oldHistoryRedirect({}).search, { tab: "revisions" })
})
