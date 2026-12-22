// The choices of the filter bar of the query log.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  codeInfoKey,
  groupNames,
  type HeadItem,
  activeFilters,
  anyFilter,
  headFiltered,
  withoutFilters,
  itemMatches,
  movesFilters,
  POLICY_KEYS,
  RESULT_INFO_KEYS,
  RESULT_KEYS,
} from "../../../features/query-log/choices.ts"
import type { DevicePolicy } from "../../../lib/api/devices.ts"
import { LOG_CODES, LOG_POLICIES, LOG_RESULTS, parseFilters } from "../../../lib/polling/log-filters.ts"
import { english } from "../../helpers.ts"

const POLICY = {
  clients: [],
  file: {},
  groups: [{ name: "default" }, { name: "kids" }, { name: "guests" }],
} as unknown as DevicePolicy

test("groupNames gives the groups of the file, default first", () => {
  assert.deepEqual(groupNames(POLICY, null), ["default", "kids", "guests"])
  assert.deepEqual(groupNames(POLICY, "kids"), ["default", "kids", "guests"])
})

// The query string can name a group that the file no longer has, or the read
// can fail. The choice still shows the group that the page filters by.
test("groupNames keeps the group of the query string that the file does not hold", () => {
  assert.deepEqual(groupNames(POLICY, "old"), ["default", "kids", "guests", "old"])
  assert.deepEqual(groupNames(null, "kids"), ["kids"])
  assert.deepEqual(groupNames(null, null), [])
})

test("each code of the choice has its plain description", () => {
  assert.equal(codeInfoKey("NXDOMAIN"), "queries.path.rcodeInfo.NXDOMAIN")
  for (const code of LOG_CODES) {
    const key = codeInfoKey(code)
    assert.ok(key !== null, code)
    assert.equal(typeof english(key), "string", code)
  }
  assert.equal(codeInfoKey("RCODE23"), null)
})

test("each result and each policy of the choice has its words", () => {
  for (const result of LOG_RESULTS) assert.equal(typeof english(RESULT_KEYS[result]), "string", result)
  for (const policy of LOG_POLICIES) assert.equal(typeof english(POLICY_KEYS[policy]), "string", policy)
  assert.equal(english(RESULT_KEYS.failed), "Failed")
  assert.equal(english(POLICY_KEYS["group-off"]), "The group blocks nothing")
})

// The list of a header filter has the meaning of each result, so the name of the column says
// what each word means, as the tip of the column did.
test("each result of the header filter has its meaning", () => {
  for (const result of LOG_RESULTS) assert.equal(typeof english(RESULT_INFO_KEYS[result]), "string", result)
  assert.equal(RESULT_INFO_KEYS.failed, "queries.resultInfo.failed")
  // Local holds the dynamic updates too, so its words in the list say so.
  assert.equal(RESULT_INFO_KEYS.local, "queries.resultLocalFilter")
  assert.match(String(english(RESULT_INFO_KEYS.local)), /The dynamic updates show here too\./)
})

// The search box of a header filter finds an item by its words or by its description, in any
// case, so "mail" finds MX. An empty search shows every item, "Any" too.
test("itemMatches finds an item by its words or its description", () => {
  const mx: HeadItem = { value: "MX", text: "MX", info: "Mail server" }
  const any: HeadItem = { value: null, text: "Any type", info: null }
  assert.equal(itemMatches(mx, "mx"), true)
  assert.equal(itemMatches(mx, " MAIL "), true)
  assert.equal(itemMatches(mx, "aaaa"), false)
  assert.equal(itemMatches(any, ""), true)
  assert.equal(itemMatches(any, "mail"), false)
  assert.equal(itemMatches(any, "any"), true)
})

// A pick in a head gives the focus to the head of the new panel, but only where the
// filters change, because the same filters mount no new panel to take it.
test("movesFilters says whether a change of a head gives new filters", () => {
  const filters = parseFilters({ type: "AAAA" })
  assert.equal(movesFilters(filters, { type: "MX" }), true)
  assert.equal(movesFilters(filters, { type: null }), true)
  assert.equal(movesFilters(filters, { type: "AAAA" }), false)
  assert.equal(movesFilters(filters, { code: null }), false)
  assert.equal(movesFilters(filters, { name: "ads" }), true)
  assert.equal(movesFilters(parseFilters({ name: "ads" }), { name: "ads" }), false)
})

// The dot of a header says that its filter holds a value.
test("headFiltered marks each header whose filter holds a value", () => {
  const none = parseFilters({})
  for (const head of ["device", "type", "result", "code"] as const) {
    assert.equal(headFiltered(head, none), false, head)
  }
  assert.equal(headFiltered("device", { ...none, device: "10.0.0.2" }), true)
  assert.equal(headFiltered("type", { ...none, type: "AAAA" }), true)
  assert.equal(headFiltered("result", { ...none, result: "blocked" }), true)
  assert.equal(headFiltered("code", { ...none, code: "NXDOMAIN" }), true)
  // A filter of another header leaves this one plain.
  assert.equal(headFiltered("type", { ...none, code: "NXDOMAIN", policy: "applied", group: "kids" }), false)
})

test("activeFilters names each filter that is on with its value, and leaves out the name and the range", () => {
  assert.deepEqual(activeFilters(parseFilters({ range: "24h", name: "ads" }), null), [])
  const on = activeFilters(parseFilters({ device: "10.0.0.2", result: "failed", policy: "disabled" }), "laptop")
  assert.deepEqual(on, [
    { key: "device", label: "queries.device", value: "laptop" },
    { key: "result", label: "queries.resultLabel", value: { key: "queries.resultFailed", values: {} } },
    { key: "policy", label: null, value: { key: "queries.policy.disabled", values: {} } },
  ])
})

test("withoutFilters keeps the range, the sort and the size", () => {
  const filters = parseFilters({
    range: "7d",
    name: "ads",
    device: "10.0.0.2",
    group: "kids",
    sort: "duration",
    size: "250",
  })
  assert.deepEqual(withoutFilters(filters), parseFilters({ range: "7d", sort: "duration", size: "250" }))
  assert.equal(anyFilter(filters), true)
  assert.equal(anyFilter(withoutFilters(filters)), false)
  assert.equal(anyFilter(parseFilters({ name: "ads" })), true)
})
