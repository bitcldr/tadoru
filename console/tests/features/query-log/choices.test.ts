// The choices of the filter bar of the query log (docs/02-monitor/03-query-log.md, "The choices").
import assert from "node:assert/strict"
import { test } from "node:test"

import { codeInfoKey, groupNames, POLICY_KEYS, RESULT_KEYS } from "../../../features/query-log/choices.ts"
import type { DevicePolicy } from "../../../lib/api/devices.ts"
import { LOG_CODES, LOG_POLICIES, LOG_RESULTS } from "../../../lib/polling/log-filters.ts"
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
