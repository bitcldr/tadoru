// The words of the status icon of the overview: the summary of healthSummary, a pure function,
// and the keys of its states. health-status-icon.test.tsx renders the icon and its popup.
import assert from "node:assert/strict"
import { test } from "node:test"

import { type HealthProblem, healthSummary } from "../../../features/overview/health.ts"
import { english } from "../../helpers.ts"

const degraded: HealthProblem = { key: "overview.health.discovery", level: "degraded", values: {} }
const failing: HealthProblem = { key: "overview.health.dnssec", level: "failing", values: {} }

test("healthSummary says all systems normal with no problem", () => {
  assert.deepEqual(healthSummary([]), { key: "overview.health.normal", values: {} })
})

test("healthSummary counts the problems that need attention", () => {
  assert.deepEqual(healthSummary([degraded]), { key: "overview.health.degraded", values: { count: 1 } })
  assert.deepEqual(healthSummary([degraded, degraded]), { key: "overview.health.degraded", values: { count: 2 } })
})

test("healthSummary counts the parts that fail, not the problems that need attention", () => {
  assert.deepEqual(healthSummary([degraded, failing]), { key: "overview.health.failing", values: { count: 1 } })
  assert.deepEqual(healthSummary([failing, degraded, failing]), {
    key: "overview.health.failing",
    values: { count: 2 },
  })
})

test("the summary of a failing state has a form for one part and for more", () => {
  assert.equal(english("overview.health.failing_one"), "{{count, number}} part of the server fails")
  assert.equal(english("overview.health.failing"), "{{count, number}} parts of the server fail")
})

test("each summary, the loading line and the unknown state have words", () => {
  for (const key of [
    "overview.health.normal",
    "overview.health.degraded_one",
    "overview.health.degraded",
    "overview.health.failing_one",
    "overview.health.failing",
    "overview.health.loading",
    "overview.health.unknown",
    "overview.health.label",
  ]) {
    assert.equal(typeof english(key), "string", key)
  }
})
