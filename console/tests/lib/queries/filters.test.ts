import assert from "node:assert/strict"
import { test } from "node:test"

import { FILTER_PROBES, filterState, filterView, type WaitingFilter } from "../../../lib/queries/filters.ts"
import { readFixture, withProbe } from "../../helpers.ts"

const fixture = readFixture()
const filters = Object.keys(FILTER_PROBES) as WaitingFilter[]

test("the query log has the three waiting filters of the plan", () => {
  assert.deepEqual(filters.toSorted(), ["name", "result", "type"])
})

test("the probes look for the parameters of the plan on GET /api/queries", () => {
  assert.deepEqual(FILTER_PROBES.name, { kind: "parameter", method: "GET", path: "/api/queries", name: "name" })
  assert.deepEqual(FILTER_PROBES.type, { kind: "parameter", method: "GET", path: "/api/queries", name: "qtype" })
  assert.deepEqual(FILTER_PROBES.result, { kind: "parameter", method: "GET", path: "/api/queries", name: "rcode" })
})

for (const filter of filters) {
  test(`the filter ${filter} waits for the fixture`, () => {
    assert.equal(filterState(fixture, filter), "waiting")
  })

  test(`the filter ${filter} is ready when the server has its parameter`, () => {
    assert.equal(filterState(withProbe(fixture, FILTER_PROBES[filter]), filter), "ready")
  })
}

test("filterView loads while the OpenAPI document loads", () => {
  assert.equal(filterView({ kind: "loading" }, "name"), "loading")
})

test("filterView waits when the OpenAPI document cannot be read", () => {
  const problem = { type: "about:blank", title: "Bad Gateway", status: 502 }
  assert.equal(filterView({ kind: "error", problem }, "type"), "waiting")
})

test("filterView follows the probe once the OpenAPI document is read", () => {
  assert.equal(filterView({ kind: "ready", spec: fixture }, "result"), "waiting")
  const spec = withProbe(fixture, FILTER_PROBES.result)
  assert.equal(filterView({ kind: "ready", spec }, "result"), "ready")
})
