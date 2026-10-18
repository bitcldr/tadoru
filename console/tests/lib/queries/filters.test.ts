import assert from "node:assert/strict"
import { test } from "node:test"

import { probeView } from "../../../lib/api/capabilities.ts"
import { FILTER_PROBES, type WaitingFilter } from "../../../lib/queries/filters.ts"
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
    assert.equal(probeView({ kind: "ready", spec: fixture }, FILTER_PROBES[filter]), "waiting")
  })

  test(`the filter ${filter} is ready when the server has its parameter`, () => {
    const spec = withProbe(fixture, FILTER_PROBES[filter])
    assert.equal(probeView({ kind: "ready", spec }, FILTER_PROBES[filter]), "ready")
  })
}
