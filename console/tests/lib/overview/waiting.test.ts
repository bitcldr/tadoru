import assert from "node:assert/strict"
import { test } from "node:test"

import { probeView } from "../../../lib/api/capabilities.ts"
import { PANEL_PROBES, type WaitingPanel } from "../../../lib/overview/waiting.ts"
import { readFixture, withProbe } from "../../helpers.ts"

const fixture = readFixture()
const panels = Object.keys(PANEL_PROBES) as WaitingPanel[]

test("the overview has the five waiting panels of the plan", () => {
  assert.deepEqual(panels.toSorted(), ["answerParts", "devicesPerHour", "recordTypes", "topBlocked", "transports"])
})

test("the probes look for the route and the fields of the plan", () => {
  assert.deepEqual(PANEL_PROBES.topBlocked, { kind: "route", method: "GET", path: "/api/stats/top-blocked" })
  assert.deepEqual(PANEL_PROBES.devicesPerHour, { kind: "field", schema: "Hour", field: "devices" })
  assert.deepEqual(PANEL_PROBES.recordTypes, { kind: "field", schema: "Hour", field: "qtypes" })
  assert.deepEqual(PANEL_PROBES.transports, { kind: "field", schema: "Hour", field: "transports" })
  assert.deepEqual(PANEL_PROBES.answerParts, { kind: "field", schema: "Hour", field: "forwarded" })
})

for (const panel of panels) {
  test(`the panel ${panel} waits for the fixture`, () => {
    assert.equal(probeView({ kind: "ready", spec: fixture }, PANEL_PROBES[panel]), "waiting")
  })

  test(`the panel ${panel} is ready when the server has its probe`, () => {
    const spec = withProbe(fixture, PANEL_PROBES[panel])
    assert.equal(probeView({ kind: "ready", spec }, PANEL_PROBES[panel]), "ready")
  })
}
