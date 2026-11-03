import assert from "node:assert/strict"
import { test } from "node:test"

import { probeView } from "../../../lib/api/capabilities.ts"
import { PANEL_PROBES, type PanelName } from "../../../features/overview/waiting.ts"
import { readFixture, withProbe } from "../../helpers.ts"

const fixture = readFixture()
const panels = Object.keys(PANEL_PROBES) as PanelName[]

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

// The fixture has the fields of three panels of the schema Hour. A copy
// without the field is the server before it, and there the panel waits.
const IN_FIXTURE: readonly PanelName[] = ["answerParts", "devicesPerHour", "transports"]

function withoutField(panel: PanelName): typeof fixture {
  const probe = PANEL_PROBES[panel]
  if (probe.kind !== "field") throw new Error(`${panel} has no field probe`)
  const copy = structuredClone(fixture)
  const properties = copy.components?.schemas?.[probe.schema]?.properties as Record<string, unknown> | undefined
  assert.ok(properties && Object.hasOwn(properties, probe.field), panel)
  delete properties[probe.field]
  return copy
}

for (const panel of panels) {
  const inFixture = IN_FIXTURE.includes(panel)
  test(`the panel ${panel} waits for a server without its probe`, () => {
    const spec = inFixture ? withoutField(panel) : fixture
    assert.equal(probeView({ kind: "ready", spec }, PANEL_PROBES[panel]), "waiting")
  })

  test(`the probe of the panel ${panel} is ${inFixture ? "ready" : "waiting"} for the fixture`, () => {
    assert.equal(probeView({ kind: "ready", spec: fixture }, PANEL_PROBES[panel]), inFixture ? "ready" : "waiting")
  })

  test(`the panel ${panel} is ready when the server has its probe`, () => {
    const spec = withProbe(fixture, PANEL_PROBES[panel])
    assert.equal(probeView({ kind: "ready", spec }, PANEL_PROBES[panel]), "ready")
  })
}
