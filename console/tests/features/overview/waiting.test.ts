import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { probeView } from "../../../lib/api/capabilities.ts"
import { PANEL_PROBES, type PanelName } from "../../../features/overview/waiting.ts"
import { readFixture } from "../../helpers.ts"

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

// The fixture has the route and the fields of every panel. A copy without
// the route or the field is the server before it, and there the probe waits.
function withoutProbe(panel: PanelName): typeof fixture {
  const probe = PANEL_PROBES[panel]
  const copy = structuredClone(fixture)
  if (probe.kind === "route") {
    const item = copy.paths?.[probe.path]
    assert.ok(item && Object.hasOwn(item, probe.method.toLowerCase()), panel)
    delete item[probe.method.toLowerCase()]
    return copy
  }
  if (probe.kind !== "field") throw new Error(`${panel} has a probe of a parameter`)
  const properties = copy.components?.schemas?.[probe.schema]?.properties as Record<string, unknown> | undefined
  assert.ok(properties && Object.hasOwn(properties, probe.field), panel)
  delete properties[probe.field]
  return copy
}

for (const panel of panels) {
  test(`the probe of the panel ${panel} waits for a server without it`, () => {
    assert.equal(probeView({ kind: "ready", spec: withoutProbe(panel) }, PANEL_PROBES[panel]), "waiting")
  })

  // A ready probe does not draw the panel. WaitingPanel keeps the waiting
  // line until the console draws the content of the panel.
  test(`the probe of the panel ${panel} is ready for the fixture, and the panel still waits for the console`, () => {
    assert.equal(probeView({ kind: "ready", spec: fixture }, PANEL_PROBES[panel]), "ready")
  })
}

// The console draws no content of these panels yet. So the overview keeps
// each one a WaitingPanel, which shows the waiting line once the document
// is read, whatever the probe says. The parts of "How answered" keep the
// line under the donut.
test("the overview keeps each panel of a ready probe as a waiting panel", () => {
  const page = readFileSync(new URL("../../../features/overview/page.tsx", import.meta.url), "utf8")
  for (const panel of panels.filter((name) => name !== "answerParts")) {
    assert.match(page, new RegExp(`<WaitingPanel [^>]*panel="${panel}"`), panel)
  }
  assert.match(page, /note=\{t\("overview\.donut\.waitingParts"\)\}/)
  const waiting = readFileSync(new URL("../../../features/overview/waiting-panel.tsx", import.meta.url), "utf8")
  assert.match(waiting, /view === "loading" \? \([\s\S]*\) : \([\s\S]*t\("overview\.waiting"\)/)
})
