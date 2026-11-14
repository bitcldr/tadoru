import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { probeView } from "../../../lib/api/capabilities.ts"
import { PANEL_PROBES, type PanelName, panelReady } from "../../../features/overview/waiting.ts"
import { readFixture } from "../../helpers.ts"

const fixture = readFixture()
const panels = Object.keys(PANEL_PROBES) as PanelName[]

test("the overview has the seven waiting panels of the plan", () => {
  assert.deepEqual(panels.toSorted(), [
    "answerParts",
    "devicesPerHour",
    "latency",
    "recordTypes",
    "responseCodes",
    "topBlocked",
    "transports",
  ])
})

test("the probes look for the route and the fields of the plan", () => {
  assert.deepEqual(PANEL_PROBES.topBlocked, { kind: "route", method: "GET", path: "/api/stats/top-blocked" })
  assert.deepEqual(PANEL_PROBES.devicesPerHour, { kind: "field", schema: "Hour", field: "devices" })
  assert.deepEqual(PANEL_PROBES.recordTypes, { kind: "field", schema: "Hour", field: "qtypes" })
  assert.deepEqual(PANEL_PROBES.responseCodes, { kind: "field", schema: "Hour", field: "rcodes" })
  assert.deepEqual(PANEL_PROBES.transports, { kind: "field", schema: "Hour", field: "transports" })
  assert.deepEqual(PANEL_PROBES.answerParts, { kind: "field", schema: "Hour", field: "forwarded" })
  assert.deepEqual(PANEL_PROBES.latency, { kind: "route", method: "GET", path: "/api/stats/latency" })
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

  test(`the probe of the panel ${panel} is ready for the fixture`, () => {
    assert.equal(probeView({ kind: "ready", spec: fixture }, PANEL_PROBES[panel]), "ready")
  })
}

// The panels whose content the console draws. The others keep their waiting line, whatever the
// probe says.
const DRAWN: readonly PanelName[] = ["topBlocked", "devicesPerHour", "recordTypes", "responseCodes", "transports"]

test("panelReady is true only for a document that has the probe of the panel", () => {
  assert.equal(panelReady({ kind: "loading" }, "topBlocked"), false)
  assert.equal(
    panelReady({ kind: "error", problem: { type: "about:blank", status: 0, title: "x" } }, "topBlocked"),
    false,
  )
  assert.equal(panelReady({ kind: "ready", spec: withoutProbe("topBlocked") }, "topBlocked"), false)
  assert.equal(panelReady({ kind: "ready", spec: fixture }, "topBlocked"), true)
})

// The overview keeps each panel a WaitingPanel. A panel that the console draws gives its content
// as the children, which show only where the probe is ready. The parts of "How answered" keep the
// line under the donut. The card of response times waits in its own place in the cards.
test("the overview keeps each panel a waiting panel, and draws only the panels it can", () => {
  const page = readFileSync(new URL("../../../features/overview/page.tsx", import.meta.url), "utf8")
  for (const panel of panels.filter((name) => name !== "answerParts" && name !== "latency")) {
    const self = new RegExp(`<WaitingPanel [^>]*panel="${panel}" />`)
    const parent = new RegExp(`<WaitingPanel [^>]*panel="${panel}">`)
    assert.match(page, DRAWN.includes(panel) ? parent : self, panel)
  }
  // The page takes the donut of "How answered" from howAnswered, with the view of its probe.
  assert.match(page, /const answerView = probeView\(api, PANEL_PROBES\.answerParts\)/)
  assert.match(page, /howAnswered\(answerView, hoursData\?\.hours\)/)
  const waiting = readFileSync(new URL("../../../features/overview/waiting-panel.tsx", import.meta.url), "utf8")
  assert.match(waiting, /if \(view === "ready" && children !== undefined\) return children/)
  assert.match(waiting, /view === "loading" \? \([\s\S]*\) : \([\s\S]*t\("overview\.waiting"\)/)
})

// A server without the route answers 404, which would fail the panel in place of its waiting line.
// So the read of the panel waits for its probe, and a poll does not read a query that waits.
test("the top blocked names are read only where the probe of their panel is ready", () => {
  const page = readFileSync(new URL("../../../features/overview/page.tsx", import.meta.url), "utf8")
  assert.match(page, /useQuery\(\{\s*\.\.\.topBlockedQuery\(range\),\s*enabled: panelReady\(api, "topBlocked"\)/)
  assert.match(page, /<WaitingPanel title=\{t\("overview\.top\.blocked"\)\} panel="topBlocked">\s*<BlockedTable/)
})

// The card of response times sits in the grid of the cards, so it waits in its card, not in a
// WaitingPanel. Its read waits for the probe, as the read of the top blocked names does.
test("the response times are read only where the probe of their card is ready", () => {
  const page = readFileSync(new URL("../../../features/overview/page.tsx", import.meta.url), "utf8")
  assert.match(page, /useQuery\(\{\s*\.\.\.latencyQuery\(range\),\s*enabled: panelReady\(api, "latency"\)/)
  assert.match(page, /latencyPanel\(\s*probeView\(api, PANEL_PROBES\.latency\),\s*panelOf\(/)
  const cards = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  assert.match(
    cards,
    /card\.kind === "waiting"\) return <p className="text-muted-foreground text-sm">\{t\("overview\.waiting"\)\}<\/p>/,
  )
})
