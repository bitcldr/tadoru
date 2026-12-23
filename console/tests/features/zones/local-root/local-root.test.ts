// The rules of the panel of a local root, localRootPanel of features/zones/local-root/local-root.ts:
// where the copy comes from, the serial of the copy of the resolver, the withdraw, and the tries of
// the refresh task, which show only where the server gives `running`.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { LocalRootRow, SecondaryRow, ZoneRow } from "../../../../lib/api/zones.ts"
import { localRootOf, localRootPanel } from "../../../../features/zones/local-root/local-root.ts"
import { english, withZone } from "../../../helpers.ts"

// 2026-12-18 12:00:00 UTC, in seconds. The panel gives a time in the zone of the browser, so a
// test that reads one sets the zone to UTC itself.
const NOON = 1_797_595_200

const SECONDARY: SecondaryRow = {
  primaries: ["170.247.170.2:53", "[2801:1b8:10::b]:53"],
  primary_client_certificate: false,
  primary_pins: null,
  notify_from: null,
  update_forward: null,
  zonemd: "require",
  state: "fresh",
}

function zone(local: Partial<LocalRootRow>, secondary: Partial<SecondaryRow> | null = {}) {
  return {
    local_root: { in_use: true, sources: "built-in", ...local } as LocalRootRow,
    ...(secondary === null ? {} : { secondary: { ...SECONDARY, ...secondary } }),
  }
}

function panelOf(local: Partial<LocalRootRow>, secondary: Partial<SecondaryRow> | null = {}) {
  const panel = localRootPanel(zone(local, secondary))
  assert.ok(panel)
  return panel
}

test("the built-in list and the listed sources each have their word, in the plain color", () => {
  const builtIn = panelOf({ sources: "built-in" }).sources
  const listed = panelOf({ sources: "listed" }).sources
  assert.deepEqual(builtIn, { word: { key: "zones.localRoot.sourcesBuiltIn", values: {} }, color: null })
  assert.deepEqual(listed, { word: { key: "zones.localRoot.sourcesListed", values: {} }, color: null })
})

test("a source that a newer server sends shows as it comes, in ochre", () => {
  const sources = panelOf({ sources: "mirrors" as LocalRootRow["sources"] }).sources
  assert.deepEqual(sources, {
    word: { key: "zones.localRoot.sourcesOther", values: { sources: "mirrors" } },
    color: "ochre",
  })
})

test("the addresses come from the primaries of secondary, and a read with no secondary has none", () => {
  assert.deepEqual(panelOf({}).addresses, ["170.247.170.2:53", "[2801:1b8:10::b]:53"])
  assert.equal(panelOf({}, null).addresses, null)
})

test("the serial is that of local_root, also where the serial of the zone differs", () => {
  // The header gives the serial of the copy that the server holds. The resolver can read or have
  // withdrawn another one.
  const read = { ...zone({ serial: 2026121801 }), serial: 2026121802 } satisfies Pick<
    ZoneRow,
    "local_root" | "secondary" | "serial"
  >
  assert.equal(localRootPanel(read)?.serial, 2026121801)
  assert.equal(panelOf({}).serial, null)
})

test("a withdraw gives its time and the words of the server, and no withdraw gives none", () => {
  const detail = "com. DS failed: the signature expired"
  withZone("UTC", () => {
    assert.deepEqual(panelOf({ withdrawn: { at: NOON, detail } }).withdrawn, { at: "2026-12-18 12:00:00", detail })
  })
  assert.equal(panelOf({}).withdrawn, null)
})

test("with no running from the server, the panel has no tries, as for a local root that is off or idle", () => {
  // The refresh task does not follow the zone, so the server gives none of the fields of the tries.
  const panel = panelOf({ in_use: false, reason: "pending" }, { state: "pending" })
  assert.equal(panel.lastTry, null)
  assert.equal(panel.running, false)
  assert.equal(panelOf({ in_use: false, reason: "forwarding" }, { state: "idle" }).lastTry, null)
  assert.equal(panelOf({ in_use: false, reason: "off" }, { state: undefined }).lastTry, null)
  assert.equal(panelOf({}, null).lastTry, null)
})

test("a followed local root before its first try says not yet", () => {
  assert.equal(panelOf({}, { running: false }).lastTry, "notYet")
})

test("each outcome of the last try has its word and its color, and the words of the server", () => {
  const tried = (outcome: string) =>
    panelOf(
      {},
      {
        running: false,
        last_try: { at: NOON, outcome: outcome as "failed", transfer: "axfr", detail: "from 170.247.170.2:53" },
      },
    ).lastTry
  withZone("UTC", () => {
    assert.deepEqual(tried("loaded"), {
      at: "2026-12-18 12:00:00",
      outcome: { word: { key: "zones.localRoot.tryOf.loaded", values: {} }, color: "pine" },
      detail: "from 170.247.170.2:53",
    })
  })
  const colors = ["loaded", "current", "failed", "skipped"].map((outcome) => {
    const last = tried(outcome)
    assert.ok(last !== null && last !== "notYet")
    return [last.outcome.word.key, last.outcome.color]
  })
  assert.deepEqual(colors, [
    ["zones.localRoot.tryOf.loaded", "pine"],
    ["zones.localRoot.tryOf.current", "pine"],
    ["zones.localRoot.tryOf.failed", "crimson"],
    ["zones.localRoot.tryOf.other", "ochre"],
  ])
})

test("a try that runs gives the row of a refresh that runs", () => {
  assert.equal(panelOf({}, { running: true }).running, true)
  assert.equal(panelOf({}, { running: false }).running, false)
})

test("the brief local_root of the list gives no panel, and neither does a zone with none", () => {
  const brief = { local_root: { in_use: true } }
  assert.equal(localRootOf(brief), null)
  assert.equal(localRootPanel(brief), null)
  assert.equal(localRootPanel({}), null)
})

test("each source and each outcome of the OpenAPI document has a word of its own", () => {
  const document = JSON.parse(readFileSync(new URL("../../../fixtures/openapi.json", import.meta.url), "utf8")) as {
    components: { schemas: Record<string, { enum: string[] }> }
  }
  const { LocalRootSources: sources, CopyTryOutcome: outcomes } = document.components.schemas
  assert.ok(sources && outcomes)
  for (const source of sources.enum) {
    const word = panelOf({ sources: source as LocalRootRow["sources"] }).sources
    assert.notEqual(word.word.key, "zones.localRoot.sourcesOther", source)
    assert.equal(typeof english(word.word.key), "string", source)
  }
  for (const outcome of outcomes.enum) {
    const last = panelOf(
      {},
      { running: false, last_try: { at: NOON, outcome: outcome as "failed", transfer: "none", detail: "" } },
    ).lastTry
    assert.ok(last !== null && last !== "notYet")
    assert.notEqual(last.outcome.word.key, "zones.localRoot.tryOf.other", outcome)
    assert.equal(typeof english(last.outcome.word.key), "string", outcome)
  }
})
