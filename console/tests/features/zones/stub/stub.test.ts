import assert from "node:assert/strict"
import { test } from "node:test"

import type { StubRow } from "../../../../lib/api/zones.ts"
import { anameLines, stubPanel, timerSpan } from "../../../../features/zones/stub/stub.ts"
import { english, withZone } from "../../../helpers.ts"

function stub(parts: Record<string, unknown>): StubRow {
  return { source: "learned", servers: [], dnssec: "validate", rebind_protection: true, ...parts } as StubRow
}

test("a learned stub gives its source, primaries, servers and refresh", () => {
  const panel = stubPanel(
    stub({
      primaries: ["192.168.1.2"],
      servers: [{ name: "ns.lan.", addresses: ["192.168.1.2"] }],
      refreshed: 1_792_584_000,
      state: "fresh",
      timers: { refresh: 21600, retry: 3600, expire: 1209600 },
    }),
  )
  assert.equal(panel.source.key, "zones.stub.learned")
  assert.deepEqual(panel.primaries, ["192.168.1.2"])
  assert.deepEqual(panel.servers, [{ name: "ns.lan.", addresses: ["192.168.1.2"] }])
  assert.equal(
    withZone("UTC", () => stubPanel(stub({ refreshed: 1_792_584_000 })).refreshed),
    "2026-10-21 12:00:00",
  )
  assert.deepEqual(panel.state, { word: { key: "zones.stub.stateOf.fresh", values: {} }, color: "pine" })
  assert.deepEqual(
    panel.timers?.map((timer) => timer.span),
    ["6 hours", "1 hour", "14 days"],
  )
})

test("a stub gives its two settings, plain for the defaults and ochre where a check is off", () => {
  const defaults = stubPanel(stub({}))
  assert.deepEqual(defaults.dnssec, { word: { key: "zones.stub.dnssecOf.validate", values: {} }, color: null })
  assert.deepEqual(defaults.rebind, { word: { key: "zones.stub.rebindOf.on", values: {} }, color: null })
  const off = stubPanel(stub({ dnssec: "insecure", rebind_protection: false }))
  assert.deepEqual(off.dnssec, { word: { key: "zones.stub.dnssecOf.insecure", values: {} }, color: "ochre" })
  assert.deepEqual(off.rebind, { word: { key: "zones.stub.rebindOf.off", values: {} }, color: "ochre" })
  const later = stubPanel(stub({ dnssec: "strict" }))
  assert.deepEqual(later.dnssec, {
    word: { key: "zones.stub.dnssecOf.other", values: { value: "strict" } },
    color: "ochre",
  })
})

test("the words of the two settings say that they are settings, not effects", () => {
  assert.match(String(english("zones.stub.dnssecHelp")), /not the whole effect/)
  assert.match(String(english("zones.stub.dnssecHelp")), /"Check DNSSEC signatures"/)
  assert.match(String(english("zones.stub.dnssecHelp")), /"Forwarding by name"/)
  assert.match(String(english("zones.stub.dnssecHelp")), /default is Validate where/)
  assert.match(String(english("zones.stub.rebindHelp")), /only while/)
  assert.match(String(english("zones.stub.rebindHelp")), /default is On/)
})

test("a static stub has no primaries, no refresh and no timers", () => {
  const panel = stubPanel(stub({ source: "static" }))
  assert.equal(panel.source.key, "zones.stub.static")
  assert.equal(panel.refreshes, false)
  assert.equal(panel.primaries, null)
  assert.equal(panel.refreshed, null)
  assert.equal(panel.state, null)
  assert.equal(panel.timers, null)
})

test("each state of a stub has a key, a color and a text, and an unknown one shows as it came", () => {
  const colors = { fresh: "pine", due: "ochre", expired: "crimson", unlearned: "crimson", pending: "ochre" }
  for (const [state, color] of Object.entries(colors)) {
    const word = stubPanel(stub({ state })).state
    assert.equal(word?.color, color, state)
    assert.equal(typeof english(word?.word.key ?? ""), "string", state)
  }
  const other = stubPanel(stub({ state: "new" })).state
  assert.deepEqual(other, { word: { key: "zones.stub.stateOf.other", values: { state: "new" } }, color: "ochre" })
})

test("a timer shows in days, hours, minutes or seconds", () => {
  assert.equal(timerSpan(172800, "en"), "2 days")
  assert.equal(timerSpan(7200, "en"), "2 hours")
  assert.equal(timerSpan(5400, "en"), "1 hour")
  assert.equal(timerSpan(2700, "en"), "45 minutes")
  assert.equal(timerSpan(90_000, "en"), "1 day")
  assert.equal(timerSpan(1_000_000, "en"), "11 days")
  assert.equal(timerSpan(60, "en"), "1 minute")
  assert.equal(timerSpan(59, "en"), "59 seconds")
  assert.equal(timerSpan(10, "en"), "10 seconds")
  assert.equal(timerSpan(0, "en"), "1 second")
})

test("an ANAME owner is relative to the apex, and an absent time is null", () => {
  const lines = anameLines(
    [
      { owner: "www.home.arpa.", state: "stale", checked: 1_792_584_000 },
      { owner: "home.arpa.", state: "missing" },
      { owner: "*.home.arpa.", state: "fresh", checked: 1_792_584_000, succeeded: 1_792_584_000 },
      { owner: "x.", state: "pending" },
      { owner: "y.home.arpa.", state: "later" },
    ] as never,
    "home.arpa.",
  )
  assert.deepEqual(
    lines.map((line) => line.owner),
    ["www", "@", "*", "x.", "y"],
  )
  assert.equal(
    withZone(
      "UTC",
      () => anameLines([{ owner: "a.", state: "fresh", checked: 1_792_584_000 }] as never, "x.")[0]?.checked,
    ),
    "2026-10-21 12:00:00",
  )
  assert.ok(lines[0]?.checked !== null)
  assert.equal(lines[0]?.succeeded, null)
  assert.equal(lines[0]?.state.color, "ochre")
  assert.equal(lines[1]?.state.color, "crimson")
  assert.equal(lines[2]?.state.color, "pine")
  assert.deepEqual(lines[4]?.state, {
    word: { key: "zones.aname.stateOf.other", values: { state: "later" } },
    color: "ochre",
  })
  for (const line of lines.slice(0, 4)) assert.equal(typeof english(line.state.word.key), "string")
})

test("a learned stub before its first refresh, and an off stub, have a row of last refresh or none", () => {
  const first = stubPanel(
    stub({ primaries: ["10.0.0.1"], servers: [{ name: "ns.lan.", addresses: [] }], state: "unlearned" }),
  )
  assert.equal(first.refreshes, true)
  assert.equal(first.refreshed, null)
  assert.deepEqual(first.servers, [{ name: "ns.lan.", addresses: [] }])
  const off = stubPanel(stub({ source: "static" }))
  assert.deepEqual([off.servers, off.state, off.refreshes], [[], null, false])
})

test("each label and source key of the panel has a text", () => {
  const panel = stubPanel(stub({ timers: { refresh: 1, retry: 1, expire: 1 } }))
  for (const key of [...(panel.timers ?? []).map((timer) => timer.label), "zones.stub.learned", "zones.stub.static"]) {
    assert.equal(typeof english(key), "string", key)
  }
})
