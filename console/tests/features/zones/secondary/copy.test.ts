import assert from "node:assert/strict"
import { test } from "node:test"

import type { SecondaryRow } from "../../../../lib/api/zones.ts"
import { secondaryPanel } from "../../../../features/zones/secondary/copy.ts"
import { withZone } from "../../../helpers.ts"

// 2026-12-23 14:44:17 UTC, in seconds: the end of the first transfer of a secondary of a
// scratch server. The panel gives a time in the zone of the browser, so a test that reads one
// sets the zone to UTC itself.
const AT = 1_798_037_057

// The read of a secondary zone with its first copy, as a scratch server gave it.
const COPIED: SecondaryRow = {
  primaries: ["127.0.0.1:5380"],
  primary_pins: null,
  primary_client_certificate: false,
  notify_from: null,
  update_forward: null,
  bounds: { min_refresh: 300, max_refresh: 86400, min_retry: 60, max_retry: 3600 },
  zonemd: null,
  state: "fresh",
  copy: { serial: 1, from: "127.0.0.1:5380", transferred: AT, checked: AT + 60, expires: AT + 1_209_600 },
  timers: { refresh: 3600, retry: 900, expire: 1_209_600 },
  next_check_at: AT + 3600,
  last_try: { at: AT, outcome: "loaded", transfer: "axfr", detail: "127.0.0.1:5380 gave serial 1 by AXFR" },
  running: false,
  next_refresh_at: AT + 60,
}

// The read of a secondary zone whose first try runs, with no copy yet.
const FIRST: SecondaryRow = {
  primaries: ["127.0.0.1:5399", "tls://ns1.corp.example (10.0.0.53)"],
  primary_pins: null,
  primary_client_certificate: false,
  notify_from: null,
  update_forward: null,
  state: "unloaded",
  running: true,
  next_refresh_at: AT + 60,
}

const utc = (row: SecondaryRow, at = AT * 1000) => withZone("UTC", () => secondaryPanel(row, "en", at))

test("a secondary zone with a copy shows its state, its copy, its deadline, its timers and its tries", () => {
  const panel = utc(COPIED)
  assert.deepEqual(panel.primaries, ["127.0.0.1:5380"])
  assert.deepEqual(panel.state, { word: { key: "zones.secondary.stateOf.fresh", values: {} }, color: "pine" })
  assert.deepEqual(panel.copy, {
    serial: 1,
    from: "127.0.0.1:5380",
    transferred: "2026-12-23 14:44:17",
    checked: "2026-12-23 14:45:17",
    expires: "2027-01-06 14:44:17",
  })
  assert.deepEqual(panel.timers, [
    { label: "zones.stub.refresh", span: "1 hour" },
    { label: "zones.stub.retry", span: "15 minutes" },
    { label: "zones.stub.expire", span: "14 days" },
  ])
  assert.deepEqual(panel.nextCheck, { at: "2026-12-23 15:44:17", passed: false })
  assert.deepEqual(panel.lastTry, {
    at: "2026-12-23 14:44:17",
    outcome: { word: { key: "zones.secondary.tryOf.loaded", values: {} }, color: "pine" },
    detail: "127.0.0.1:5380 gave serial 1 by AXFR",
  })
  assert.equal(panel.running, false)
  assert.equal(panel.refreshFrom, "2026-12-23 14:45:17")
})

test("a secondary zone with no copy yet shows no copy and no timers, and the first try that runs", () => {
  const panel = utc(FIRST)
  assert.deepEqual(panel.primaries, ["127.0.0.1:5399", "tls://ns1.corp.example (10.0.0.53)"])
  assert.deepEqual(panel.state, { word: { key: "zones.secondary.stateOf.unloaded", values: {} }, color: "ochre" })
  assert.equal(panel.copy, null)
  assert.equal(panel.timers, null)
  assert.equal(panel.nextCheck, null)
  assert.equal(panel.lastTry, "notYet")
  assert.equal(panel.running, true)
})

test("each state of a copy has its word and its color, and a new state shows as it comes", () => {
  const colors = Object.fromEntries(
    ["unloaded", "fresh", "due", "retrying", "expired", "pending", "idle"].map((state) => {
      const word = secondaryPanel({ ...FIRST, state: state as SecondaryRow["state"] }).state
      assert.equal(word?.word.key, `zones.secondary.stateOf.${state}`)
      return [state, word?.color]
    }),
  )
  assert.deepEqual(colors, {
    unloaded: "ochre",
    fresh: "pine",
    due: "ochre",
    retrying: "ochre",
    expired: "crimson",
    pending: "ochre",
    idle: null,
  })
  assert.deepEqual(secondaryPanel({ ...FIRST, state: "draining" as SecondaryRow["state"] }).state, {
    word: { key: "zones.secondary.stateOf.other", values: { state: "draining" } },
    color: "ochre",
  })
  const off: SecondaryRow = { ...FIRST }
  delete off.state
  assert.equal(secondaryPanel(off).state, null)
})

test("each outcome of a try has its word and its color", () => {
  const outcome = (value: string) => {
    const last = { at: AT, outcome: value as "failed", transfer: "ixfr" as const, detail: "x" }
    const panel = secondaryPanel({ ...COPIED, last_try: last })
    return panel.lastTry !== null && panel.lastTry !== "notYet" ? panel.lastTry.outcome : null
  }
  assert.deepEqual(outcome("current"), { word: { key: "zones.secondary.tryOf.current", values: {} }, color: "pine" })
  assert.deepEqual(outcome("failed"), { word: { key: "zones.secondary.tryOf.failed", values: {} }, color: "crimson" })
  assert.deepEqual(outcome("skipped"), {
    word: { key: "zones.secondary.tryOf.other", values: { state: "skipped" } },
    color: "ochre",
  })
})

test("an expired copy keeps its serial and its times, and has no deadline", () => {
  const stopped = { ...COPIED.copy, serial: 1 }
  delete stopped.expires
  const panel = utc({ ...COPIED, state: "expired", copy: stopped })
  assert.equal(panel.copy?.serial, 1)
  assert.equal(panel.copy?.from, "127.0.0.1:5380")
  assert.equal(panel.copy?.expires, null)
  assert.equal(panel.state?.color, "crimson")
  const bare = secondaryPanel({ ...COPIED, copy: { serial: 7 } })
  assert.deepEqual(bare.copy, { serial: 7, from: null, transferred: null, checked: null, expires: null })
})

test("a retry under a minute shows its seconds", () => {
  const panel = secondaryPanel({ ...COPIED, timers: { refresh: 300, retry: 10, expire: 3600 } })
  assert.deepEqual(panel.timers, [
    { label: "zones.stub.refresh", span: "5 minutes" },
    { label: "zones.stub.retry", span: "10 seconds" },
    { label: "zones.stub.expire", span: "1 hour" },
  ])
})

test("a zone that is off, with no state, shows its copy and no deadline", () => {
  const off: SecondaryRow = { ...COPIED }
  delete off.state
  const panel = secondaryPanel(off)
  assert.equal(panel.copy?.serial, 1)
  assert.equal(panel.copy?.expires, null)
  assert.equal(panel.state, null)
})

test("a zone that the task does not follow shows no try, and a check whose time passed waits for a place", () => {
  const unfollowed: SecondaryRow = { ...COPIED }
  delete unfollowed.running
  const panel = secondaryPanel(unfollowed, "en", AT * 1000)
  assert.equal(panel.lastTry, null)
  assert.equal(panel.running, false)
  assert.equal(panel.refreshFrom, null)
  assert.equal(utc(COPIED, (AT + 3600) * 1000).nextCheck?.passed, true)
  assert.equal(utc(COPIED, (AT + 60) * 1000).refreshFrom, null)
})
