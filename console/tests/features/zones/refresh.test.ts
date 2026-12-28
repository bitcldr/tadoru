import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { RefreshAsked, StubRow, ZoneRow } from "../../../lib/api/zones.ts"
import {
  canRefresh,
  canTransferWhole,
  copiesZone,
  copyMoved,
  refreshStep,
  refreshWords,
} from "../../../features/zones/refresh.ts"
import { stubPanel } from "../../../features/zones/stub/stub.ts"
import { ADMIN, NONE, OPERATOR, VIEWER, withZone } from "../../helpers.ts"

const asked = (parts: Partial<RefreshAsked>): Result<RefreshAsked> => ({
  ok: true,
  etag: undefined,
  data: { zone: "corp-example", started: false, running: false, queued: false, ...parts },
})
const refused = (status: number, type: string): Result<RefreshAsked> => ({
  ok: false,
  problem: { status, type: `/problems/${type}`, title: type } satisfies Problem,
})

const lineKey = (result: Result<RefreshAsked>, words: "stub" | "secondary" | "whole" = "stub") => {
  const step = refreshStep(result, words)
  return step.kind === "line" && "phrase" in step.line ? [step.line.tone, step.line.phrase.key] : step.kind
}

test("refreshStep of each answer of an ask", () => {
  assert.deepEqual(lineKey(asked({ started: true, running: true, next_refresh_at: 1 })), [
    "pine",
    "zones.stub.refreshNow.started",
  ])
  assert.deepEqual(lineKey(asked({ running: true, next_refresh_at: 1 })), ["ochre", "zones.stub.refreshNow.running"])
  assert.deepEqual(lineKey(asked({ queued: true })), ["ochre", "zones.stub.refreshNow.queued"])
  assert.deepEqual(lineKey(asked({})), ["ochre", "zones.stub.refreshNow.floorSoon"])
  assert.deepEqual(lineKey(refused(409, "zone-pending")), ["ochre", "zones.stub.refreshNow.pending"])
  assert.deepEqual(lineKey(refused(503, "refresh-busy")), ["ochre", "zones.stub.refreshNow.busy"])
  assert.deepEqual(lineKey(refused(503, "refresh-not-running")), ["crimson", "zones.stub.refreshNow.notRunning"])
  assert.equal(lineKey(refused(409, "zone-kind")), "read")
  assert.equal(lineKey(refused(409, "zone-off")), "read")
  assert.equal(lineKey(refused(404, "not-found")), "gone")
  const other = refreshStep(refused(500, "internal"), "stub")
  assert.ok(other.kind === "line" && "problem" in other.line && other.line.problem.status === 500)
})

test("refreshStep of a secondary zone takes the words of a copy", () => {
  assert.deepEqual(lineKey(asked({ started: true }), "secondary"), ["pine", "zones.secondary.refreshNow.started"])
  assert.deepEqual(lineKey(asked({ queued: true }), "secondary"), ["ochre", "zones.secondary.refreshNow.queued"])
  assert.deepEqual(lineKey(asked({ running: true }), "secondary"), ["ochre", "zones.secondary.refreshNow.running"])
  assert.deepEqual(lineKey(asked({}), "secondary"), ["ochre", "zones.secondary.refreshNow.floorSoon"])
  assert.deepEqual(lineKey(refused(409, "zone-pending"), "secondary"), ["ochre", "zones.secondary.refreshNow.pending"])
  assert.deepEqual(lineKey(refused(503, "refresh-busy"), "secondary"), ["ochre", "zones.secondary.refreshNow.busy"])
  assert.deepEqual(lineKey(refused(503, "refresh-not-running"), "secondary"), [
    "crimson",
    "zones.secondary.refreshNow.notRunning",
  ])
  assert.equal(lineKey(refused(409, "zone-kind"), "secondary"), "read")
  assert.equal(lineKey(refused(404, "not-found"), "secondary"), "gone")
  const floor = withZone("UTC", () => refreshStep(asked({ next_refresh_at: 1_795_680_060 }), "secondary"))
  assert.deepEqual(floor, {
    kind: "line",
    line: { tone: "ochre", phrase: { key: "zones.secondary.refreshNow.floor", values: { time: "08:01:00" } } },
  })
})

test("a stub takes the words of a stub, and each other kind the words of a secondary zone", () => {
  assert.equal(refreshWords("stub"), "stub")
  assert.equal(refreshWords("secondary"), "secondary")
  assert.equal(refreshWords("secondary_catalog"), "secondary")
  assert.equal(copiesZone("secondary"), true)
  assert.equal(copiesZone("secondary_catalog"), true)
  assert.equal(copiesZone("primary"), false)
  assert.equal(copiesZone("stub"), false)
  assert.equal(copiesZone("local_root"), false)
})

test("an ask inside the minute names the time from which an ask can start a try", () => {
  const step = withZone("UTC", () => refreshStep(asked({ next_refresh_at: 1_795_680_060 }), "stub"))
  assert.deepEqual(step, {
    kind: "line",
    line: { tone: "ochre", phrase: { key: "zones.stub.refreshNow.floor", values: { time: "08:01:00" } } },
  })
})

const STUB: StubRow = { source: "learned", servers: [], dnssec: "validate", rebind_protection: true }
const zone = (parts: Partial<ZoneRow>): ZoneRow => ({
  id: "corp-example",
  name: "corp.example.",
  kind: "stub",
  enabled: true,
  signed: false,
  state: "static",
  stub: STUB,
  ...parts,
})

test("canRefresh is for a writing role on a learned stub that is on", () => {
  assert.equal(canRefresh(zone({}), OPERATOR), true)
  assert.equal(canRefresh(zone({}), ADMIN), true)
  assert.equal(canRefresh(zone({}), VIEWER), false)
  assert.equal(canRefresh(zone({}), NONE), false)
  assert.equal(canRefresh(zone({ enabled: false }), ADMIN), false)
  assert.equal(canRefresh(zone({ stub: { ...STUB, source: "static" } }), ADMIN), false)
  assert.equal(canRefresh(zone({ kind: "primary", stub: undefined }), ADMIN), false)
})

test("canRefresh is for a writing role on a secondary zone or a secondary catalog that is on", () => {
  const secondary = zone({ kind: "secondary", stub: undefined })
  assert.equal(canRefresh(secondary, OPERATOR), true)
  assert.equal(canRefresh(secondary, ADMIN), true)
  assert.equal(canRefresh(secondary, VIEWER), false)
  assert.equal(canRefresh(secondary, NONE), false)
  assert.equal(canRefresh({ ...secondary, enabled: false }, ADMIN), false)
  assert.equal(canRefresh(zone({ kind: "secondary_catalog", stub: undefined }), OPERATOR), true)
  assert.equal(canRefresh(zone({ kind: "catalog", stub: undefined }), ADMIN), false)
  assert.equal(canRefresh(zone({ kind: "local_root", stub: undefined }), ADMIN), false)
})

const AT = 1_795_680_000

test("the last try of a learned stub that is on shows its time, its outcome and the words of the server", () => {
  const worked = withZone("UTC", () =>
    stubPanel({ ...STUB, last_try: { at: AT, outcome: "succeeded", detail: "10.0.0.53 taught dc1" } }, "en", {
      enabled: true,
      at: AT * 1000,
    }),
  )
  assert.deepEqual(worked.lastTry, {
    at: "2026-11-26 08:00:00",
    outcome: { word: { key: "zones.stub.tryOf.succeeded", values: {} }, color: "pine" },
    detail: "10.0.0.53 taught dc1",
  })
  const failed = stubPanel({ ...STUB, last_try: { at: AT, outcome: "failed", detail: "10.0.0.53 refused" } })
  assert.equal(failed.lastTry !== null && failed.lastTry !== "notYet" && failed.lastTry.outcome.color, "crimson")
  const later = stubPanel({ ...STUB, last_try: { at: AT, outcome: "skipped" as "failed", detail: "" } })
  assert.deepEqual(later.lastTry !== null && later.lastTry !== "notYet" && later.lastTry.outcome, {
    word: { key: "zones.stub.tryOf.other", values: { state: "skipped" } },
    color: "ochre",
  })
  assert.equal(stubPanel(STUB).lastTry, "notYet")
})

test("a static stub and a stub that is off show no try", () => {
  const tried = { ...STUB, last_try: { at: AT, outcome: "succeeded" as const, detail: "x" }, running: true }
  assert.equal(stubPanel({ ...tried, source: "static" }).lastTry, null)
  const off = stubPanel(tried, "en", { enabled: false, at: 0 })
  assert.equal(off.lastTry, null)
  assert.equal(off.running, false)
})

test("running shows while a try runs, and the time of the next ask only while it is later than the read", () => {
  assert.equal(stubPanel({ ...STUB, running: true }).running, true)
  assert.equal(stubPanel({ ...STUB, running: false }).running, false)
  const ahead = withZone("UTC", () =>
    stubPanel({ ...STUB, next_refresh_at: AT + 60 }, "en", { enabled: true, at: AT * 1000 }),
  )
  assert.equal(ahead.refreshFrom, "2026-11-26 08:01:00")
  assert.equal(stubPanel({ ...STUB, next_refresh_at: AT }, "en", { enabled: true, at: AT * 1000 }).refreshFrom, null)
  assert.equal(stubPanel(STUB, "en", { enabled: true, at: AT * 1000 }).refreshFrom, null)
})

test("copyMoved is true where a read of a secondary zone holds another serial or another transfer", () => {
  const secondary = (serial: number | undefined, transferred?: number): ZoneRow =>
    zone({
      kind: "secondary",
      stub: undefined,
      ...(serial === undefined ? {} : { serial }),
      secondary: {
        primaries: ["10.0.0.53:53"],
        primary_pins: null,
        primary_client_certificate: false,
        notify_from: null,
        update_forward: null,
        ...(serial === undefined ? {} : { copy: { serial, ...(transferred === undefined ? {} : { transferred }) } }),
      },
    })
  assert.equal(copyMoved(secondary(1, 100), secondary(1, 100)), false)
  assert.equal(copyMoved(secondary(1, 100), secondary(2, 200)), true)
  // A whole transfer of the same serial with other records is a new copy too.
  assert.equal(copyMoved(secondary(1, 100), secondary(1, 200)), true)
  // An expired copy that a check brings back keeps its serial and its transfer.
  assert.equal(copyMoved({ ...secondary(1, 100), serving: "expired" }, secondary(1, 100)), true)
  // The first copy of a zone that held none.
  assert.equal(copyMoved(secondary(undefined), secondary(1, 100)), true)
  assert.equal(copyMoved(undefined, secondary(1, 100)), false)
  assert.equal(copyMoved(secondary(1, 100), undefined), false)
  // A stub holds no records, whatever its read says.
  assert.equal(copyMoved(zone({}), zone({ serial: 2 })), false)
  const catalog = (serial: number) => ({ ...secondary(serial, 100), kind: "secondary_catalog" as const })
  assert.equal(copyMoved(catalog(1), catalog(2)), true)
})

test("a whole transfer words its start, its wait and a try that runs, and takes the lines of a secondary zone else", () => {
  assert.deepEqual(lineKey(asked({ started: true, running: true }), "whole"), [
    "pine",
    "zones.secondary.wholeNow.started",
  ])
  assert.deepEqual(lineKey(asked({ queued: true }), "whole"), ["ochre", "zones.secondary.wholeNow.queued"])
  assert.deepEqual(lineKey(asked({ running: true }), "whole"), ["ochre", "zones.secondary.wholeNow.running"])
  assert.deepEqual(lineKey(asked({}), "whole"), ["ochre", "zones.secondary.refreshNow.floorSoon"])
  assert.deepEqual(lineKey(refused(409, "zone-pending"), "whole"), ["ochre", "zones.secondary.refreshNow.pending"])
  assert.deepEqual(lineKey(refused(503, "refresh-not-running"), "whole"), [
    "crimson",
    "zones.secondary.refreshNow.notRunning",
  ])
  assert.equal(lineKey(refused(409, "zone-off"), "whole"), "read")
  const floor = withZone("UTC", () => refreshStep(asked({ next_refresh_at: 1_795_680_060 }), "whole"))
  assert.deepEqual(floor, {
    kind: "line",
    line: { tone: "ochre", phrase: { key: "zones.secondary.refreshNow.floor", values: { time: "08:01:00" } } },
  })
})

test("canTransferWhole is for a writing role on a secondary zone or a secondary catalog that is on", () => {
  for (const kind of ["secondary", "secondary_catalog"] as const) {
    const copied = zone({ kind, stub: undefined })
    assert.equal(canTransferWhole(copied, OPERATOR), true, kind)
    assert.equal(canTransferWhole(copied, ADMIN), true, kind)
    assert.equal(canTransferWhole(copied, VIEWER), false, kind)
    assert.equal(canTransferWhole(copied, NONE), false, kind)
    assert.equal(canTransferWhole({ ...copied, enabled: false }, ADMIN), false, kind)
  }
  // A learned stub can refresh, and has no zone to transfer.
  assert.equal(canRefresh(zone({}), ADMIN), true)
  assert.equal(canTransferWhole(zone({}), ADMIN), false)
})
