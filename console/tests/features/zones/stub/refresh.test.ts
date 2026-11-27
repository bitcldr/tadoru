import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../../lib/api/client.ts"
import type { Problem } from "../../../../lib/api/problem.ts"
import type { RefreshAsked, StubRow, ZoneRow } from "../../../../lib/api/zones.ts"
import { canRefresh, refreshStep } from "../../../../features/zones/stub/refresh.ts"
import { stubPanel } from "../../../../features/zones/stub/stub.ts"
import { withZone } from "../../../helpers.ts"

const asked = (parts: Partial<RefreshAsked>): Result<RefreshAsked> => ({
  ok: true,
  etag: undefined,
  data: { zone: "corp-example", started: false, running: false, queued: false, ...parts },
})
const refused = (status: number, type: string): Result<RefreshAsked> => ({
  ok: false,
  problem: { status, type: `/problems/${type}`, title: type } satisfies Problem,
})

const lineKey = (result: Result<RefreshAsked>) => {
  const step = refreshStep(result)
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
  const other = refreshStep(refused(500, "internal"))
  assert.ok(other.kind === "line" && "problem" in other.line && other.line.problem.status === 500)
})

test("an ask inside the minute names the time from which an ask can start a try", () => {
  const step = withZone("UTC", () => refreshStep(asked({ next_refresh_at: 1_795_680_060 })))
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
  state: "static",
  stub: STUB,
  ...parts,
})

test("canRefresh is for a writing role on a learned stub that is on", () => {
  assert.equal(canRefresh(zone({}), "operator"), true)
  assert.equal(canRefresh(zone({}), "admin"), true)
  assert.equal(canRefresh(zone({}), "viewer"), false)
  assert.equal(canRefresh(zone({}), null), false)
  assert.equal(canRefresh(zone({ enabled: false }), "admin"), false)
  assert.equal(canRefresh(zone({ stub: { ...STUB, source: "static" } }), "admin"), false)
  assert.equal(canRefresh(zone({ kind: "primary", stub: undefined }), "admin"), false)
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
