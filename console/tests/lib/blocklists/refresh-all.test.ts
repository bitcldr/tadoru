import assert from "node:assert/strict"
import { test } from "node:test"

import type { PassAnswer, SourceReport } from "../../../lib/api/blocklists.ts"
import type { Result } from "../../../lib/api/client.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import { refreshAll, refreshAllSummary, type RefreshAllOutcome } from "../../../lib/blocklists/refresh-all.ts"

function report(id: string, rules = 3): SourceReport {
  return { id, origin: `https://cdn.example/${id}.txt`, state: "ok", serving: { rules, bytes: 10, counts: COUNTS } }
}

const COUNTS: NonNullable<SourceReport["serving"]>["counts"] = {
  lines: 0,
  candidates: 0,
  duplicates: 0,
  ignored: 0,
  unsupported: 0,
  invalid: 0,
  cancelled: 0,
  cancels_unmatched: 0,
  unread: { modifier: 0, regex: 0, wildcard: 0, leading_dot: 0, cosmetic: 0, url: 0, other: 0 },
}

const PASS_RUNNING: Problem = {
  type: "/problems/pass-running",
  title: "A pass is running",
  status: 409,
  detail: "Another pass of the sources is running.",
}

// A signal that no test aborts, and a progress callback that does nothing.
const LIVE = new AbortController().signal
const NO_PROGRESS = () => {}

function done(id: string): Result<PassAnswer> {
  return { ok: true, data: { kind: "done", source: report(id) }, etag: undefined }
}

// A stub of the refresh that answers each id from `answers`, and records
// the calls and how many run at the same time.
function stub(answers: Record<string, Result<PassAnswer>>) {
  const calls: string[] = []
  let running = 0
  let most = 0
  const refresh = async (id: string): Promise<Result<PassAnswer>> => {
    calls.push(id)
    running += 1
    most = Math.max(most, running)
    await new Promise((resolve) => setTimeout(resolve, 1))
    running -= 1
    const answer = answers[id]
    assert.ok(answer, `no answer for ${id}`)
    return answer
  }
  return { refresh, calls, most: () => most }
}

test("refreshAll: three answers of 200 give three reports in order, one at a time", async () => {
  const { refresh, calls, most } = stub({ a: done("a"), b: done("b"), c: done("c") })
  const progress: [string, number, number][] = []
  const outcome = await refreshAll(["a", "b", "c"], refresh, LIVE, (id, current, total) =>
    progress.push([id, current, total]),
  )
  assert.deepEqual(calls, ["a", "b", "c"])
  assert.equal(most(), 1)
  assert.deepEqual(
    outcome.done.map((source) => source.id),
    ["a", "b", "c"],
  )
  assert.equal(outcome.stopped, undefined)
  assert.deepEqual(progress, [
    ["a", 1, 3],
    ["b", 2, 3],
    ["c", 3, 3],
  ])
})

test("refreshAll: no ids give no reports and no calls", async () => {
  const { refresh, calls } = stub({})
  const outcome = await refreshAll([], refresh, LIVE, NO_PROGRESS)
  assert.deepEqual(calls, [])
  assert.deepEqual(outcome, { done: [] })
})

test("refreshAll: a 409 on the second id stops the run and names it", async () => {
  const { refresh, calls } = stub({ a: done("a"), b: { ok: false, problem: PASS_RUNNING }, c: done("c") })
  const outcome = await refreshAll(["a", "b", "c"], refresh, LIVE, NO_PROGRESS)
  assert.deepEqual(calls, ["a", "b"])
  assert.deepEqual(
    outcome.done.map((source) => source.id),
    ["a"],
  )
  assert.deepEqual(outcome.stopped, { kind: "problem", id: "b", problem: PASS_RUNNING })
})

test("refreshAll: a 202 stops the run with running", async () => {
  const { refresh, calls } = stub({
    a: { ok: true, data: { kind: "running" }, etag: undefined },
    b: done("b"),
  })
  const outcome = await refreshAll(["a", "b"], refresh, LIVE, NO_PROGRESS)
  assert.deepEqual(calls, ["a"])
  assert.deepEqual(outcome, { done: [], stopped: { kind: "running", id: "a" } })
})

test("refreshAll: an aborted signal stops the run before the next id", async () => {
  const controller = new AbortController()
  const calls: string[] = []
  const refresh = async (id: string): Promise<Result<PassAnswer>> => {
    calls.push(id)
    if (id === "a") controller.abort()
    return done(id)
  }
  const outcome = await refreshAll(["a", "b", "c"], refresh, controller.signal, NO_PROGRESS)
  assert.deepEqual(calls, ["a"])
  assert.deepEqual(
    outcome.done.map((source) => source.id),
    ["a"],
  )
  assert.deepEqual(outcome.stopped, { kind: "aborted" })
})

test("refreshAll: a signal aborted at the start sends no refresh", async () => {
  const { refresh, calls } = stub({ a: done("a") })
  const outcome = await refreshAll(["a"], refresh, AbortSignal.abort(), NO_PROGRESS)
  assert.deepEqual(calls, [])
  assert.deepEqual(outcome, { done: [], stopped: { kind: "aborted" } })
})

// The user leaves the page while the last refresh runs. The run has no next
// id to stop before, but it is still aborted, so the summary gives no toast.
test("refreshAll: a signal aborted during the last refresh gives aborted", async () => {
  const controller = new AbortController()
  const refresh = async (id: string): Promise<Result<PassAnswer>> => {
    if (id === "b") controller.abort()
    return done(id)
  }
  const outcome = await refreshAll(["a", "b"], refresh, controller.signal, NO_PROGRESS)
  assert.deepEqual(
    outcome.done.map((source) => source.id),
    ["a", "b"],
  )
  assert.deepEqual(outcome.stopped, { kind: "aborted" })
  assert.equal(refreshAllSummary(outcome, 2), null)
})

test("refreshAllSummary: every list refreshed gives the saved toast", () => {
  const outcome: RefreshAllOutcome = { done: [report("a"), report("b"), report("c")] }
  assert.deepEqual(refreshAllSummary(outcome, 3), {
    key: "blocklists.refreshed",
    values: { count: 3 },
    toast: "saved",
    problem: null,
    detail: null,
  })
})

test("refreshAllSummary: a problem gives the failed toast with the problem", () => {
  const outcome: RefreshAllOutcome = {
    done: [report("a"), report("b")],
    stopped: { kind: "problem", id: "far-away", problem: PASS_RUNNING },
  }
  assert.deepEqual(refreshAllSummary(outcome, 3), {
    key: "blocklists.refreshStopped",
    values: { done: 2, count: 3, id: "far-away" },
    toast: "failed",
    problem: PASS_RUNNING,
    detail: null,
  })
})

test("refreshAllSummary: a pass that goes on gives the info toast with the running line", () => {
  const outcome: RefreshAllOutcome = { done: [report("a")], stopped: { kind: "running", id: "b" } }
  assert.deepEqual(refreshAllSummary(outcome, 3), {
    key: "blocklists.refreshStopped",
    values: { done: 1, count: 3, id: "b" },
    toast: "info",
    problem: null,
    detail: { key: "blocklists.running", values: { id: "b" } },
  })
})

test("refreshAllSummary: an aborted run gives no toast", () => {
  const outcome: RefreshAllOutcome = { done: [report("a")], stopped: { kind: "aborted" } }
  assert.equal(refreshAllSummary(outcome, 3), null)
})
