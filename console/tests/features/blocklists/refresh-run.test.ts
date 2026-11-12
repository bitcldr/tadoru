import assert from "node:assert/strict"
import { test } from "node:test"

import type { RunAnswer, SourceReport, SourceRun } from "../../../lib/api/blocklists.ts"
import type { Result } from "../../../lib/api/client.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import {
  refreshAll,
  type RefreshAllOptions,
  refreshAllSummary,
  type RunOutcome,
  runProgress,
} from "../../../features/blocklists/refresh-run.ts"

// A source whose last pass ran at `at`, or a source that no pass read yet.
function report(id: string, at?: number): SourceReport {
  return {
    id,
    action: "block",
    uploaded: false,
    origin: `https://cdn.example/${id}.txt`,
    state: "ok",
    ...(at === undefined ? {} : { last_attempt: { state: "read", at } }),
  }
}

function problem(status: number, type: string): Problem {
  return { type, title: "x", status, detail: `the words of ${type}` }
}

const PASS_RUNNING = problem(409, "/problems/pass-running")
const PASS_FAILED = problem(500, "/problems/pass-failed")
const NOT_RUNNING = problem(503, "/problems/blocking-not-running")
const NETWORK = problem(0, "console/network")

const BEFORE = [report("a", 10), report("b", 10), report("c")]

function ok<T>(data: T): Result<T> {
  return { ok: true, data, etag: undefined }
}

const RAN: SourceRun[] = [
  { id: "a", outcome: "ran", report: report("a", 20) },
  { id: "b", outcome: "ran", report: report("b", 20) },
  { id: "c", outcome: "ran", report: report("c", 20) },
]

// The options of a run, with stubs: `answer` is the answer of the refresh,
// and `reads` the answers of the reads, in order. The first read is the one
// before the refresh. No timer runs.
function stub(answer: Result<RunAnswer>, reads: Result<SourceReport[]>[], extra: Partial<RefreshAllOptions> = {}) {
  const calls: string[] = []
  const seen: SourceReport[][] = []
  const progress: [number, number][] = []
  let left = [...reads]
  const options: RefreshAllOptions = {
    refresh: async () => {
      calls.push("refresh")
      return answer
    },
    read: async () => {
      calls.push("read")
      const next = left[0]
      assert.ok(next, "no answer for the read")
      left = left.slice(1)
      return next
    },
    signal: new AbortController().signal,
    onRead: (sources) => seen.push(sources),
    onGoesOn: () => calls.push("goes on"),
    onProgress: (done, total) => progress.push([done, total]),
    wait: async () => {
      calls.push("wait")
    },
    reads: 3,
    ...extra,
  }
  return { options, calls, seen, progress }
}

test("runProgress counts each source whose last pass is newer than before", () => {
  const now = [report("a", 20), report("b", 10), report("c", 30)]
  assert.deepEqual(runProgress(BEFORE, now), { refreshed: 2, left: 1 })
})

test("runProgress counts a source that left the list as neither refreshed nor left", () => {
  assert.deepEqual(runProgress(BEFORE, [report("a", 20), report("c", 30)]), { refreshed: 2, left: 0 })
})

test("runProgress counts a source that lost its last pass as left", () => {
  assert.deepEqual(runProgress(BEFORE, [report("a"), report("b", 20), report("c", 20)]), { refreshed: 2, left: 1 })
})

test("refreshAll: a 200 gives the rows of the run, after one read and one refresh", async () => {
  const { options, calls, seen } = stub(ok({ kind: "done", sources: RAN }), [ok(BEFORE)])
  assert.deepEqual(await refreshAll(BEFORE, options), { kind: "done", sources: RAN })
  assert.deepEqual(calls, ["read", "refresh"])
  assert.deepEqual(seen, [BEFORE])
})

test("refreshAll: a failed first read takes the list of the page", async () => {
  const fresh = [report("a", 15), report("b", 15), report("c")]
  const { options, progress } = stub(ok({ kind: "running" }), [{ ok: false, problem: NETWORK }, ok(fresh)])
  // The list of the page has a and b at 10, so a read with 15 counts both.
  // c has no pass yet, so the run has not ended after the one read.
  const outcome = await refreshAll(BEFORE, { ...options, reads: 1 })
  assert.deepEqual(outcome, { kind: "late" })
  assert.deepEqual(progress, [[2, 3]])
})

test("refreshAll: a 202 reads the list again until every source has a newer pass", async () => {
  const reads = [
    ok(BEFORE),
    ok([report("a", 20), report("b", 10), report("c")]),
    { ok: false as const, problem: NETWORK },
    ok([report("a", 20), report("b", 20), report("c", 21)]),
  ]
  const { options, calls, seen, progress } = stub(ok({ kind: "running" }), reads, { reads: 5 })
  assert.deepEqual(await refreshAll(BEFORE, options), { kind: "ended", refreshed: 3 })
  assert.deepEqual(calls, ["read", "refresh", "goes on", "wait", "read", "wait", "read", "wait", "read"])
  // A failed read gives nothing to the page.
  assert.equal(seen.length, 3)
  assert.deepEqual(progress, [
    [1, 3],
    [3, 3],
  ])
})

test("refreshAll: a 202 whose run outlasts the reads gives late", async () => {
  const same = ok(BEFORE)
  const { options, calls } = stub(ok({ kind: "running" }), [same, same, same])
  assert.deepEqual(await refreshAll(BEFORE, { ...options, reads: 2 }), { kind: "late" })
  assert.deepEqual(calls, ["read", "refresh", "goes on", "wait", "read", "wait", "read"])
})

test("refreshAll: a 202 whose second read answers 503 blocking-not-running gives refused, with no more wait or read", async () => {
  const reads = [ok(BEFORE), ok(BEFORE), { ok: false as const, problem: NOT_RUNNING }]
  const { options, calls } = stub(ok({ kind: "running" }), reads, { reads: 5 })
  assert.deepEqual(await refreshAll(BEFORE, options), { kind: "refused", problem: NOT_RUNNING, started: true })
  assert.deepEqual(calls, ["read", "refresh", "goes on", "wait", "read", "wait", "read"])
})

for (const status of [401, 403]) {
  test(`refreshAll: a read after a 202 that answers ${status} ends the reads`, async () => {
    const denied = problem(status, "/problems/denied")
    const { options, calls } = stub(ok({ kind: "running" }), [ok(BEFORE), { ok: false, problem: denied }])
    assert.deepEqual(await refreshAll(BEFORE, options), { kind: "refused", problem: denied, started: true })
    assert.deepEqual(calls, ["read", "refresh", "goes on", "wait", "read"])
  })
}

test("refreshAll: a 429 of a read after a 202 does not end the reads", async () => {
  const busy = problem(429, "/problems/too-many")
  const { options } = stub(ok({ kind: "running" }), [ok(BEFORE), { ok: false, problem: busy }, ok(BEFORE)], {
    reads: 2,
  })
  assert.deepEqual(await refreshAll(BEFORE, options), { kind: "late" })
})

test("refreshAll: a signal that stops during the reads gives aborted", async () => {
  const controller = new AbortController()
  const { options, calls } = stub(ok({ kind: "running" }), [ok(BEFORE)], {
    signal: controller.signal,
    wait: async () => controller.abort(),
  })
  assert.deepEqual(await refreshAll(BEFORE, options), { kind: "aborted" })
  assert.deepEqual(calls, ["read", "refresh", "goes on"])
})

test("refreshAll: a signal that stops during the refresh gives aborted", async () => {
  const controller = new AbortController()
  const { options } = stub(ok({ kind: "done", sources: RAN }), [ok(BEFORE)], { signal: controller.signal })
  const refresh = options.refresh
  options.refresh = async () => {
    controller.abort()
    return refresh()
  }
  assert.deepEqual(await refreshAll(BEFORE, options), { kind: "aborted" })
})

test("refreshAll: a 500 pass-failed reads the list and counts what kept its read", async () => {
  const after = [report("a", 20), report("b", 10), report("c")]
  const { options, seen } = stub({ ok: false, problem: PASS_FAILED }, [ok(BEFORE), ok(after)])
  assert.deepEqual(await refreshAll(BEFORE, options), {
    kind: "failed",
    refreshed: 1,
    count: 3,
    problem: PASS_FAILED,
  })
  assert.deepEqual(seen, [BEFORE, after])
})

test("refreshAll: a 500 pass-failed whose read fails gives no count", async () => {
  const { options } = stub({ ok: false, problem: PASS_FAILED }, [ok(BEFORE), { ok: false, problem: NETWORK }])
  assert.deepEqual(await refreshAll(BEFORE, options), {
    kind: "failed",
    refreshed: null,
    count: 3,
    problem: PASS_FAILED,
  })
})

for (const refused of [PASS_RUNNING, NOT_RUNNING, NETWORK]) {
  test(`refreshAll: a ${refused.status} ${refused.type} gives refused, with no read after`, async () => {
    const { options, calls } = stub({ ok: false, problem: refused }, [ok(BEFORE)])
    assert.deepEqual(await refreshAll(BEFORE, options), { kind: "refused", problem: refused })
    assert.deepEqual(calls, ["read", "refresh"])
  })
}

test("refreshAllSummary: every source ran gives the saved toast", () => {
  assert.deepEqual(refreshAllSummary({ kind: "done", sources: RAN }), {
    key: "blocklists.refreshed",
    values: { count: 3 },
    toast: "saved",
    problem: null,
    detail: null,
  })
})

test("refreshAllSummary: a superseded and a removed source give the info toast that names them", () => {
  const sources: SourceRun[] = [
    RAN[0] as SourceRun,
    { id: "b", outcome: "superseded" },
    { id: "c", outcome: "removed" },
  ]
  assert.deepEqual(refreshAllSummary({ kind: "done", sources }), {
    key: "blocklists.refreshPartly",
    values: { done: 1, count: 3 },
    toast: "info",
    problem: null,
    detail: { key: "blocklists.notKept", values: { ids: "b, c" } },
  })
})

test("refreshAllSummary: a run that ended after a 202 gives the saved toast", () => {
  assert.deepEqual(refreshAllSummary({ kind: "ended", refreshed: 2 }), {
    key: "blocklists.refreshed",
    values: { count: 2 },
    toast: "saved",
    problem: null,
    detail: null,
  })
})

test("refreshAllSummary: a run that outlasts the reads gives the info toast", () => {
  assert.deepEqual(refreshAllSummary({ kind: "late" }), {
    key: "blocklists.runLate",
    values: {},
    toast: "info",
    problem: null,
    detail: null,
  })
})

test("refreshAllSummary: a 500 gives the failed toast with the count and the problem", () => {
  assert.deepEqual(refreshAllSummary({ kind: "failed", refreshed: 1, count: 3, problem: PASS_FAILED }), {
    key: "blocklists.refreshFault",
    values: { done: 1, count: 3 },
    toast: "failed",
    problem: PASS_FAILED,
    detail: null,
  })
  assert.deepEqual(refreshAllSummary({ kind: "failed", refreshed: null, count: 3, problem: PASS_FAILED }), {
    key: "blocklists.refreshFaultUnread",
    values: {},
    toast: "failed",
    problem: PASS_FAILED,
    detail: null,
  })
})

test("refreshAllSummary: a 409 and a 503 say that no list was refreshed", () => {
  for (const [refused, key] of [
    [PASS_RUNNING, "blocklists.refreshBusy"],
    [NOT_RUNNING, "blocklists.refreshNone"],
  ] as const) {
    assert.deepEqual(refreshAllSummary({ kind: "refused", problem: refused }), {
      key,
      values: {},
      toast: "failed",
      problem: refused,
      detail: null,
    })
  }
})

// The run started, so "No list was refreshed." would be wrong.
test("refreshAllSummary: a final failure of a read after a 202 gives the words of the problem alone", () => {
  assert.deepEqual(refreshAllSummary({ kind: "refused", problem: NOT_RUNNING, started: true }), {
    toast: "problem",
    problem: NOT_RUNNING,
  })
})

test("refreshAllSummary: a 500 that counts every source gives the words with no count", () => {
  assert.deepEqual(refreshAllSummary({ kind: "failed", refreshed: 3, count: 3, problem: PASS_FAILED }), {
    key: "blocklists.refreshFaultUnread",
    values: {},
    toast: "failed",
    problem: PASS_FAILED,
    detail: null,
  })
})

test("refreshAllSummary: another failure gives the words of the problem alone", () => {
  assert.deepEqual(refreshAllSummary({ kind: "refused", problem: NETWORK }), { toast: "problem", problem: NETWORK })
})

test("refreshAllSummary: an aborted run gives no toast", () => {
  const outcome: RunOutcome = { kind: "aborted" }
  assert.equal(refreshAllSummary(outcome), null)
})
