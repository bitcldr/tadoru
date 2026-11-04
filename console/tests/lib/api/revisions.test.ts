import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import {
  type Difference,
  FIRST_PAGE,
  newestRevisionsQuery,
  readDifference,
  readRevisions,
  type Revision,
  REVISIONS_PAGE,
  rollBack,
} from "../../../lib/api/revisions.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const OPERATOR = { id: "1", user: "ada", role: "operator" as const }
const GUARD = { ifMatch: '"41"', idempotencyKey: "key-1" }

afterEach(() => {
  session.clear()
})

// The server gives each time in seconds since the Unix epoch.
const ROWS: Revision[] = [
  {
    revision: 41,
    command: "c-41",
    summary: "set max_retries to 4 in server.toml",
    origin: "api",
    actor: "1",
    state: "activated",
    at: 1_792_317_600,
    running: true,
    restorable: false,
  },
  {
    revision: 40,
    command: "c-40",
    summary: "server.toml changed on the server",
    origin: "filesystem",
    state: "failed",
    problem: "max_retries must be at most 10",
    at: 1_792_314_000,
    running: false,
    restorable: false,
  },
]

test("readRevisions sends GET /api/revisions and gives the rows", async () => {
  const { calls, send } = stubFetch(() => json(ROWS))
  const result = await readRevisions({}, undefined, send)
  assert.equal(calls[0]?.url, "/api/revisions")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: ROWS, etag: undefined })
})

test("readRevisions asks for the page below a revision with before and limit", async () => {
  const { calls, send } = stubFetch(() => json([]))
  const result = await readRevisions({ before: 38, limit: 200 }, undefined, send)
  assert.equal(calls[0]?.url, "/api/revisions?before=38&limit=200")
  assert.deepEqual(result, { ok: true, data: [], etag: undefined })
  await readRevisions({ limit: 200 }, undefined, send)
  assert.equal(calls[1]?.url, "/api/revisions?limit=200")
})

test("readRevisions gives the problem of a 400 for a bad page", async () => {
  const body = {
    type: "/problems/bad-request",
    title: "The request cannot be read",
    detail: "limit: 0 is outside 1 to 1000",
  }
  const { send } = stubFetch(() => problem(400, body))
  const result = await readRevisions({ limit: 0 }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 400)
  assert.equal(result.problem.type, "/problems/bad-request")
  assert.equal(result.problem.detail, body.detail)
})

test("readRevisions gives the problem of a 500 when the kept configurations do not list", async () => {
  const body = { type: "/problems/storage", title: "The kept configurations could not be listed" }
  const { send } = stubFetch(() => problem(500, body))
  const result = await readRevisions({ limit: 200 }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 500)
  assert.equal(result.problem.type, "/problems/storage")
  assert.equal(result.problem.title, body.title)
})

test("readRevisions passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readRevisions({}, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readRevisions gives a network problem when fetch fails", async () => {
  const send = (async () => {
    throw new TypeError("Failed to fetch")
  }) as typeof fetch
  const result = await readRevisions({}, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

const APPLIED = { revision: 42, command: "c-42" }

test("rollBack sends POST to the path of the revision with If-Match, Idempotency-Key, the forgery token and no body", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(APPLIED))
  const result = await rollBack(38, GUARD, send)
  assert.equal(calls[0]?.url, "/api/revisions/38/rollback")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("if-match"), '"41"')
  assert.equal(headers.get("idempotency-key"), "key-1")
  assert.equal(headers.get("content-type"), null)
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: APPLIED, etag: undefined })
})

test("rollBack passes the signal of its guard to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void rollBack(38, { ...GUARD, signal: controller.signal }, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

const PROBLEMS = [
  [409, { type: "/problems/stale-revision", title: "Stale revision", current_revision: 44 }],
  [422, { type: "/problems/invalid-configuration", title: "Not a generation the server keeps" }],
  [503, { type: "/problems/still-writing", title: "Still writing" }],
] as const

for (const [status, body] of PROBLEMS) {
  test(`rollBack gives the problem of a ${status}`, async () => {
    const { send } = stubFetch(() => problem(status, body))
    const result = await rollBack(38, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, body.type)
    assert.equal(result.problem.title, body.title)
    if ("current_revision" in body) assert.equal(result.problem.current_revision, body.current_revision)
  })
}

const DIFFERENCE: Difference = {
  revision: 38,
  running: 43,
  tag: '"43.4f1c"',
  files: [
    {
      file: "server.toml",
      change: "replaced",
      settings: [{ setting: "max_retries", running: 4, restored: 2 }],
    },
    { file: "zones/home-arpa/records.zone", change: "replaced" },
  ],
  next: "zones/home-arpa/records.zone",
}

test("readDifference sends GET to the difference of the revision and gives the page", async () => {
  const { calls, send } = stubFetch(() => json(DIFFERENCE))
  const result = await readDifference(38, { limit: 200 }, undefined, send)
  assert.equal(calls[0]?.url, "/api/revisions/38/difference?limit=200")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: DIFFERENCE, etag: undefined })
})

test("readDifference asks for the files after a path, encoded", async () => {
  const { calls, send } = stubFetch(() => json({ ...DIFFERENCE, files: [] }))
  await readDifference(38, { limit: 200, after: "zones/home arpa/records.zone" }, undefined, send)
  assert.equal(calls[0]?.url, "/api/revisions/38/difference?limit=200&after=zones%2Fhome%20arpa%2Frecords.zone")
})

test("readDifference passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readDifference(38, {}, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

const DIFFERENCE_PROBLEMS = [
  [404, { type: "/problems/not-found", title: "Not found", detail: "revision 38 is not kept" }],
  [422, { type: "/problems/invalid-configuration", title: "Not valid", detail: "revision 38 failed" }],
  [503, { type: "/problems/busy-comparing", title: "Too many comparisons run at once" }],
] as const

for (const [status, body] of DIFFERENCE_PROBLEMS) {
  test(`readDifference gives the problem of a ${status}`, async () => {
    const { send } = stubFetch(() => problem(status, body))
    const result = await readDifference(38, {}, undefined, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, body.type)
  })
}

test("the first page asks for the newest page of 200", () => {
  assert.deepEqual(FIRST_PAGE, { limit: 200 })
  assert.equal(REVISIONS_PAGE, 200)
})

// The header of a settings form names who made the newest revisions. It reads the first page once,
// under a key of its own.
test("the newest revisions read the first page under their own key", async () => {
  const rows = [{ revision: 9, running: true }]
  const { calls, send } = stubFetch(() => json(rows))
  const query = newestRevisionsQuery(send)
  assert.deepEqual(query.queryKey, ["revisions", "newest"])
  assert.deepEqual(await makeQueryClient().query(query), rows)
  assert.deepEqual(
    calls.map((call) => call.url),
    ["/api/revisions?limit=200"],
  )
  const failing = stubFetch(() => problem(500, { type: "about:blank", title: "Down" }))
  await assert.rejects(makeQueryClient().query(newestRevisionsQuery(failing.send)), (error: { status: number }) => {
    return error.status === 500
  })
})
