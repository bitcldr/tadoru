// The read of each page of the query log, and what a refused cursor does to
// the walk (ADR-053). tests/lib/page-walk.test.ts holds the walk itself.
import assert from "node:assert/strict"
import { test } from "node:test"

import { afterProblem, pageRead } from "../../../features/query-log/paging.ts"
import { BAD_CURSOR_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { QueryFilter } from "../../../lib/api/queries.ts"
import { QUERY_TYPES, typeName, typeNumber } from "../../../lib/query-rows.ts"
import { NEWEST } from "../../../lib/page-walk.ts"
import { type LogFilters, type LogResult, parseFilters } from "../../../lib/polling/log-filters.ts"

const NOW = 1_760_000_000_000

const filters = (parts: Partial<LogFilters> = {}): LogFilters => ({ ...parseFilters({}), ...parts })

const problem = (type: string): Problem => ({ type, title: "Refused", status: 400 })

test("the newest page sends no to and no cursor, and asks for a page of its size", () => {
  const read = pageRead(filters({ device: "192.168.1.20", size: 50 }), null, NOW)
  assert.deepEqual(read, { from: NOW - 3_600_000, device: "192.168.1.20", limit: 50 })
  assert.equal("to" in read, false)
  assert.equal("before" in read, false)
})

test("each range starts at its length before now, and everything sends no from", () => {
  assert.equal(pageRead(filters({ range: "24h" }), null, NOW).from, NOW - 86_400_000)
  assert.equal(pageRead(filters({ range: "7d" }), null, NOW).from, NOW - 604_800_000)
  assert.deepEqual(pageRead(filters({ range: "all", size: 250 }), null, NOW), { limit: 250 })
})

test("an older page sends its before with the filters of the walk", () => {
  const read = pageRead(filters({ device: "fd00::1", size: 250 }), "v1.9.8.7", NOW)
  assert.deepEqual(read, { from: NOW - 3_600_000, device: "fd00::1", limit: 250, before: "v1.9.8.7" })
})

test("a sort sends its sort and order on each page, and newest first sends neither", () => {
  const slowest = filters({ range: "all", sort: "duration", order: "desc" })
  assert.deepEqual(pageRead(slowest, null, NOW), { limit: 100, sort: "duration", order: "desc" })
  assert.deepEqual(pageRead(slowest, "v1.2", NOW), { limit: 100, sort: "duration", order: "desc", before: "v1.2" })
  const oldest = filters({ range: "all", sort: "time", order: "asc" })
  assert.deepEqual(pageRead(oldest, null, NOW), { limit: 100, sort: "time", order: "asc" })
})

test("the name goes with each page, and the subtree adds the names under it", () => {
  assert.deepEqual(pageRead(filters({ range: "all", name: "example.com" }), null, NOW), {
    name: "example.com",
    limit: 100,
  })
  const under = filters({ range: "all", name: "example.com", subtree: true })
  assert.deepEqual(pageRead(under, "v1.3", NOW), { name: "example.com", subtree: true, limit: 100, before: "v1.3" })
})

// Every name is under the root, and the server refuses the root with
// subtree: the read leaves the name out.
test("the root with the subtree sends no name, and the root alone sends it", () => {
  assert.deepEqual(pageRead(filters({ range: "all", name: ".", subtree: true }), null, NOW), { limit: 100 })
  assert.deepEqual(pageRead(filters({ range: "all", name: "." }), null, NOW), { name: ".", limit: 100 })
})

// The server does not know each name of the table, such as SPF, but it
// reads every number.
test("the type goes as one type of the list, by its number", () => {
  assert.deepEqual(pageRead(filters({ range: "all", type: "HTTPS" }), null, NOW), { types: ["65"], limit: 100 })
  assert.deepEqual(pageRead(filters({ range: "all", type: "SPF" }), null, NOW), { types: ["99"], limit: 100 })
})

test("each type of the choice has its number, and the number gives back its name", () => {
  for (const type of QUERY_TYPES) {
    const number = typeNumber(type)
    assert.ok(number !== null, type)
    assert.equal(typeName(number), type)
    assert.deepEqual(pageRead(filters({ range: "all", type }), null, NOW).types, [`${number}`], type)
  }
  assert.equal(typeNumber("OPT"), 41)
  assert.equal(typeNumber("TYPE65"), null)
})

// The words of resultOf in lib/query-rows.ts: a failed answer is not
// blocked, with a code other than NOERROR and NXDOMAIN.
test("each result word asks for the sources and the failure of its rows", () => {
  const asks = (word: LogResult, read: QueryFilter) =>
    assert.deepEqual(pageRead(filters({ range: "all", result: word }), null, NOW), { ...read, limit: 100 }, word)
  asks("answered", { sources: ["forwarded", "recursed"], failure: false })
  asks("cached", { sources: ["cache"], failure: false })
  asks("local", { sources: ["local", "synthesized"], failure: false })
  asks("blocked", { sources: ["blocked"] })
  asks("failed", { failure: true })
  asks("stale", { sources: ["stale"], failure: false })
})

test("the filters go together with the device, the sort and the cursor", () => {
  const read = pageRead(
    filters({ device: "10.0.0.7", name: "a.example", type: "A", result: "cached", sort: "duration" }),
    "v1.5",
    NOW,
  )
  assert.deepEqual(read, {
    from: NOW - 3_600_000,
    device: "10.0.0.7",
    name: "a.example",
    types: ["1"],
    sources: ["cache"],
    failure: false,
    limit: 100,
    sort: "duration",
    order: "desc",
    before: "v1.5",
  })
})

test("the code, the policy and the group go as one value each", () => {
  assert.deepEqual(
    pageRead(filters({ range: "all", code: "NXDOMAIN", policy: "bypassed", group: "kids" }), null, NOW),
    {
      codes: ["NXDOMAIN"],
      policies: ["bypassed"],
      group: "kids",
      limit: 100,
    },
  )
})

test("a refused cursor shows the newest page and restarts the log, and any other problem keeps the walk", () => {
  const walk = ["a", "b"]
  assert.deepEqual(afterProblem(walk, problem(BAD_CURSOR_PROBLEM_TYPE)), { walk: NEWEST, restart: true })
  assert.deepEqual(afterProblem(walk, problem("/problems/unavailable")), { walk, restart: false })
  assert.deepEqual(afterProblem(walk, null), { walk, restart: false })
  assert.deepEqual(afterProblem(NEWEST, problem(BAD_CURSOR_PROBLEM_TYPE)), { walk: NEWEST, restart: false })
})
