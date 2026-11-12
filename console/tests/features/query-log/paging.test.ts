// The read of each page of the query log, and what a refused cursor does to
// the walk (ADR-053). tests/lib/page-walk.test.ts holds the walk itself.
import assert from "node:assert/strict"
import { test } from "node:test"

import { afterProblem, pageRead } from "../../../features/query-log/paging.ts"
import { BAD_CURSOR_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import { NEWEST } from "../../../lib/page-walk.ts"
import type { LogFilters } from "../../../lib/polling/log-filters.ts"

const NOW = 1_760_000_000_000

const filters = (parts: Partial<LogFilters> = {}): LogFilters => ({
  range: "1h",
  device: null,
  sort: "time",
  order: "desc",
  size: 100,
  ...parts,
})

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

test("a refused cursor shows the newest page and restarts the log, and any other problem keeps the walk", () => {
  const walk = ["a", "b"]
  assert.deepEqual(afterProblem(walk, problem(BAD_CURSOR_PROBLEM_TYPE)), { walk: NEWEST, restart: true })
  assert.deepEqual(afterProblem(walk, problem("/problems/unavailable")), { walk, restart: false })
  assert.deepEqual(afterProblem(walk, null), { walk, restart: false })
  assert.deepEqual(afterProblem(NEWEST, problem(BAD_CURSOR_PROBLEM_TYPE)), { walk: NEWEST, restart: false })
})
