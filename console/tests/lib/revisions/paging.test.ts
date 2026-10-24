import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import type { Revision } from "../../../lib/api/revisions.ts"
import { afterOlder, FIRST_PAGE, loaded, olderPage, REVISIONS_PAGE } from "../../../lib/revisions/paging.ts"

function revision(n: number): Revision {
  return {
    revision: n,
    command: `c-${n}`,
    summary: "set max_retries to 4 in server.toml",
    origin: "api",
    actor: "dana",
    state: "activated",
    at: 1_792_317_600,
    running: false,
    restorable: false,
  }
}

// Revisions from `newest` down to `oldest`, newest first, as the server
// gives them.
function rows(newest: number, oldest: number): Revision[] {
  const list: Revision[] = []
  for (let n = newest; n >= oldest; n--) list.push(revision(n))
  return list
}

function ok(data: Revision[]): Result<Revision[]> {
  return { ok: true, data, etag: undefined }
}

const PROBLEM = { type: "/problems/bad-request", title: "The request cannot be read", status: 400 }

test("the first page asks for the newest page of 200", () => {
  assert.deepEqual(FIRST_PAGE, { limit: 200 })
  assert.equal(REVISIONS_PAGE, 200)
})

test("olderPage asks for the rows below the smallest revision loaded", () => {
  assert.deepEqual(olderPage(rows(400, 201)), { before: 201, limit: 200 })
  // The smallest revision, wherever it is in the list.
  assert.deepEqual(olderPage([revision(30), revision(10), revision(20)]), { before: 10, limit: 200 })
  assert.equal(olderPage([]), null)
})

test("loaded offers older revisions under any first page that has rows, a short one too", () => {
  const first = rows(400, 201)
  assert.deepEqual(loaded(first, null), { revisions: first, more: true, oldest: false, problem: null })
  const short = rows(12, 1)
  assert.deepEqual(loaded(short, null), { revisions: short, more: true, oldest: false, problem: null })
  assert.equal(loaded([], null).more, false)
})

test("a short older page does not end the list, and an empty one does", () => {
  const first = rows(400, 201)
  const second = afterOlder(first, loaded(first, null), ok(rows(200, 1)))
  assert.deepEqual(
    second.revisions.map((row) => row.revision),
    rows(400, 1).map((row) => row.revision),
  )
  assert.equal(second.oldest, false)
  const short = afterOlder(first, loaded(first, null), ok(rows(200, 168)))
  assert.equal(short.oldest, false)
  assert.equal(loaded(first, short).more, true)
  const third = afterOlder(first, loaded(first, second), ok([]))
  assert.equal(third.revisions.length, 400)
  assert.equal(third.oldest, true)
  assert.deepEqual(loaded(first, third), { revisions: third.revisions, more: false, oldest: true, problem: null })
})

test("a row already loaded does not come twice", () => {
  const first = rows(400, 201)
  const next = afterOlder(first, loaded(first, null), ok([revision(201), ...rows(200, 2)]))
  assert.equal(next.revisions.filter((row) => row.revision === 201).length, 1)
  assert.equal(next.revisions.length, 399)
  assert.equal(next.oldest, false)
})

test("a page with no new row ends the list", () => {
  const first = rows(400, 201)
  const again = afterOlder(first, loaded(first, null), ok(rows(400, 201)))
  assert.equal(again.revisions.length, 200)
  assert.equal(again.oldest, true)
  assert.equal(loaded(first, again).more, false)
})

test("a server that marks no running row offers no older revisions", () => {
  // Rows as an older server of contract 2 sends them, with no `running`.
  const first = rows(400, 201).map((row) => {
    const copy: Partial<Revision> = { ...row }
    delete copy.running
    return copy as Revision
  })
  assert.deepEqual(loaded(first, null), { revisions: first, more: false, oldest: false, problem: null })
})

test("a failed older page keeps the rows loaded, with its problem, and the list does not end", () => {
  const first = rows(400, 201)
  const failed = afterOlder(first, loaded(first, null), { ok: false, problem: PROBLEM })
  assert.equal(failed.revisions.length, 200)
  assert.equal(failed.oldest, false)
  assert.deepEqual(loaded(first, failed), { revisions: failed.revisions, more: true, oldest: false, problem: PROBLEM })
  // The next page that comes clears the problem.
  const next = afterOlder(first, loaded(first, failed), ok(rows(200, 1)))
  assert.equal(next.problem, null)
})

test("a new read of the first page leaves the older pages", () => {
  const first = rows(400, 201)
  const older = afterOlder(first, loaded(first, null), ok([]))
  const again = rows(401, 202)
  assert.deepEqual(loaded(again, older), { revisions: again, more: true, oldest: false, problem: null })
})
