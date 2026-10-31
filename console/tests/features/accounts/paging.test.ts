import assert from "node:assert/strict"
import { test } from "node:test"

import {
  afterOlderChanges,
  FIRST_HISTORY_PAGE,
  HISTORY_PAGE,
  loadedChanges,
  olderChangesPage,
  pagesHistory,
} from "../../../features/accounts/paging.ts"
import type { AccountChangeRow } from "../../../lib/api/accounts.ts"
import type { Result } from "../../../lib/api/client.ts"

function change(seq: number): AccountChangeRow {
  return {
    seq,
    at: 1_789_137_416,
    actor: "b470dfe3a6d01b92",
    actor_name: "alice",
    action: "password",
    account: "7de6046c6554b95c",
    name: "bob",
  }
}

// Changes from `newest` down to `oldest`, newest first, as the server gives
// them.
function changes(newest: number, oldest: number): AccountChangeRow[] {
  const list: AccountChangeRow[] = []
  for (let seq = newest; seq >= oldest; seq--) list.push(change(seq))
  return list
}

function ok(data: AccountChangeRow[]): Result<AccountChangeRow[]> {
  return { ok: true, data, etag: undefined }
}

// Rows as an older server sends them, with no `seq`.
function withoutSeq(rows: AccountChangeRow[]): AccountChangeRow[] {
  return rows.map((row) => {
    const copy: Partial<AccountChangeRow> = { ...row }
    delete copy.seq
    return copy as AccountChangeRow
  })
}

test("the first page asks for the newest 200 changes", () => {
  assert.deepEqual(FIRST_HISTORY_PAGE, { limit: 200 })
  assert.equal(HISTORY_PAGE, 200)
})

test("olderChangesPage asks for the changes below the smallest seq loaded", () => {
  assert.deepEqual(olderChangesPage(changes(400, 201)), { before: 201, limit: 200 })
  assert.deepEqual(olderChangesPage([change(30), change(10), change(20)]), { before: 10, limit: 200 })
  assert.equal(olderChangesPage([]), null)
})

test("pagesHistory is true only when the rows carry seq", () => {
  assert.equal(pagesHistory(changes(3, 1)), true)
  assert.equal(pagesHistory(withoutSeq(changes(3, 1))), false)
  assert.equal(pagesHistory([]), false)
})

test("a server with no seq offers no older changes", () => {
  const first = withoutSeq(changes(200, 1))
  assert.deepEqual(loadedChanges(first, null), { rows: first, more: false, oldest: false, problem: null })
})

test("a change already loaded does not come twice, by its seq", () => {
  const first = changes(400, 201)
  const next = afterOlderChanges(first, loadedChanges(first, null), ok([change(201), ...changes(200, 2)]))
  assert.equal(next.rows.filter((row) => row.seq === 201).length, 1)
  assert.equal(next.rows.length, 399)
  assert.equal(next.oldest, false)
})
