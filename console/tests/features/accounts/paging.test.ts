import assert from "node:assert/strict"
import { test } from "node:test"

import { FIRST_HISTORY_PAGE, HISTORY_PAGE, pagesHistory } from "../../../features/accounts/paging.ts"
import type { AccountChangeRow } from "../../../lib/api/accounts.ts"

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

test("pagesHistory is true only when the rows carry seq", () => {
  assert.equal(pagesHistory(changes(3, 1)), true)
  assert.equal(pagesHistory(withoutSeq(changes(3, 1))), false)
  assert.equal(pagesHistory([]), false)
})
