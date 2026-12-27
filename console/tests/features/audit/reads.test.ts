// The reads of the list of everything: what each request asks, how a page with no row goes on, and which
// refusals start the list again.
import assert from "node:assert/strict"
import { test } from "node:test"

import { type Cursor, lostCursor, MOST_ASKS, pageQuery, refused } from "../../../features/audit/reads.ts"
import { type AuditFilters, parseAudit } from "../../../lib/audit-filters.ts"
import { json } from "../../helpers.ts"
import { auditRow } from "./audit-row.ts"

const filters = (parts: Partial<AuditFilters> = {}): AuditFilters => ({ ...parseAudit({}), ...parts })

// Runs the read of one page against the answers, and gives the page with the query of each request.
async function read(asked: AuditFilters, cursor: Cursor | null, answers: readonly object[]) {
  const asks: Record<string, string>[] = []
  const send = ((input: Request) => {
    asks.push(Object.fromEntries(new URL(input.url).searchParams))
    return Promise.resolve(json(answers[Math.min(asks.length, answers.length) - 1]))
  }) as typeof fetch
  const query = pageQuery(asked, cursor, send)
  const page = await query.queryFn({ signal: new AbortController().signal } as Parameters<typeof query.queryFn>[0])
  return { page, asks }
}

test("the first page asks for its filters alone", async () => {
  const row = auditRow({})
  const { page, asks } = await read(filters(), null, [{ rows: [row], next: "c1" }])
  assert.deepEqual(asks, [{ limit: "100" }])
  assert.deepEqual(page, { rows: [row], older: { before: "c1", from: null } })
  const all = filters({ ledger: "acts", action: "cache-flush", who: "dana", object: "all", machines: true, size: 50 })
  assert.deepEqual((await read(all, null, [{ rows: [row] }])).asks, [
    { limit: "50", ledger: "acts", action: "cache-flush", actor: "dana", object: "all", machines: "true" },
  ])
})

test("an older page keeps the start of the range of the first one", async () => {
  const { page, asks } = await read(filters({ range: "24h" }), null, [{ rows: [auditRow({})], next: "c1" }])
  const from = Number(asks[0]?.from)
  assert.ok(Math.abs(Date.now() / 1000 - 86_400 - from) < 5, `from is ${from}`)
  assert.deepEqual(page.older, { before: "c1", from })
  const older = await read(filters({ range: "24h" }), { before: "c1", from: 1000 }, [{ rows: [auditRow({})] }])
  assert.deepEqual(older.asks, [{ limit: "100", before: "c1", from: "1000" }])
  assert.equal(older.page.older, null)
})

test("a page with no row goes on from its cursor to the next row", async () => {
  const row = auditRow({})
  const { page, asks } = await read(filters(), null, [
    { rows: [], next: "c1" },
    { rows: [], next: "c2" },
    { rows: [row] },
  ])
  assert.deepEqual(
    asks.map(({ before }) => before),
    [undefined, "c1", "c2"],
  )
  assert.deepEqual(page, { rows: [row], older: null })
})

test("a long walk with no row stops with its cursor, so the page never says that nothing is there", async () => {
  const { page, asks } = await read(filters(), null, [{ rows: [], next: "c" }])
  assert.equal(asks.length, MOST_ASKS)
  assert.deepEqual(page, { rows: [], older: { before: "c", from: null } })
})

test("a cursor that the server does not take starts the list again, and no other refusal does", () => {
  const refused = (type: string, status = 400) => ({ type, title: "Bad Request", status })
  assert.equal(lostCursor(refused("/problems/cursor-old")), true)
  assert.equal(lostCursor(refused("/problems/cursor-other")), true)
  assert.equal(lostCursor(refused("/problems/bad-cursor")), false)
  assert.equal(lostCursor(refused("/problems/cursor-old", 500)), false)
  assert.equal(lostCursor(null), false)
})

test("a refusal of the account is no failure of the server", () => {
  const answer = (status: number) => ({ type: "about:blank", title: "x", status })
  assert.deepEqual(
    [401, 403, 404, 500, 503].map((status) => refused(answer(status))),
    [true, true, false, false, false],
  )
  assert.equal(refused(null), false)
})
