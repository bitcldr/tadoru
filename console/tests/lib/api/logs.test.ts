// GET /api/logs: the read sends each part that it gets, and nothing else.
import assert from "node:assert/strict"
import { test } from "node:test"

import { type LogAsk, readLogs } from "../../../lib/api/logs.ts"
import { json, stubFetch } from "../../helpers.ts"

const ANSWER = {
  lines: [{ seq: 7, at_ms: 1_760_000_000_000, level: "warn", target: "tadoru::lists", line: "a list did not load" }],
  older: "0123456789abcdef-6",
  newer: "0123456789abcdef-7",
  more_newer: false,
  reset: false,
  gap: 0,
  lost: 0,
  stopped: false,
  oldest_at_ms: 1_759_999_000_000,
}

test("a read with no part sends no parameter, and gives the page", async () => {
  const { calls, send } = stubFetch(() => json(ANSWER))
  const result = await readLogs({}, undefined, send)
  assert.equal(calls[0]?.url, "/api/logs")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: ANSWER, etag: undefined })
})

test("a level, a since, a before and a limit go as given", async () => {
  const { calls, send } = stubFetch(() => json(ANSWER))
  await readLogs({ level: "warn", since: 1_759_996_400, before: "0123456789abcdef-6", limit: 200 }, undefined, send)
  assert.equal(calls[0]?.url, "/api/logs?level=warn&since=1759996400&before=0123456789abcdef-6&limit=200")
})

test("an after and an until go as given, and a before stays out where it is not given", async () => {
  const { calls, send } = stubFetch(() => json(ANSWER))
  await readLogs({ after: "0123456789abcdef-7", until: 1_760_000_000, limit: 100 }, undefined, send)
  assert.equal(calls[0]?.url, "/api/logs?until=1760000000&after=0123456789abcdef-7&limit=100")
})

test("a text and a source go as given, encoded", async () => {
  const { calls, send } = stubFetch(() => json(ANSWER))
  await readLogs({ level: "warn", text: "not found & 50%", source: "tadoru::api" }, undefined, send)
  const url = new URL(calls[0]?.url ?? "", "http://localhost")
  assert.equal(url.searchParams.get("text"), "not found & 50%")
  assert.equal(url.searchParams.get("source"), "tadoru::api")
  assert.equal(url.searchParams.get("level"), "warn")
})

// The server refuses before with after (400), so the type of a read
// takes one of them at most. pnpm type-check fails if the type takes
// both.
test("a read takes before or after, and never both", () => {
  // @ts-expect-error A read with before and after does not type-check.
  const both: LogAsk = { before: "e-1", after: "e-2" }
  const older: LogAsk = { before: "e-1" }
  const newer: LogAsk = { after: "e-2" }
  assert.deepEqual([both, older, newer].length, 3)
})
