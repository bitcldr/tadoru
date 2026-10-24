import assert from "node:assert/strict"
import { test } from "node:test"

import { readInfo } from "../../../lib/api/info.ts"
import { json, stubFetch } from "../../helpers.ts"

const INFO = { version: "0.1.0", contract: "2", build: "c1847881", node: "dns1", started_at: 1, uptime_seconds: 5 }

test("readInfo sends GET /api/info and gives the data of the answer", async () => {
  const { calls, send } = stubFetch(() => json(INFO))
  const result = await readInfo(undefined, send)
  assert.equal(calls[0]?.url, "/api/info")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: INFO, etag: undefined })
})

test("readInfo gives the problem of an older server with no route", async () => {
  const { send } = stubFetch(() => json({ type: "/problems/404", title: "Not found", status: 404 }, 404))
  const result = await readInfo(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 404)
})
