import assert from "node:assert/strict"
import { test } from "node:test"

import { readBlocklists } from "../../../lib/api/blocklists.ts"
import { heldFetch, json, stubFetch } from "../../helpers.ts"

test("readBlocklists sends GET /api/blocking/sources and gives the sources", async () => {
  const sources = [{ id: "hagezi-pro", serving: { rules: 120000 } }]
  const { calls, send } = stubFetch(() => json(sources))
  const result = await readBlocklists(undefined, send)
  assert.equal(calls[0]?.url, "/api/blocking/sources")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: sources, etag: undefined })
})

test("readBlocklists passes its signal to fetch", async () => {
  const { calls, send } = heldFetch()
  const controller = new AbortController()
  void readBlocklists(controller.signal, send)
  await Promise.resolve()
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("readBlocklists gives the problem of a 503", async () => {
  const { send } = stubFetch(() => json({ type: "/problems/503", title: "No lists", status: 503 }, 503))
  const result = await readBlocklists(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
})
