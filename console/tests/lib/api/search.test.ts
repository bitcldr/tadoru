import assert from "node:assert/strict"
import { test } from "node:test"

import { type SearchAnswer, searchLists } from "../../../lib/api/search.ts"
import { followsSignal, heldFetch, json, problem } from "../../helpers.ts"

const ANSWER: SearchAnswer = {
  name: "ads.example.com",
  qtype: 1,
  client: "kids-tablet",
  group: "kids",
  bypass: "not-listed",
  policy: "applied",
  decision: "blocked",
  by: { action: "block", origin: "source", list: "hagezi-pro", rule: "ads.example.com" },
  matches: [],
}

// A server that answers each call with the next answer of its list, and keeps the path and the
// query of each call.
function server(...answers: (() => Response)[]) {
  const urls: string[] = []
  const send = async (input: RequestInfo | URL) => {
    const request = input as Request
    const url = new URL(request.url)
    urls.push(`${request.method} ${url.pathname}${url.search}`)
    return (answers.shift() ?? (() => json(ANSWER)))()
  }
  return { urls, send: send as typeof fetch }
}

test("a search by address sends client and no client_name, and gives the answer", async () => {
  const { urls, send } = server()
  const result = await searchLists({ name: "ads.example.com", device: "192.168.1.20", type: "AAAA" }, undefined, send)
  assert.deepEqual(urls, ["GET /api/blocking/search?name=ads.example.com&client=192.168.1.20&qtype=AAAA"])
  assert.deepEqual(result, { ok: true, data: ANSWER, etag: undefined })
})

test("a search by name sends client_name and no client", async () => {
  const { urls, send } = server()
  await searchLists({ name: "ads.example.com", client: "kids-tablet", type: "HTTPS" }, undefined, send)
  await searchLists({ name: "ads.example.com", client: "default" }, undefined, send)
  assert.deepEqual(urls, [
    "GET /api/blocking/search?name=ads.example.com&client_name=kids-tablet&qtype=HTTPS",
    "GET /api/blocking/search?name=ads.example.com&client_name=default",
  ])
})

test("a search with no type sends no qtype", async () => {
  const { urls, send } = server()
  await searchLists({ name: "ads.example.com", device: "::1" }, undefined, send)
  assert.deepEqual(urls, ["GET /api/blocking/search?name=ads.example.com&client=%3A%3A1"])
})

test("searchLists passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void searchLists({ name: "ads.example.com", client: "default" }, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("a refusal of the search gives its problem", async () => {
  const { send } = server(() => problem(404, { type: "/problems/no-client", title: "No such client" }))
  const result = await searchLists({ name: "ads.example.com", client: "gone" }, undefined, send)
  assert.equal(result.ok, false)
  assert.equal(result.ok ? null : result.problem.status, 404)
})
