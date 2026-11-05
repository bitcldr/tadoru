import assert from "node:assert/strict"
import { test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import { isSearchBusy, searchFailure, searchQuery } from "../../../features/search-lists/reads.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import type { SearchAnswer } from "../../../lib/api/search.ts"
import { json, problem } from "../../helpers.ts"

const ANSWER: SearchAnswer = {
  name: "ads.example.com",
  qtype: 1,
  client: "default",
  group: "default",
  bypass: "not-tested",
  policy: "applied",
  decision: "unlisted",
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

// An address and a device by its name can hold the same text, so the key says which one it holds.
test("the key of a search holds the name, the kind of device and the device, and the type", () => {
  assert.deepEqual(searchQuery({ name: "ads.example.com", device: "192.168.1.20", type: "AAAA" }).queryKey, [
    "blocking",
    "search",
    "ads.example.com",
    "address",
    "192.168.1.20",
    "AAAA",
  ])
  assert.deepEqual(searchQuery({ name: "ads.example.com", client: "kids-tablet" }).queryKey, [
    "blocking",
    "search",
    "ads.example.com",
    "name",
    "kids-tablet",
    null,
  ])
})

const searchBusy = () => problem(429, { type: "/problems/search-busy", title: "Another search is running" })
// The 429 of the guard of the credentials, which another search does not cause.
const guardBusy = () => problem(429, { type: "/problems/too-many-in-flight", title: "Too many attempts at once" })
const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

function watch(send: typeof fetch) {
  const client = makeQueryClient()
  const observer = new QueryObserver(client, searchQuery({ name: "ads.example.com", client: "default" }, send))
  const stop = observer.subscribe(() => undefined)
  return { observer, stop }
}

// The server runs one search at a time, and asks for one second in Retry-After.
test("the first search-busy searches once more after one second", async () => {
  const { urls, send } = server(searchBusy)
  const { observer, stop } = watch(send)
  await pause(1200)
  assert.equal(urls.length, 2)
  assert.deepEqual(observer.getCurrentResult().data, ANSWER)
  stop()
})

test("a second search-busy gives the problem", async () => {
  const { urls, send } = server(searchBusy, searchBusy)
  const { observer, stop } = watch(send)
  await pause(1200)
  assert.equal(urls.length, 2)
  assert.equal(observer.getCurrentResult().error?.type, "/problems/search-busy")
  stop()
})

test("a 429 of the guard gives the problem at once, with no second search", async () => {
  const { urls, send } = server(guardBusy)
  const { observer, stop } = watch(send)
  await pause(1200)
  assert.equal(urls.length, 1)
  assert.equal(observer.getCurrentResult().error?.type, "/problems/too-many-in-flight")
  stop()
})

test("isSearchBusy is true for the 429 of another search only", () => {
  assert.equal(isSearchBusy({ type: "/problems/search-busy", title: "", status: 429 }), true)
  assert.equal(isSearchBusy({ type: "/problems/too-many-in-flight", title: "", status: 429 }), false)
  assert.equal(isSearchBusy({ type: "/problems/search-busy", title: "", status: 503 }), false)
  assert.equal(isSearchBusy({ type: "/problems/search-unavailable", title: "", status: 503 }), false)
})

test("searchFailure names each refusal of the search by its status and its type", () => {
  const failure = (status: number, type: string) => searchFailure({ type, title: "", status })
  assert.equal(failure(400, "/problems/bad-request"), "refused")
  assert.equal(failure(404, "/problems/no-client"), "no-client")
  assert.equal(failure(429, "/problems/search-busy"), "busy")
  assert.equal(failure(503, "/problems/search-unavailable"), "unavailable")
  // The 429 of the guard, a 400 of the proxy header, and a problem of the console show as they come.
  assert.equal(failure(429, "/problems/too-many-in-flight"), "other")
  assert.equal(failure(400, "/problems/proxy-header"), "other")
  assert.equal(failure(0, "console/network"), "other")
})
