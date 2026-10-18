import assert from "node:assert/strict"
import { test } from "node:test"

import { withQuery } from "../../../lib/api/query-string.ts"

test("withQuery adds each parameter in its order", () => {
  assert.equal(withQuery("/api/stats/hourly", { from: 0, to: 3600000 }), "/api/stats/hourly?from=0&to=3600000")
})

test("withQuery leaves out an undefined value", () => {
  assert.equal(withQuery("/api/queries", { from: 5, to: undefined, limit: 100 }), "/api/queries?from=5&limit=100")
})

test("withQuery with no value gives the path alone", () => {
  assert.equal(withQuery("/api/queries", {}), "/api/queries")
  assert.equal(withQuery("/api/queries", { client: undefined }), "/api/queries")
})

test("withQuery encodes an IPv6 address", () => {
  assert.equal(withQuery("/api/queries", { client: "fe80::1" }), "/api/queries?client=fe80%3A%3A1")
})

test("withQuery encodes a name and keeps a boolean", () => {
  assert.equal(
    withQuery("/api/cache", { name: "a b&c.example.", below: true }),
    "/api/cache?name=a%20b%26c.example.&below=true",
  )
})
