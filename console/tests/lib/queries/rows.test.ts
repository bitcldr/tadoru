import assert from "node:assert/strict"
import { test } from "node:test"

import type { Query } from "../../../lib/api/queries.ts"
import { deviceLabel, HIDDEN_KEY, rcodeName, resultOf, typeName } from "../../../lib/queries/rows.ts"

function row(parts: Partial<Query> = {}): Query {
  return {
    at: 1_760_000_000_000,
    kind: "query",
    name: "example.com",
    qtype: 1,
    rcode: 0,
    answers: 1,
    elapsed_us: 1200,
    source: "forwarded",
    policy: "applied",
    client: "192.168.1.20",
    client_name: "laptop",
    extended_errors: [],
    ...parts,
  }
}

test("each source gives its word and color", () => {
  const cases: [string, string, string | null][] = [
    ["blocked", "queries.result.blocked", "crimson"],
    ["stale", "queries.result.stale", "ochre"],
    ["cache", "queries.result.cached", "pine"],
    ["local", "queries.result.local", "pine"],
    ["synthesized", "queries.result.local", "pine"],
    ["forwarded", "queries.result.answered", "pine"],
    ["recursed", "queries.result.answered", "pine"],
  ]
  for (const [source, key, color] of cases) {
    assert.deepEqual(resultOf(row({ source })), { key, values: {}, color }, source)
  }
})

test("an update is an update, whatever its source and code", () => {
  assert.deepEqual(resultOf(row({ kind: "update", source: "local", qtype: 6, rcode: 5 })), {
    key: "queries.result.update",
    values: {},
    color: null,
  })
})

test("a SERVFAIL or a REFUSED is a failure that names its code", () => {
  assert.deepEqual(resultOf(row({ rcode: 2 })), {
    key: "queries.result.failed",
    values: { code: "SERVFAIL" },
    color: "crimson",
  })
  assert.deepEqual(resultOf(row({ source: "cache", rcode: 5 })), {
    key: "queries.result.failed",
    values: { code: "REFUSED" },
    color: "crimson",
  })
})

test("a blocked row is blocked before its code is read", () => {
  assert.equal(resultOf(row({ source: "blocked", rcode: 5 })).key, "queries.result.blocked")
})

test("a failure comes before a stale answer", () => {
  assert.equal(resultOf(row({ source: "stale", rcode: 2 })).key, "queries.result.failed")
})

test("an NXDOMAIN from upstream is an answer, not a failure", () => {
  assert.deepEqual(resultOf(row({ rcode: 3 })), { key: "queries.result.answered", values: {}, color: "pine" })
})

test("a source that the console does not know is an answer with no color", () => {
  assert.deepEqual(resultOf(row({ source: "prefetched" })), {
    key: "queries.result.answered",
    values: {},
    color: null,
  })
})

test("typeName gives the name of a known record type", () => {
  assert.equal(typeName(1), "A")
  assert.equal(typeName(28), "AAAA")
  assert.equal(typeName(15), "MX")
  assert.equal(typeName(65), "HTTPS")
  assert.equal(typeName(6), "SOA")
})

test("typeName gives TYPE and the number of an unknown record type", () => {
  assert.equal(typeName(65280), "TYPE65280")
})

test("rcodeName gives the name of a known response code", () => {
  assert.equal(rcodeName(0), "NOERROR")
  assert.equal(rcodeName(2), "SERVFAIL")
  assert.equal(rcodeName(3), "NXDOMAIN")
  assert.equal(rcodeName(5), "REFUSED")
})

test("rcodeName gives RCODE and the number of an unknown response code", () => {
  assert.equal(rcodeName(23), "RCODE23")
})

test("the device label is the name, with the address on hover", () => {
  assert.deepEqual(deviceLabel(row()), { kind: "device", text: "laptop", address: "192.168.1.20" })
})

test("a device with no name of its own shows its address", () => {
  const expected = { kind: "device", text: "192.168.1.20", address: null }
  assert.deepEqual(deviceLabel(row({ client_name: "default" })), expected)
  assert.deepEqual(deviceLabel(row({ client_name: undefined })), expected)
  assert.deepEqual(deviceLabel(row({ client_name: null })), expected)
})

test("a name without an address shows the name only", () => {
  assert.deepEqual(deviceLabel(row({ client: undefined })), { kind: "device", text: "laptop", address: null })
})

test("a device that a privacy setting cleared is hidden", () => {
  const cleared = row({ client: undefined, client_name: undefined, via: undefined })
  assert.deepEqual(deviceLabel(cleared), { kind: "hidden", key: HIDDEN_KEY, values: {} })
  assert.equal(HIDDEN_KEY, "queries.hidden")
})
