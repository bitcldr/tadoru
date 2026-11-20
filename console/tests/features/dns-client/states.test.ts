import assert from "node:assert/strict"
import { test } from "node:test"

import { consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import { placeOf, refusalOf, shownProblem } from "../../../features/dns-client/states.ts"

// A translate that gives the key, so a test sees which words the page took.
const t = (key: string) => `<${key}>`

const problem = (status: number, type: string, more: Partial<Problem> = {}): Problem => ({
  type,
  title: "Words of the server",
  status,
  ...more,
})

const BUSY = problem(429, "/problems/dns-client-busy", { detail: "Another query runs" })
const RATE = problem(429, "/problems/dns-client-rate", { detail: "Ask again in 42 seconds" })
const RATE_BARE = problem(429, "/problems/dns-client-rate")
const UNAVAILABLE = problem(503, "/problems/dns-client-unavailable", { detail: "The task failed" })
const UNAVAILABLE_BARE = problem(503, "/problems/dns-client-unavailable")
const GUARD = problem(429, "/problems/too-many-attempts", { detail: "Wait a minute" })
const NETWORK = consoleProblem(NETWORK_PROBLEM_TYPE, "fetch failed")
const BAD_REQUEST = problem(400, "/problems/unreadable-body", { detail: "The body is not JSON" })
const FIELD = problem(422, "/problems/unusable-query", { setting: "name", detail: "name: too long" })
const TARGET = problem(422, "/problems/target-refused", { setting: "server", detail: "127.0.0.2 is a loopback" })
const NO_FIELD = problem(422, "/problems/unreadable-body", { detail: "missing field `name`" })
const UNKNOWN_SETTING = problem(422, "/problems/unusable-query", { setting: "opcode", detail: "opcode: no" })

test("an answer, and each problem that names no field of the form, end in the result", () => {
  assert.deepEqual(placeOf(null), { at: "result" })
  for (const each of [BUSY, RATE, RATE_BARE, UNAVAILABLE, UNAVAILABLE_BARE, GUARD, NETWORK, BAD_REQUEST]) {
    assert.deepEqual(placeOf(each), { at: "result" }, `${each.status} ${each.type}`)
  }
})

test("a refusal that names a field of the form ends under that field", () => {
  assert.deepEqual(placeOf(FIELD), { at: "field", field: "name" })
  assert.deepEqual(placeOf(TARGET), { at: "field", field: "server" })
})

test("a 422 that names no field of the form ends under the form", () => {
  assert.deepEqual(placeOf(NO_FIELD), { at: "form" })
  assert.deepEqual(placeOf(UNKNOWN_SETTING), { at: "form" })
})

test("a refusal of a field gives that field the words of the server, and no other end does", () => {
  assert.deepEqual(refusalOf(FIELD), { name: "name: too long" })
  assert.deepEqual(refusalOf({ ...TARGET, detail: undefined }), { server: "Words of the server" })
  for (const each of [null, NO_FIELD, UNKNOWN_SETTING, BUSY, NETWORK]) assert.deepEqual(refusalOf(each), {})
})

test("another query shows the words of the page alone", () => {
  assert.deepEqual(shownProblem(BUSY, t), { ...BUSY, title: "<dnsClient.busy>", detail: undefined })
})

test("the limit of the minute keeps the words of the server and adds the note", () => {
  assert.deepEqual(shownProblem(RATE, t), {
    ...RATE,
    detail: "Ask again in 42 seconds. <dnsClient.rateNote>",
  })
  assert.deepEqual(shownProblem(RATE_BARE, t), { ...RATE_BARE, detail: "<dnsClient.rateNote>" })
})

test("a server that cannot ask shows the words of the page over the words of the server", () => {
  assert.deepEqual(shownProblem(UNAVAILABLE, t), {
    ...UNAVAILABLE,
    title: "<dnsClient.unavailable>",
    detail: "The task failed",
  })
  assert.deepEqual(shownProblem(UNAVAILABLE_BARE, t), {
    ...UNAVAILABLE_BARE,
    title: "<dnsClient.unavailable>",
    detail: "Words of the server",
  })
})

test("every other problem shows as it came", () => {
  for (const each of [GUARD, NETWORK, BAD_REQUEST, NO_FIELD, problem(503, "/problems/busy")]) {
    assert.equal(shownProblem(each, t), each, `${each.status} ${each.type}`)
  }
})

// C88-A-006: a refusal of a field that is locked as the reply lands, such as the payload size after
// a switch of EDNS to off while the query ran, cannot show under that field, which is disabled and
// shows no error. So it ends under the form, and the focus goes there (ADR-086).
const PAYLOAD = problem(422, "/problems/unusable-query", { setting: "payload_size", detail: "payload_size: too large" })
const TRANSPORT = problem(422, "/problems/target-refused", { setting: "transport", detail: "transport: no" })

test("a refusal of a field that is locked as it lands ends under the form", () => {
  assert.deepEqual(placeOf(PAYLOAD), { at: "field", field: "payloadSize" })
  assert.deepEqual(placeOf(PAYLOAD, new Set(["payloadSize", "dnssec"])), { at: "form" })
  assert.deepEqual(refusalOf(PAYLOAD, new Set(["payloadSize", "dnssec"])), {})
  assert.deepEqual(placeOf(TRANSPORT, new Set(["transport"])), { at: "form" })
  // A lock of another field changes nothing.
  assert.deepEqual(placeOf(PAYLOAD, new Set(["transport"])), { at: "field", field: "payloadSize" })
  assert.deepEqual(refusalOf(PAYLOAD, new Set(["transport"])), { payloadSize: "payload_size: too large" })
  // A problem that ends in the result stays there.
  assert.deepEqual(placeOf(BUSY, new Set(["payloadSize"])), { at: "result" })
})
