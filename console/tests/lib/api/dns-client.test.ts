import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { askDnsServer, type DnsClientReply } from "../../../lib/api/dns-client.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

afterEach(() => {
  session.clear()
})

const OPERATOR = { id: "2", user: "ops", role: "operator" as const }

const REPLY: DnsClientReply = {
  server: { address: "192.0.2.53", port: 53, resolved: [] },
  outcome: "answered",
  attempts: [{ transport: "udp", outcome: "answered", elapsed_us: 1200 }],
}

test("askDnsServer sends POST /api/dns-client with the forgery token and the body as it is", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(REPLY))
  const query = { server: "tls://dns.example (192.0.2.53)", name: "example.com", type: "AAAA", edns: false }
  const result = await askDnsServer(query, undefined, send)
  assert.equal(calls[0]?.url, "/api/dns-client")
  assert.equal(calls[0]?.init.method, "POST")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.equal(headersOf(calls[0]).get("content-type"), "application/json")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), query)
  assert.deepEqual(result, { ok: true, data: REPLY, etag: undefined })
})

test("a refusal of askDnsServer comes back as a problem with its setting", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { send } = stubFetch(() =>
    problem(422, {
      type: "/problems/unusable-query",
      title: "That is not a query",
      detail: "name: no",
      setting: "name",
    }),
  )
  const result = await askDnsServer({ server: "192.0.2.53", name: "x" }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, "/problems/unusable-query")
  assert.equal(result.problem.setting, "name")
})

test("askDnsServer passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void askDnsServer({ server: "192.0.2.53", name: "example.com" }, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})
