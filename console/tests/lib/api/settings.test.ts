import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import {
  changeBlocking,
  changeNodeSettings,
  changeServerSettings,
  checkBlocking,
  checkNodeSettings,
  checkServerSettings,
  readBlocking,
  readNodeSettings,
  readServerSettings,
  settingsQuery,
} from "../../../lib/api/settings.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const OPERATOR = { id: "1", user: "ada", role: "operator" as const }
const GUARD = { ifMatch: '"41"', idempotencyKey: "key-1" }

afterEach(() => {
  session.clear()
})

const READS = [
  ["readServerSettings", readServerSettings, "/api/server", { cache_bytes: 1048576, zones: { retry: 900 } }],
  ["readNodeSettings", readNodeSettings, "/api/node", { log_level: "info", exclude_ports: [53, "8000-8100"] }],
  [
    "readBlocking",
    readBlocking,
    "/api/blocking",
    { mode: "zero", source: [{ id: "ours", url: "https://a.example/l" }] },
  ],
] as const

for (const [name, read, path, settings] of READS) {
  test(`${name} sends GET ${path} with Accept: application/json and gives the settings and the tag`, async () => {
    const { calls, send } = stubFetch(() => json(settings, 200, { etag: '"41"' }))
    const result = await read(undefined, send)
    assert.equal(calls[0]?.url, path)
    assert.equal(calls[0]?.init.method, "GET")
    assert.equal(headersOf(calls[0]).get("accept"), "application/json")
    assert.deepEqual(result, { ok: true, data: { settings, etag: '"41"' }, etag: '"41"' })
  })

  test(`${name} passes its signal to fetch`, async () => {
    const { nextCall, send } = heldFetch()
    const controller = new AbortController()
    void read(controller.signal, send)
    assert.ok(followsSignal(await nextCall(), controller))
  })

  test(`${name} gives the problem of a 403`, async () => {
    const { send } = stubFetch(() => problem(403, { type: "/problems/forbidden", title: "No credential" }))
    const result = await read(undefined, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, 403)
    assert.equal(result.problem.type, "/problems/forbidden")
  })

  test(`${name} gives a network problem when fetch fails`, async () => {
    const send = (async () => {
      throw new TypeError("Failed to fetch")
    }) as typeof fetch
    const result = await read(undefined, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
  })
}

const APPLIED = { revision: 42, command: "c-1" }

const CHANGES = [
  ["changeServerSettings", changeServerSettings, "/api/server", { max_retries: 4, "zones.retry": 900 }],
  ["changeNodeSettings", changeNodeSettings, "/api/node", { log_level: "debug", exclude_ports: [53, "8000-8100"] }],
  ["changeBlocking", changeBlocking, "/api/blocking", { mode: "nxdomain", block_v4: null }],
] as const

for (const [name, change, path, body] of CHANGES) {
  test(`${name} sends PATCH ${path} with the forgery token, If-Match, Idempotency-Key and the body`, async () => {
    session.set({ identity: OPERATOR, csrf: "token-1" })
    const { calls, send } = stubFetch(() => json(APPLIED))
    const result = await change(body, GUARD, send)
    assert.equal(calls[0]?.url, path)
    assert.equal(calls[0]?.init.method, "PATCH")
    const headers = headersOf(calls[0])
    assert.equal(headers.get("x-csrf-token"), "token-1")
    assert.equal(headers.get("if-match"), '"41"')
    assert.equal(headers.get("idempotency-key"), "key-1")
    assert.equal(headers.get("content-type"), "application/json")
    assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), body)
    assert.deepEqual(result, { ok: true, data: APPLIED, etag: undefined })
  })

  test(`${name} gives Applied with still_stored`, async () => {
    const applied = {
      revision: 43,
      command: "c-2",
      still_stored: [{ column: "client", rows: 120, clear_with: "DELETE /api/queries" }],
    }
    const { send } = stubFetch(() => json(applied))
    const result = await change(body, GUARD, send)
    assert.deepEqual(result, { ok: true, data: applied, etag: undefined })
  })

  test(`${name} passes the signal of its guard to fetch`, async () => {
    const { calls, send } = heldFetch()
    const controller = new AbortController()
    void change(body, { ...GUARD, signal: controller.signal }, send)
    await Promise.resolve()
    assert.equal(calls[0]?.init.signal, controller.signal)
  })

  test(`${name} keeps current_revision of a 409`, async () => {
    const { send } = stubFetch(() =>
      problem(409, { type: "/problems/stale-revision", title: "Stale revision", current_revision: 44 }),
    )
    const result = await change(body, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, 409)
    assert.equal(result.problem.type, "/problems/stale-revision")
    assert.equal(result.problem.current_revision, 44)
  })

  test(`${name} keeps setting and file of a 422`, async () => {
    const { send } = stubFetch(() =>
      problem(422, {
        type: "/problems/invalid-configuration",
        title: "Invalid configuration",
        setting: "forwarders[2]",
        file: "server.toml",
      }),
    )
    const result = await change(body, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, 422)
    assert.equal(result.problem.setting, "forwarders[2]")
    assert.equal(result.problem.file, "server.toml")
  })

  test(`${name} keeps the type of a 503`, async () => {
    const { send } = stubFetch(() => problem(503, { type: "/problems/still-writing", title: "Still writing" }))
    const result = await change(body, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, 503)
    assert.equal(result.problem.type, "/problems/still-writing")
  })

  for (const [status, type] of [
    [400, "/problems/bad-request"],
    [403, "/problems/forbidden"],
    [415, "/problems/wrong-content-type"],
  ] as const) {
    test(`${name} gives the problem of a ${status}`, async () => {
      const { send } = stubFetch(() => problem(status, { type, title: "Refused" }))
      const result = await change(body, GUARD, send)
      assert.ok(!result.ok)
      assert.equal(result.problem.status, status)
      assert.equal(result.problem.type, type)
    })
  }

  test(`${name} gives a network problem when fetch fails`, async () => {
    const send = (async () => {
      throw new TypeError("Failed to fetch")
    }) as typeof fetch
    const result = await change(body, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
  })
}

const CHECKED = { revision: 41, unchanged: false, waits_for_restart: ["udp_workers"], results_owed: false }

const CHECKS = [
  ["checkServerSettings", checkServerSettings, "/api/server/check", { max_retries: 4, "zones.retry": 900 }],
  ["checkNodeSettings", checkNodeSettings, "/api/node/check", { udp_workers: 4 }],
  ["checkBlocking", checkBlocking, "/api/blocking/check", { refresh_hours: 12 }],
] as const

for (const [name, check, path, body] of CHECKS) {
  test(`${name} sends POST ${path} with the forgery token, If-Match, Idempotency-Key and the body`, async () => {
    session.set({ identity: OPERATOR, csrf: "token-1" })
    const { calls, send } = stubFetch(() => json(CHECKED))
    const result = await check(body, GUARD, send)
    assert.equal(calls[0]?.url, path)
    assert.equal(calls[0]?.init.method, "POST")
    const headers = headersOf(calls[0])
    assert.equal(headers.get("x-csrf-token"), "token-1")
    assert.equal(headers.get("if-match"), '"41"')
    assert.equal(headers.get("idempotency-key"), "key-1")
    assert.equal(headers.get("content-type"), "application/json")
    assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), body)
    assert.deepEqual(result, { ok: true, data: CHECKED, etag: undefined })
  })

  test(`${name} passes the signal of its guard to fetch`, async () => {
    const { calls, send } = heldFetch()
    const controller = new AbortController()
    void check(body, { ...GUARD, signal: controller.signal }, send)
    await Promise.resolve()
    assert.equal(calls[0]?.init.signal, controller.signal)
  })

  test(`${name} keeps setting, file and results_owed of a 422`, async () => {
    const { send } = stubFetch(() =>
      problem(422, {
        type: "/problems/invalid-configuration",
        title: "Invalid configuration",
        setting: "max_retries",
        file: "server.toml",
        results_owed: true,
      }),
    )
    const result = await check(body, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.setting, "max_retries")
    assert.equal(result.problem.file, "server.toml")
    assert.equal(result.problem.results_owed, true)
  })

  test(`${name} keeps the type of a 503 still-checking`, async () => {
    const { send } = stubFetch(() => problem(503, { type: "/problems/still-checking", title: "Still checking" }))
    const result = await check(body, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, 503)
    assert.equal(result.problem.type, "/problems/still-checking")
  })
}

for (const file of ["server", "node", "blocking"] as const) {
  test(`the query of ${file}.toml reads under its key, and keeps the tag with the settings`, async () => {
    const settings = { max_retries: 2 }
    const { send } = stubFetch(() => json(settings, 200, { etag: '"41"' }))
    const query = settingsQuery(file, send)
    assert.deepEqual(query.queryKey, ["settings", file])
    assert.deepEqual(await makeQueryClient().query(query), { settings, etag: '"41"' })
  })
}

test("a failed read of a settings file throws its problem", async () => {
  const { send } = stubFetch(() => problem(503, { type: "/problems/not-ready", title: "Not ready" }))
  await assert.rejects(makeQueryClient().query(settingsQuery("node", send)), (error: { status: number }) => {
    return error.status === 503
  })
})

// 07-server-state.md, "A page opened again, and drafts": the form of a page opened again starts
// from a read of this visit, so it shows its loading state until that read lands.
test("a settings page opened again finds no answer of its last visit", async () => {
  const client = makeQueryClient()
  let revision = 41
  const { send } = stubFetch(() => json({ max_retries: 2 }, 200, { etag: `"${revision++}"` }))
  const first = new QueryObserver(client, settingsQuery("server", send))
  const leave = first.subscribe(() => undefined)
  await client.getQueryCache().find({ queryKey: ["settings", "server"] })?.promise
  assert.equal(first.getCurrentResult().data?.etag, '"41"')
  leave()
  await new Promise((resolve) => setTimeout(resolve, 5))

  const again = new QueryObserver(client, settingsQuery("server", send))
  assert.equal(again.getCurrentResult().data, undefined)
  assert.equal(again.getCurrentResult().status, "pending")
  const stop = again.subscribe(() => undefined)
  await client.getQueryCache().find({ queryKey: ["settings", "server"] })?.promise
  assert.equal(again.getCurrentResult().data?.etag, '"42"')
  stop()
})
