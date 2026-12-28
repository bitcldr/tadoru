import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import {
  addZone,
  changeRecords,
  checkConvert,
  convertZone,
  changeZone,
  exportZone,
  freezeZone,
  importRecords,
  importZone,
  readRecords,
  readZone,
  readZones,
  refreshZone,
  releasePlan,
  removeZone,
  replaceRecords,
  thawZone,
  type ConvertZone,
  type ZoneRow,
  zonesQuery,
} from "../../../lib/api/zones.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stalledFetch, stubFetch } from "../../helpers.ts"

const OPERATOR = { id: "1", user: "ada", role: "operator" as const }
const TAG = '"7.0123456789abcdef0123456789abcdef"'
const GUARD = { ifMatch: TAG, idempotencyKey: "key-1" }
const KEY_GUARD = { idempotencyKey: "key-1" }
const APPLIED = { revision: 8, command: "c-8" }

afterEach(() => {
  session.clear()
})

const ROWS: ZoneRow[] = [
  {
    enabled: true,
    signed: false,
    id: "home-arpa",
    kind: "primary",
    name: "home.arpa.",
    records: 14,
    records_off: 1,
    serial: 2026102103,
    state: "dynamic",
  },
]

test("readZones sends GET /api/zones and gives the rows, with no ETag", async () => {
  const { calls, send } = stubFetch(() => json(ROWS))
  const result = await readZones(undefined, send)
  assert.equal(calls[0]?.url, "/api/zones")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: ROWS, etag: undefined })
})

test("readZone gives the tag of the zone as it came", async () => {
  const { send } = stubFetch(() => json(ROWS[0], 200, { etag: TAG }))
  const result = await readZone("home-arpa", undefined, send)
  assert.deepEqual(result, { ok: true, data: ROWS[0], etag: TAG })
})

test("readZone encodes the id in the path", async () => {
  const { calls, send } = stubFetch(() => json(ROWS[0]))
  await readZone("a b/c", undefined, send)
  assert.equal(calls[0]?.url, "/api/zones/a%20b%2Fc")
  assert.equal(calls[0]?.init.method, "GET")
})

test("addZone sends POST /api/zones with the body, the key and the forgery token, and no If-Match", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(APPLIED))
  const zone = { id: "home-arpa", name: "home.arpa", name_server: "ns.home.arpa", addresses: ["192.168.1.2"] }
  const result = await addZone(zone, KEY_GUARD, send)
  assert.equal(calls[0]?.url, "/api/zones")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("if-match"), null)
  assert.equal(headers.get("idempotency-key"), "key-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), zone)
  assert.deepEqual(result, { ok: true, data: APPLIED, etag: undefined })
})

test("removeZone sends DELETE to the path of the zone with the tag in If-Match and no body", async () => {
  const { calls, send } = stubFetch(() => json(APPLIED))
  await removeZone("home-arpa", GUARD, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa")
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(headersOf(calls[0]).get("if-match"), TAG)
  assert.equal(headersOf(calls[0]).get("idempotency-key"), "key-1")
  assert.equal(calls[0]?.init.body, undefined)
})

test("removeZone has no call shape without If-Match", () => {
  const { send } = stubFetch(() => json(APPLIED))
  // A KeyGuard has no ifMatch, so the type refuses it. The call never runs.
  const call = () =>
    // @ts-expect-error: removeZone takes a Guard, with ifMatch.
    removeZone("home-arpa", KEY_GUARD, send)
  assert.equal(typeof call, "function")
})

test("changeZone sends PATCH with enabled", async () => {
  const { calls, send } = stubFetch(() => json(APPLIED))
  await changeZone("home-arpa", { enabled: false }, GUARD, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa")
  assert.equal(calls[0]?.init.method, "PATCH")
  assert.equal(headersOf(calls[0]).get("if-match"), TAG)
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { enabled: false })
})

test("changeZone sends the member keys of a catalog zone with the tag, the key and the forgery token", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(APPLIED))
  await changeZone("example-com", { catalog: "catalog", catalog_groups: ["operator-x"] }, GUARD, send)
  assert.equal(calls[0]?.url, "/api/zones/example-com")
  assert.equal(calls[0]?.init.method, "PATCH")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("if-match"), TAG)
  assert.equal(headers.get("idempotency-key"), "key-1")
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { catalog: "catalog", catalog_groups: ["operator-x"] })
  // A removal sends each member key as null.
  const body = { catalog: null, catalog_groups: null, catalog_leaving: null, catalog_epoch: null }
  await changeZone("example-com", body, GUARD, send)
  assert.deepEqual(JSON.parse(String(calls[1]?.init.body)), body)
})

test("readRecords asks for the first page with no cursor", async () => {
  const page = { records: [], version: "v1", zone: "home-arpa" }
  const { calls, send } = stubFetch(() => json(page))
  const result = await readRecords("home-arpa", {}, undefined, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa/records")
  assert.deepEqual(result, { ok: true, data: page, etag: undefined })
})

test("readRecords sends from and version for a page after the first", async () => {
  const { calls, send } = stubFetch(() => json({ records: [], version: "v1", zone: "home-arpa" }))
  await readRecords("home-arpa", { from: 1000, version: "v1" }, undefined, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa/records?from=1000&version=v1")
})

test("exportZone asks for text/dns and gives the text", async () => {
  const text = "home.arpa. 3600 IN SOA ns.home.arpa. hostmaster.home.arpa. 1 3600 900 1209600 300\n"
  const { calls, send } = stubFetch(() => new Response(text, { headers: { "content-type": "text/dns" } }))
  const result = await exportZone("home-arpa", undefined, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa/export")
  assert.equal(headersOf(calls[0]).get("accept"), "text/dns")
  assert.deepEqual(result, { ok: true, data: text, etag: undefined })
})

test("exportZone gives the text of an answer with no Content-Type, as it came", async () => {
  const text = '; a comment\n{"not": "json"}\n'
  const { send } = stubFetch(() => new Response(new TextEncoder().encode(text)))
  const result = await exportZone("home-arpa", undefined, send)
  assert.deepEqual(result, { ok: true, data: text, etag: undefined })
})

test("readZones sends no forgery token, and asks for JSON", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(ROWS))
  await readZones(undefined, send)
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), null)
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
})

test("the reads and the changes pass their signal to fetch", async () => {
  const sends = [
    (signal: AbortSignal, send: typeof fetch) => readZones(signal, send),
    (signal: AbortSignal, send: typeof fetch) => readZone("home-arpa", signal, send),
    (signal: AbortSignal, send: typeof fetch) => readRecords("home-arpa", {}, signal, send),
    (signal: AbortSignal, send: typeof fetch) => exportZone("home-arpa", signal, send),
    (signal: AbortSignal, send: typeof fetch) => removeZone("home-arpa", { ...GUARD, signal }, send),
    (signal: AbortSignal, send: typeof fetch) =>
      importZone("a", { name: "a.test" }, "x", { ...KEY_GUARD, signal }, send),
    (signal: AbortSignal, send: typeof fetch) => thawZone("home-arpa", false, { ...KEY_GUARD, signal }, send),
  ]
  for (const start of sends) {
    const { nextCall, send } = heldFetch()
    const controller = new AbortController()
    void start(controller.signal, send)
    assert.ok(followsSignal(await nextCall(), controller))
  }
})

test("an abort before the answer gives a network problem", async () => {
  const controller = new AbortController()
  const { nextCall, send } = stalledFetch()
  const answer = readZone("home-arpa", controller.signal, send)
  await nextCall()
  controller.abort()
  const result = await answer
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

test("changeRecords gives a network problem when fetch fails", async () => {
  const send = (() => Promise.reject(new TypeError("Failed to fetch"))) as typeof fetch
  const result = await changeRecords("home-arpa", CHANGE, { ifMatch: '"1"', idempotencyKey: "key-7" }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

test("freezeZone sends POST with the key and no If-Match and no body", async () => {
  const frozen = { zone: "home-arpa", serial: 7, since: 1_792_317_600 }
  const { calls, send } = stubFetch(() => json(frozen))
  const result = await freezeZone("home-arpa", { idempotencyKey: "key-2" }, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa/freeze")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("idempotency-key"), "key-2")
  assert.equal(headers.get("if-match"), null)
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: frozen, etag: undefined })
})

test("thawZone sends serial_bump when asked, and no body otherwise", async () => {
  const thawed = { zone: "home-arpa", revision: 9, command: "c-9" }
  const { calls, send } = stubFetch(() => json(thawed))
  await thawZone("home-arpa", true, { idempotencyKey: "key-3" }, send)
  await thawZone("home-arpa", false, { idempotencyKey: "key-4" }, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa/thaw")
  assert.equal(headersOf(calls[0]).get("if-match"), null)
  assert.equal(headersOf(calls[0]).get("idempotency-key"), "key-3")
  assert.equal(headersOf(calls[1]).get("idempotency-key"), "key-4")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { serial_bump: true })
  assert.equal(calls[1]?.init.body, undefined)
  assert.equal(headersOf(calls[1]).get("content-type"), null)
})

const PROBLEMS = [
  [404, { type: "/problems/not-found", title: "No such zone" }],
  [409, { type: "/problems/zone-frozen", title: "The zone is frozen" }],
  [412, { type: "/problems/precondition-failed", title: "The zone changed since the read" }],
  [422, { type: "/problems/invalid-zone", title: "No zone this server can make" }],
] as const

for (const [status, body] of PROBLEMS) {
  test(`removeZone gives the problem of a ${status}`, async () => {
    const { send } = stubFetch(() => problem(status, body))
    const result = await removeZone("home-arpa", GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, body.type)
  })
}

const ZONE_FILE = "$ORIGIN home.arpa.\n@ 3600 IN SOA ns.home.arpa. hostmaster.home.arpa. 1 3600 900 1209600 300\n"

test("importZone sends PUT with the id encoded, the name in the query, a key, no If-Match and the text", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(APPLIED))
  const result = await importZone("a b", { name: "home.arpa" }, ZONE_FILE, { idempotencyKey: "key-5" }, send)
  assert.equal(calls[0]?.url, "/api/zones/a%20b/import?name=home.arpa")
  assert.equal(calls[0]?.init.method, "PUT")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("idempotency-key"), "key-5")
  assert.equal(headers.get("if-match"), null)
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "text/plain; charset=utf-8")
  assert.equal(calls[0]?.init.body, ZONE_FILE)
  assert.deepEqual(result, { ok: true, data: APPLIED, etag: undefined })
})

test("importZone sends the serial scheme in the query with the name, and no serial without one", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(APPLIED))
  await importZone("home-arpa", { name: "home.arpa", serial: "date" }, ZONE_FILE, { idempotencyKey: "key-6" }, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa/import?name=home.arpa&serial=date")
  await importZone("home-arpa", { name: "home.arpa", serial: undefined }, ZONE_FILE, { idempotencyKey: "key-7" }, send)
  assert.equal(calls[1]?.url, "/api/zones/home-arpa/import?name=home.arpa")
})

test("addZone sends the serial scheme of a primary in the body", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(APPLIED))
  await addZone({ id: "home-arpa", name: "home.arpa", serial: "unixtime" }, KEY_GUARD, send)
  assert.equal(JSON.parse(String(calls[0]?.init.body)).serial, "unixtime")
})

test("replaceRecords sends no query, and the tag in If-Match", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(APPLIED))
  await replaceRecords("home-arpa", ZONE_FILE, GUARD, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa/import")
  assert.equal(calls[0]?.init.method, "PUT")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("if-match"), GUARD.ifMatch)
  assert.equal(headers.get("idempotency-key"), GUARD.idempotencyKey)
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body, ZONE_FILE)
})

for (const [status, body] of [
  [409, { type: "/problems/zone-frozen", title: "The zone is frozen" }],
  [413, { type: "/problems/body-too-large", title: "The body is too large" }],
  [422, { type: "/problems/invalid-import", title: "Not a zone", detail: "line 3: not a record type" }],
] as const) {
  test(`replaceRecords gives the problem of a ${status}`, async () => {
    const { send } = stubFetch(() => problem(status, body))
    const result = await replaceRecords("home-arpa", ZONE_FILE, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, body.type)
  })
}

const IMPORTED = {
  added: 2,
  command: "records:a:b",
  in_effect: 5,
  removed: 0,
  result: "applied",
  serial: 2026102104,
  skipped: 1,
  version: "9a1b",
}

for (const replace of [false, true]) {
  test(`importRecords sends POST with replace=${replace}, the text, the tag and the key`, async () => {
    session.set({ identity: OPERATOR, csrf: "token-1" })
    const { calls, send } = stubFetch(() => json(IMPORTED))
    const result = await importRecords("home-arpa", ZONE_FILE, replace, GUARD, send)
    assert.equal(calls[0]?.url, `/api/zones/home-arpa/records/import?replace=${replace}`)
    assert.equal(calls[0]?.init.method, "POST")
    const headers = headersOf(calls[0])
    assert.equal(headers.get("content-type"), "text/plain; charset=utf-8")
    assert.equal(headers.get("if-match"), GUARD.ifMatch)
    assert.equal(headers.get("idempotency-key"), GUARD.idempotencyKey)
    assert.equal(headers.get("x-csrf-token"), "token-1")
    assert.equal(calls[0]?.init.body, ZONE_FILE)
    assert.deepEqual(result.ok ? result.data : null, IMPORTED)
  })
}

test("importRecords gives the line, the list and the excerpt of a refusal of the file", async () => {
  const refusal = {
    type: "/problems/lifetime-differs",
    title: "The lifetime differs",
    status: 422,
    detail: "ns has another lifetime",
    rule: "lifetime-differs",
    list: "file",
    line: 4,
    excerpt: "ns 600 IN A 192.0.2.7",
  }
  const { send } = stubFetch(() => problem(422, refusal))
  const result = await importRecords("home-arpa", ZONE_FILE, false, GUARD, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.list, "file")
  assert.equal(result.problem.line, 4)
  assert.equal(result.problem.excerpt, "ns 600 IN A 192.0.2.7")
})

const RECORDS_TAG = '"0c32f53fd4aed9a5850da91b1694746d"'
const CHANGE = {
  add: ["www.home.arpa. IN A 192.168.1.20"],
  remove: ["www.home.arpa. 300 IN A 192.168.1.10"],
  set_ttl: [{ owner: "www.home.arpa.", type: "A", ttl: 600 }],
}
const CHANGED = {
  command: "records:e792c1fcd6bf619af67cfc466efb8cc6:8f23047ed954d11c105eb4c9a26cc1af",
  result: "applied" as const,
  version: "7c3458c6c52501ca8be14a9c71b81834",
  serial: 2026102001,
  outcomes: {
    add: ["applied" as const],
    remove: ["applied" as const],
    turn_off: [],
    turn_on: [],
    set_ttl: ["in_effect" as const],
  },
}

test("changeRecords sends POST with the body, the tag of the records, the key and the forgery token", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(CHANGED, 200, { etag: '"7c3458c6c52501ca8be14a9c71b81834"' }))
  const result = await changeRecords("a b", CHANGE, { ifMatch: RECORDS_TAG, idempotencyKey: "key-7" }, send)
  assert.equal(calls[0]?.url, "/api/zones/a%20b/records")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("if-match"), RECORDS_TAG)
  assert.equal(headers.get("idempotency-key"), "key-7")
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), CHANGE)
  assert.deepEqual(result, { ok: true, data: CHANGED, etag: '"7c3458c6c52501ca8be14a9c71b81834"' })
})

test("changeRecords has no call shape without If-Match", () => {
  const { send } = stubFetch(() => json(CHANGED))
  const call = () =>
    // @ts-expect-error: changeRecords takes a Guard, with ifMatch.
    changeRecords("home-arpa", CHANGE, KEY_GUARD, send)
  assert.equal(typeof call, "function")
})

for (const [status, body] of [
  [
    400,
    {
      type: "/problems/unreadable-body",
      title: "The body is not one this route can use",
      detail: "the line holds a relative name or @. Write every name absolute, with its final dot",
      list: "add",
      index: 0,
      excerpt: "x.home.arpa. IN CNAME nas",
    },
  ],
  [
    409,
    {
      type: "/problems/version-moved",
      title: "The records moved",
      detail: "the records of zone home-arpa changed since the version that If-Match names. Read them again",
      rule: "version-moved",
      command: "records:f7bee74e6c6a48269aa64a00ec3a0f94:6799870e3b1850b3cd9d6181c3a16a32",
    },
  ],
  [
    422,
    {
      type: "/problems/lifetime-differs",
      title: "A rule refuses the change",
      detail: "the add states a TTL of 600, and its set has 300",
      rule: "lifetime-differs",
      list: "add",
      index: 1,
      excerpt: "www.home.arpa. 600 IN A 192.168.1.21",
      command: "records:45d8dc4081e5c23f2ba30a244c8b7e40:edb2bfbac1f3e69ca3adcc8a24d58d37",
    },
  ],
] as const) {
  test(`changeRecords gives the problem of a ${status} with its rule and its line`, async () => {
    const { send } = stubFetch(() => problem(status, body))
    const result = await changeRecords("home-arpa", CHANGE, { ifMatch: RECORDS_TAG, idempotencyKey: "key-7" }, send)
    assert.ok(!result.ok)
    assert.deepEqual(result.problem, { ...body, status })
  })
}

// The Zones page and the search box read the list through this one query.
test("the list reads under its key, with the time of the read", async () => {
  const { calls, send } = stubFetch(() => json(ROWS))
  const query = zonesQuery(send, () => 5)
  assert.deepEqual(query.queryKey, ["zones", "list"])
  assert.deepEqual(await makeQueryClient().query(query), { data: ROWS, at: 5 })
  assert.equal(calls[0]?.url, "/api/zones")
})

const CONVERTED = {
  revision: 412,
  command: "api:9f31",
  zone: "corp-example-2",
  carried: ["enabled"],
  dropped: ["update"],
}

test("convertZone sends POST to the convert path with the id encoded, the body, the tag, the key and the forgery token", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(CONVERTED))
  const body: ConvertZone = { kind: "stub", primaries: ["10.0.0.53"], id: "corp-example-2" }
  const result = await convertZone("corp example", body, GUARD, send)
  assert.equal(calls[0]?.url, "/api/zones/corp%20example/convert")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("if-match"), TAG)
  assert.equal(headers.get("idempotency-key"), "key-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), body)
  assert.deepEqual(result, { ok: true, data: CONVERTED, etag: undefined })
})

test("convertZone gives the problem of a refusal with its setting", async () => {
  const refusal = { type: "/problems/zone-journal", title: "A journal is in the way", setting: "id" }
  const { send } = stubFetch(() => problem(422, refusal))
  const result = await convertZone("home-arpa", { kind: "stub", primaries: ["10.0.0.53"] }, GUARD, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 422)
  assert.equal(result.problem.setting, "id")
})

test("checkConvert sends POST to the check path with the same headers, the forgery token, and gives the lists", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const checked = { revision: 411, unchanged: false, zone: "home-arpa", carried: [], dropped: [], results_owed: false }
  const { calls, send } = stubFetch(() => json(checked))
  const result = await checkConvert("home-arpa", { kind: "primary" }, GUARD, send)
  assert.equal(calls[0]?.url, "/api/zones/home-arpa/convert/check")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("if-match"), TAG)
  assert.equal(headers.get("idempotency-key"), "key-1")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { kind: "primary" })
  assert.deepEqual(result, { ok: true, data: checked, etag: undefined })
})

test("refreshZone sends POST with the forgery token, no key, no If-Match and no body", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const asked = { zone: "corp-example", started: true, running: true, queued: false, next_refresh_at: 1_795_680_060 }
  const { calls, send } = stubFetch(() => json(asked, 202))
  const result = await refreshZone("corp-example", undefined, send)
  assert.equal(calls[0]?.url, "/api/zones/corp-example/refresh")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("idempotency-key"), null)
  assert.equal(headers.get("if-match"), null)
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: asked, etag: undefined })
})

test("refreshZone with full sends the body that asks for the whole zone, with no key and no If-Match", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const asked = { zone: "sec", started: true, running: true, queued: false, next_refresh_at: 1_795_680_060 }
  const { calls, send } = stubFetch(() => json(asked, 202))
  const result = await refreshZone("sec", undefined, send, true)
  assert.equal(calls[0]?.url, "/api/zones/sec/refresh")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("content-type"), "application/json")
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("idempotency-key"), null)
  assert.equal(headers.get("if-match"), null)
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { full: true })
  assert.deepEqual(result, { ok: true, data: asked, etag: undefined })
})

test("releasePlan sends the digest with the forgery token, no key and no If-Match", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const released = { last_sync: { at: 1, outcome: "applied", revision: 412, added: 0, removed: 12, changed: 1 } }
  const { calls, send } = stubFetch(() => json(released))
  const result = await releasePlan("cat", "ab12", undefined, send)
  assert.equal(calls[0]?.url, "/api/zones/cat/catalog/release")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("idempotency-key"), null)
  assert.equal(headers.get("if-match"), null)
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { digest: "ab12" })
  assert.deepEqual(result, { ok: true, data: released, etag: undefined })
})

test("refreshZone gives the problem of a refusal", async () => {
  const { send } = stubFetch(() => problem(503, { type: "/problems/refresh-busy", title: "The queue is full" }))
  const result = await refreshZone("corp-example", undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, "/problems/refresh-busy")
})
