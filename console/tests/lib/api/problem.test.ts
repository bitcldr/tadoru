import assert from "node:assert/strict"
import { test } from "node:test"

import {
  BAD_BODY_PROBLEM_TYPE,
  consoleProblem,
  isUnknown,
  NETWORK_PROBLEM_TYPE,
  toProblem,
  UNKNOWN_ROLE_PROBLEM_TYPE,
} from "../../../lib/api/problem.ts"

const PROBLEM_JSON = "application/problem+json"

function answer(body: string | null, status: number, contentType?: string, statusText = "") {
  const headers = contentType ? { "content-type": contentType } : undefined
  return new Response(body, { status, statusText, headers })
}

test("a problem document is read as it is, with setting and line kept", async () => {
  const document = {
    type: "config/invalid",
    title: "The configuration is not valid",
    status: 422,
    detail: "server.toml, setting max_retries: 20 is outside 0 to 10",
    instance: "/api/config",
    setting: "max_retries",
    line: 12,
  }
  const problem = await toProblem(answer(JSON.stringify(document), 422, PROBLEM_JSON))
  assert.deepEqual(problem, document)
})

test("a problem document with a charset in its content type is still read", async () => {
  const document = { type: "auth/forbidden", title: "Forbidden", status: 403, detail: "No token" }
  const response = answer(JSON.stringify(document), 403, `${PROBLEM_JSON}; charset=utf-8`)
  assert.deepEqual(await toProblem(response), document)
})

test("a conflict keeps file and current_revision, and a null field is dropped", async () => {
  const document = {
    type: "config/conflict",
    title: "The configuration changed",
    status: 409,
    detail: "Revision 4 is running now",
    file: "server.toml",
    current_revision: 4,
    setting: null,
  }
  const problem = await toProblem(answer(JSON.stringify(document), 409, PROBLEM_JSON))
  const expected = { ...document } as Partial<typeof document>
  delete expected.setting
  assert.deepEqual(problem, expected)
})

test("a refusal of a dry run keeps results_owed, and a value that is not a boolean is dropped", async () => {
  const owed = { type: "/problems/invalid-configuration", title: "Invalid", status: 422, results_owed: true }
  assert.deepEqual(await toProblem(answer(JSON.stringify(owed), 422, PROBLEM_JSON)), owed)
  const odd = { type: "/problems/invalid-configuration", title: "Invalid", status: 422, results_owed: "yes" }
  assert.deepEqual(await toProblem(answer(JSON.stringify(odd), 422, PROBLEM_JSON)), {
    type: "/problems/invalid-configuration",
    title: "Invalid",
    status: 422,
  })
})

test("a refusal of a change of records keeps its rule, command, list, index and excerpt", async () => {
  const document = {
    type: "/problems/absent",
    title: "A rule refuses the change",
    status: 422,
    detail: "the record to turn off is neither served nor off",
    rule: "absent",
    command: "records:45d8dc4081e5c23f2ba30a244c8b7e40:edb2bfbac1f3e69ca3adcc8a24d58d37",
    list: "turn_off",
    index: 2,
    excerpt: "old.home.arpa. 300 IN A 192.168.1.9",
  }
  assert.deepEqual(await toProblem(answer(JSON.stringify(document), 422, PROBLEM_JSON)), document)
})

test("the record fields of a problem of another type or null are dropped", async () => {
  const document = {
    type: "/problems/version-moved",
    title: "The records moved",
    status: 409,
    rule: null,
    command: 7,
    list: ["add"],
    index: "0",
    excerpt: null,
  }
  assert.deepEqual(await toProblem(answer(JSON.stringify(document), 409, PROBLEM_JSON)), {
    type: "/problems/version-moved",
    title: "The records moved",
    status: 409,
  })
})

test("a 409 list-shrinks keeps its string checksum, and a checksum that is not a string is dropped", async () => {
  const document = {
    type: "/problems/list-shrinks",
    title: "The list shrinks",
    status: 409,
    detail: "the list keeps 40 of the 1000 rules that serve, 4%, and the source asks for 50%",
    checksum: "a".repeat(64),
  }
  assert.deepEqual(await toProblem(answer(JSON.stringify(document), 409, PROBLEM_JSON)), document)
  const odd = { ...document, checksum: 7 }
  const expected = { ...document } as Partial<typeof document>
  delete expected.checksum
  assert.deepEqual(await toProblem(answer(JSON.stringify(odd), 409, PROBLEM_JSON)), expected)
})

test("a 403 needs-admin keeps each list with an id and a grant, and drops a malformed one", async () => {
  const document = {
    type: "needs-admin",
    title: "This change needs an admin",
    status: 403,
    sources: [
      { id: "nas", grant: "private" },
      { id: "lan", grant: "proxy" },
      { id: 7, grant: "private" },
      "mirror",
      null,
    ],
  }
  const problem = await toProblem(answer(JSON.stringify(document), 403, PROBLEM_JSON))
  assert.deepEqual(problem.sources, [
    { id: "nas", grant: "private" },
    { id: "lan", grant: "proxy" },
  ])
  for (const sources of [[], null, "nas", [{ id: "nas" }]]) {
    const other = await toProblem(answer(JSON.stringify({ ...document, sources }), 403, PROBLEM_JSON))
    assert.equal(Object.hasOwn(other, "sources"), false, JSON.stringify(sources))
  }
})

test("a 409 tsig-key-in-use keeps each use with a setting, and drops a malformed one", async () => {
  const document = {
    type: "/problems/tsig-key-in-use",
    title: "The revision in force names this key",
    status: 409,
    used_by: [
      { zone: "home-arpa", setting: "transfer.allow[0].key" },
      { setting: "zones.transfer.allow[0].key" },
      { zone: 7, setting: "notify_key" },
      { zone: "lab" },
      "transfer.allow[1].key",
      null,
    ],
  }
  const problem = await toProblem(answer(JSON.stringify(document), 409, PROBLEM_JSON))
  assert.deepEqual(problem.used_by, [
    { zone: "home-arpa", setting: "transfer.allow[0].key" },
    { setting: "zones.transfer.allow[0].key" },
  ])
  for (const used_by of [[], null, "notify_key", [{ zone: "lab" }]]) {
    const other = await toProblem(answer(JSON.stringify({ ...document, used_by }), 409, PROBLEM_JSON))
    assert.equal(Object.hasOwn(other, "used_by"), false, JSON.stringify(used_by))
  }
})

test("fields that are not part of a problem are dropped", async () => {
  const document = { type: "x", title: "X", status: 400, extra: true, line: "twelve" }
  const problem = await toProblem(answer(JSON.stringify(document), 400, PROBLEM_JSON))
  assert.deepEqual(problem, { type: "x", title: "X", status: 400 })
})

test("a JSON body that is not a problem document gives about:blank with the HTTP status", async () => {
  const response = answer(JSON.stringify({ error: "no" }), 500, "application/json", "Internal Server Error")
  assert.deepEqual(await toProblem(response), {
    type: "about:blank",
    title: "Internal Server Error",
    status: 500,
  })
})

test("a text body gives about:blank with the HTTP status", async () => {
  const problem = await toProblem(answer("Payload Too Large", 413, "text/plain"))
  assert.deepEqual(problem, { type: "about:blank", title: "", status: 413 })
})

test("an empty body gives about:blank with the HTTP status", async () => {
  const problem = await toProblem(answer(null, 408, undefined, "Request Timeout"))
  assert.deepEqual(problem, { type: "about:blank", title: "Request Timeout", status: 408 })
})

test("broken JSON with the problem content type gives about:blank with the HTTP status", async () => {
  const problem = await toProblem(answer("{ not json", 502, PROBLEM_JSON))
  assert.deepEqual(problem, { type: "about:blank", title: "", status: 502 })
})

test("a problem document without its required fields gives about:blank", async () => {
  const body = JSON.stringify({ title: "No type", status: 400 })
  const problem = await toProblem(answer(body, 400, PROBLEM_JSON))
  assert.deepEqual(problem, { type: "about:blank", title: "", status: 400 })
})

test("a problem content type in upper case is still read", async () => {
  const document = { type: "auth/forbidden", title: "Forbidden", status: 403 }
  const response = answer(JSON.stringify(document), 403, "Application/Problem+JSON")
  assert.deepEqual(await toProblem(response), document)
})

test("a problem document whose status is not a number gives about:blank", async () => {
  const body = JSON.stringify({ type: "x", title: "X", status: "400" })
  const problem = await toProblem(answer(body, 400, PROBLEM_JSON, "Bad Request"))
  assert.deepEqual(problem, { type: "about:blank", title: "Bad Request", status: 400 })
})

test("consoleProblem gives each problem of the console its title and the status 0", () => {
  assert.deepEqual(consoleProblem(NETWORK_PROBLEM_TYPE, "offline"), {
    type: "console/network",
    title: "Network failure",
    status: 0,
    detail: "offline",
  })
  assert.equal(consoleProblem(BAD_BODY_PROBLEM_TYPE, "bad JSON").title, "Unreadable answer")
  assert.equal(consoleProblem(UNKNOWN_ROLE_PROBLEM_TYPE, "owner").title, "Unknown role")
  for (const type of [NETWORK_PROBLEM_TYPE, BAD_BODY_PROBLEM_TYPE, UNKNOWN_ROLE_PROBLEM_TYPE] as const) {
    assert.ok(type.startsWith("console/"), type)
    assert.equal(consoleProblem(type, "").status, 0, type)
  }
})

test("a refusal of a removal of a catalog zone keeps the ids of its zones, and a list of another shape is dropped", async () => {
  const document = {
    type: "/problems/catalog-in-use",
    title: "Zones name this catalog zone",
    status: 409,
    detail: "zones name the catalog zone catalog in catalog or catalog_leaving: a, b",
    zones: ["a", "b"],
  }
  assert.deepEqual(await toProblem(answer(JSON.stringify(document), 409, PROBLEM_JSON)), document)
  for (const zones of [["a", 2], "a", { a: 1 }, null]) {
    const read = await toProblem(answer(JSON.stringify({ ...document, zones }), 409, PROBLEM_JSON))
    assert.equal("zones" in read, false, JSON.stringify(zones))
  }
})

test("a 409 catalog-moved keeps the plan that waits now, and null where none waits", async () => {
  const plan = { reason: "removals", serial: 9, digest: "d", adds: 0, removes: 4, changes: 1, members: 5 }
  const read = async (more: object) => {
    const document = { type: "/problems/catalog-moved", title: "Another plan", status: 409, ...more }
    return toProblem(answer(JSON.stringify(document), 409, PROBLEM_JSON))
  }
  assert.deepEqual((await read({ held: { ...plan, newer: 1 } })).held, plan)
  assert.equal((await read({ held: null })).held, null)
  const broken = Object.keys(plan).map((part) => ({ held: { ...plan, [part]: undefined } }))
  for (const more of [{}, { held: "d" }, ...broken]) {
    assert.equal(Object.hasOwn(await read(more), "held"), false, JSON.stringify(more))
  }
})

test("the outcome is unknown with no answer, a body that does not read and a failure of the server", () => {
  const unknown = [
    consoleProblem(NETWORK_PROBLEM_TYPE, ""),
    consoleProblem(BAD_BODY_PROBLEM_TYPE, ""),
    ...[500, 503, 504].map((status) => ({ type: "about:blank", title: "", status })),
  ]
  assert.deepEqual(unknown.map(isUnknown), [true, true, true, true, true])
  const known = [404, 409, 499].map((status) => ({ type: "about:blank", title: "", status }))
  assert.deepEqual([...known, consoleProblem(UNKNOWN_ROLE_PROBLEM_TYPE, "")].map(isUnknown), [
    false,
    false,
    false,
    false,
  ])
})

test("the earlier ends of a signing read whole or not at all", async () => {
  const end = { action: "leave", at: 1_766_900_000, command: "c1" }
  const mark = "0123456789abcdef0123456789abcdef"
  const read = async (old_ds_ends: unknown) =>
    toProblem(
      answer(
        JSON.stringify({ type: "/problems/signing-refused", title: "T", old_ds_ends, status: 409 }),
        409,
        PROBLEM_JSON,
      ),
    )
  assert.deepEqual((await read({ ends: [{ ...end, newer: 1 }], more: 2, mark })).old_ds_ends, {
    ends: [end],
    more: 2,
    mark,
  })
  assert.deepEqual((await read({ ends: [end], more: 0 })).old_ds_ends, { ends: [end], more: 0 })
  for (const broken of [
    undefined,
    null,
    "ends",
    { ends: [], more: 0, mark },
    { ends: [end], mark },
    { ends: [end], more: -1, mark },
    { ends: [end, { ...end, at: "soon" }], more: 0, mark },
    { ends: [end, { ...end, action: undefined }], more: 0, mark },
    { ends: [end, { ...end, command: 7 }], more: 0, mark },
    { ends: [end], more: 0, mark: "short" },
    { ends: [end], more: 0, mark: mark.toUpperCase() },
    { ends: [end], more: 0, mark: null },
  ]) {
    assert.equal(Object.hasOwn(await read(broken), "old_ds_ends"), false, JSON.stringify(broken))
  }
})
