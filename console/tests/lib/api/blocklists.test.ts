import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import {
  acceptBlocklist,
  deleteList,
  readBlocklists,
  readCatalog,
  readListFile,
  refreshAllBlocklists,
  refreshBlocklist,
  uploadList,
} from "../../../lib/api/blocklists.ts"
import { BAD_BODY_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { uploadProblem } from "../../../features/blocklists/upload.ts"
import { nextSend, writeOutcome } from "../../../lib/drafts/write.ts"
import { deleteAnswer, downloadProblem } from "../../../features/blocklists/view.ts"
import { sendKeyed } from "../../../lib/drafts/save.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, heldFetch, json, stubFetch } from "../../helpers.ts"

const OPERATOR = { id: "1", user: "ada", role: "operator" as const }
const REPORT = { id: "tiny list", origin: "lists/tiny.txt", state: "ok" }
const CHECKSUM = "a".repeat(64)

afterEach(() => {
  session.clear()
})

function problem(
  status: number,
  type: string,
  title: string,
  detail?: string,
  more: Record<string, unknown> = {},
): Response {
  return new Response(JSON.stringify({ type, title, status, detail, ...more }), {
    status,
    headers: { "content-type": "application/problem+json" },
  })
}

test("readBlocklists sends GET /api/blocking/sources and gives the sources", async () => {
  const sources = [{ id: "hagezi-pro", serving: { rules: 120000 } }]
  const { calls, send } = stubFetch(() => json(sources))
  const result = await readBlocklists(undefined, send)
  assert.equal(calls[0]?.url, "/api/blocking/sources")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: sources, etag: undefined })
})

test("readCatalog sends GET /api/blocking/catalog with Accept JSON and gives the known lists", async () => {
  const catalog = [{ id: "hagezi-pro", url: "https://cdn.example.net/pro.txt", source: "hagezi-pro" }]
  const { calls, send } = stubFetch(() => json(catalog))
  const result = await readCatalog(undefined, send)
  assert.equal(calls[0]?.url, "/api/blocking/catalog")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(new Headers(calls[0]?.init.headers).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: catalog, etag: undefined })
  const failed = await readCatalog(undefined, stubFetch(() => problem(500, "/problems/500", "Store failed")).send)
  assert.ok(!failed.ok)
  assert.equal(failed.problem.status, 500)
})

test("readBlocklists passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readBlocklists(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readBlocklists gives the problem of a 503", async () => {
  const { send } = stubFetch(() => json({ type: "/problems/503", title: "No lists", status: 503 }, 503))
  const result = await readBlocklists(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
})

test("refreshBlocklist sends POST to the path with the id encoded, the forgery token and no body", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(REPORT))
  const result = await refreshBlocklist("tiny list/2", send)
  assert.equal(calls[0]?.url, "/api/blocking/sources/tiny%20list%2F2/refresh")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = new Headers(calls[0]?.init.headers)
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.has("idempotency-key"), false)
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: { kind: "done", source: REPORT }, etag: undefined })
})

test("acceptBlocklist sends POST with { checksum } and the forgery token, and gives done", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(REPORT))
  const result = await acceptBlocklist("tiny list", CHECKSUM, send)
  assert.equal(calls[0]?.url, "/api/blocking/sources/tiny%20list/accept")
  assert.equal(calls[0]?.init.method, "POST")
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { checksum: CHECKSUM })
  assert.deepEqual(result, { ok: true, data: { kind: "done", source: REPORT }, etag: undefined })
})

for (const [name, call] of [
  ["refreshBlocklist", (send: typeof fetch) => refreshBlocklist("tiny", send)],
  ["acceptBlocklist", (send: typeof fetch) => acceptBlocklist("tiny", CHECKSUM, send)],
] as const) {
  test(`${name} gives running for a 202 problem document`, async () => {
    const detail = "The pass goes on after 20 seconds"
    const { send } = stubFetch(() => problem(202, "/problems/pass-running", "The pass is running", detail))
    const result = await call(send)
    assert.deepEqual(result, { ok: true, data: { kind: "running" }, etag: undefined })
  })

  // A body with no report of a source is no answer the console can show. It
  // gives a problem of the console, never done with no source.
  for (const [what, answer] of [
    ["an empty 202", () => new Response(null, { status: 202 })],
    ["a 202 that is not a problem document", () => json({ message: "x" }, 202)],
    ["an empty 200", () => new Response("", { status: 200 })],
    ["a 200 with a report that has no id", () => json({ state: "ok" })],
    ["a 200 with a list", () => json([REPORT])],
  ] as const) {
    test(`${name} gives a problem of the console for ${what}`, async () => {
      const { send } = stubFetch(answer)
      const result = await call(send)
      assert.ok(!result.ok)
      assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
      assert.equal(result.problem.status, 0)
    })
  }

  for (const [status, type, title] of [
    [400, "/problems/checksum-needed", "A checksum is needed"],
    [403, "/problems/forbidden", "Your role cannot do this"],
    [404, "/problems/not-found", "No source has this id"],
    [409, "/problems/pass-running", "A pass is running"],
    [409, "/problems/nothing-refused", "Nothing was refused"],
    [409, "/problems/another-body", "Another body was refused"],
    [409, "/problems/revision-moved", "The configuration changed"],
    [500, "/problems/pass-failed", "The pass failed"],
    [503, "/problems/blocking-not-running", "Blocking does not run"],
  ] as const) {
    test(`${name} gives the problem of a ${status} ${type}`, async () => {
      const { send } = stubFetch(() => problem(status, type, title))
      const result = await call(send)
      assert.ok(!result.ok)
      assert.equal(result.problem.status, status)
      assert.equal(result.problem.type, type)
      assert.equal(result.problem.title, title)
    })
  }
}

const RUN = {
  sources: [
    { id: "ours", outcome: "ran", attempt: { state: "read", at: 1 }, report: REPORT },
    { id: "old-list", outcome: "removed" },
  ],
}

test("refreshAllBlocklists sends POST /api/blocking/refresh with the forgery token and no body", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(RUN))
  const result = await refreshAllBlocklists(send)
  assert.equal(calls[0]?.url, "/api/blocking/refresh")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = new Headers(calls[0]?.init.headers)
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.has("idempotency-key"), false)
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: { kind: "done", sources: RUN.sources }, etag: undefined })
})

test("refreshAllBlocklists gives running for a 202 problem document", async () => {
  const { send } = stubFetch(() => problem(202, "/problems/pass-running", "The run goes on"))
  assert.deepEqual(await refreshAllBlocklists(send), { ok: true, data: { kind: "running" }, etag: undefined })
})

for (const [what, answer] of [
  ["an empty 202", () => new Response(null, { status: 202 })],
  ["an empty 200", () => new Response("", { status: 200 })],
  ["a 200 with no sources", () => json({ runs: [] })],
  ["a 200 with a row that has no outcome", () => json({ sources: [{ id: "ours" }] })],
] as const) {
  test(`refreshAllBlocklists gives a problem of the console for ${what}`, async () => {
    const { send } = stubFetch(answer)
    const result = await refreshAllBlocklists(send)
    assert.ok(!result.ok)
    assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  })
}

for (const [status, type] of [
  [403, "/problems/forbidden"],
  [409, "/problems/pass-running"],
  [500, "/problems/pass-failed"],
  [503, "/problems/blocking-not-running"],
] as const) {
  test(`refreshAllBlocklists gives the problem of a ${status} ${type}`, async () => {
    const { send } = stubFetch(() => problem(status, type, "x"))
    const result = await refreshAllBlocklists(send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, type)
  })
}

// The upload of a list file.
const GUARD = { ifMatch: '"rev-7"', idempotencyKey: "key-1" }
const UPLOADED = { revision: 12, command: "api:1", source: "our list", created: true, counts: { lines: 2 } }

test("uploadList sends PUT to the path with the id encoded, the query action, the text, If-Match and the key", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(UPLOADED))
  const result = await uploadList({ id: "our list/2", action: "allow", text: "ads.example.com\n" }, GUARD, send)
  assert.equal(calls[0]?.url, "/api/blocking/sources/our%20list%2F2/list?action=allow")
  assert.equal(calls[0]?.init.method, "PUT")
  const headers = new Headers(calls[0]?.init.headers)
  assert.equal(headers.get("content-type"), "text/plain; charset=utf-8")
  assert.equal(headers.get("if-match"), '"rev-7"')
  assert.equal(headers.get("idempotency-key"), "key-1")
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body, "ads.example.com\n")
  assert.deepEqual(result, { ok: true, data: UPLOADED, etag: undefined })
})

test("uploadList gives a keyed repeat as it came", async () => {
  const repeat = { revision: 12, command: "api:1", source: "ours", repeat: true }
  const result = await uploadList(
    { id: "ours", action: "block", text: "a\n" },
    GUARD,
    stubFetch(() => json(repeat)).send,
  )
  assert.deepEqual(result, { ok: true, data: repeat, etag: undefined })
})

for (const [status, type] of [
  [400, "/problems/unreadable-body"],
  [404, "/problems/not-found"],
  [409, "/problems/stale-revision"],
  [409, "/problems/source-not-uploaded"],
  [409, "/problems/list-shared"],
  [409, "/problems/already-refused"],
  [413, "/problems/body-too-large"],
  [422, "/problems/list-unusable"],
  [503, "/problems/busy"],
] as const) {
  test(`uploadList gives the problem of a ${status} ${type}`, async () => {
    const result = await uploadList(
      { id: "ours", action: "block", text: "a\n" },
      GUARD,
      stubFetch(() => problem(status, type, "x")).send,
    )
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, type)
  })
}

// The problem of the server keeps the members that the upload reads, so the
// words of the console name the other list and the counts.
test("a 409 list-shared with a member source reaches uploadProblem with that name", async () => {
  const body = {
    type: "/problems/list-shared",
    title: "Shared",
    status: 409,
    source: "tiny",
    file: "blocklists/ours.txt",
  }
  const answer = () =>
    new Response(JSON.stringify(body), { status: 409, headers: { "content-type": "application/problem+json" } })
  const result = await uploadList({ id: "ours", action: "block", text: "a\n" }, GUARD, stubFetch(answer).send)
  assert.ok(!result.ok)
  assert.deepEqual(uploadProblem(result.problem, "ours", "add").phrase, {
    key: "blocklists.upload.shared",
    values: { other: "tiny", id: "ours" },
  })
})

// A list that shrinks, and "Upload it anyway".
test("uploadList sends the query accept with the checksum where the request has one", async () => {
  const { calls, send } = stubFetch(() => json({ ...UPLOADED, accepted: true }))
  const result = await uploadList({ id: "ours", action: "block", text: "a\n", accept: CHECKSUM }, GUARD, send)
  assert.equal(calls[0]?.url, `/api/blocking/sources/ours/list?action=block&accept=${CHECKSUM}`)
  assert.deepEqual(result, { ok: true, data: { ...UPLOADED, accepted: true }, etag: undefined })
  // A request with no accept sends no query accept.
  const plain = stubFetch(() => json(UPLOADED))
  await uploadList({ id: "ours", action: "block", text: "a\n" }, GUARD, plain.send)
  assert.equal(plain.calls[0]?.url, "/api/blocking/sources/ours/list?action=block")
})

test("a 202 of an accept is an answer with pass_running", async () => {
  const running = { revision: 12, command: "api:1", source: "ours", counts: { lines: 2 }, pass_running: true }
  const answer = () => json(running, 202)
  const result = await uploadList(
    { id: "ours", action: "block", text: "a\n", accept: CHECKSUM },
    GUARD,
    stubFetch(answer).send,
  )
  assert.deepEqual(result, { ok: true, data: running, etag: undefined })
})

test("a 409 list-shrinks keeps its checksum, so uploadProblem offers Upload it anyway with it", async () => {
  const body = {
    type: "/problems/list-shrinks",
    title: "The list shrinks",
    status: 409,
    detail: "the list keeps 40 of the 1000 rules that serve, 4%, and the source asks for 50%",
    checksum: CHECKSUM,
    before: 1000,
    retained: 40,
    kept: 4,
    share: 50,
    rules: 40,
    counts: { lines: 40 },
  }
  const answer = () =>
    new Response(JSON.stringify(body), { status: 409, headers: { "content-type": "application/problem+json" } })
  const result = await uploadList({ id: "ours", action: "block", text: "a\n" }, GUARD, stubFetch(answer).send)
  assert.ok(!result.ok)
  assert.equal(result.problem.checksum, CHECKSUM)
  assert.deepEqual(uploadProblem(result.problem, "ours", "add"), {
    field: null,
    phrase: { key: "blocklists.upload.shrinks", values: {} },
    lines: [],
    accept: CHECKSUM,
  })
})

test("a 422 accept-mismatch gives its problem", async () => {
  const result = await uploadList(
    { id: "ours", action: "block", text: "a\n", accept: CHECKSUM },
    GUARD,
    stubFetch(() => problem(422, "/problems/accept-mismatch", "another checksum")).send,
  )
  assert.ok(!result.ok)
  assert.equal(result.problem.type, "/problems/accept-mismatch")
  assert.deepEqual(uploadProblem(result.problem, "ours", "add"), { field: null, phrase: null, lines: [] })
})

test("a 422 list-unusable keeps its counts", async () => {
  const counts = { lines: 3, candidates: 0, ignored: 3, invalid: 0, unsupported: 0, unread: {} }
  const body = { type: "/problems/list-unusable", title: "Unusable", status: 422, gate: "not_a_list", counts }
  const answer = () =>
    new Response(JSON.stringify(body), { status: 422, headers: { "content-type": "application/problem+json" } })
  const result = await uploadList({ id: "ours", action: "block", text: "a\n" }, GUARD, stubFetch(answer).send)
  assert.ok(!result.ok)
  assert.deepEqual(result.problem.counts, counts)
  assert.ok(uploadProblem(result.problem, "ours", "add").lines.length > 0)
})

// "Download the file" of an uploaded list.
test("readListFile sends GET to the path with the id encoded, and keeps the bytes of a file that is not UTF-8", async () => {
  const bytes = new Uint8Array([0x61, 0x2e, 0x65, 0x78, 0xff, 0xfe, 0x0a])
  const answer = () => new Response(bytes, { headers: { "content-type": "application/octet-stream", etag: '"rev-9"' } })
  const { calls, send } = stubFetch(answer)
  const result = await readListFile("our list/2", undefined, send)
  assert.equal(calls[0]?.url, "/api/blocking/sources/our%20list%2F2/list")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(new Headers(calls[0]?.init.headers).get("accept"), "text/plain, application/octet-stream")
  assert.ok(result.ok)
  assert.deepEqual(new Uint8Array(await result.data.arrayBuffer()), bytes)
  assert.equal(result.etag, '"rev-9"')
})

test("readListFile gives an empty file as an empty Blob", async () => {
  const answer = () =>
    new Response("", { headers: { "content-type": "text/plain; charset=utf-8", "content-length": "0" } })
  const result = await readListFile("ours", undefined, stubFetch(answer).send)
  assert.ok(result.ok)
  assert.equal(result.data.size, 0)
})

test("a failed download gives its toast, and a 409 no-list-file reads the page again", async () => {
  const result = await readListFile(
    "pro",
    undefined,
    stubFetch(() => problem(409, "/problems/no-list-file", "No list file", "the source reads a URL")).send,
  )
  assert.ok(!result.ok)
  assert.deepEqual(downloadProblem(result.problem, "pro"), {
    phrase: { key: "blocklists.downloadFailed", values: { id: "pro" } },
    readAgain: true,
  })
})

// The delete of an uploaded list.
const APPLIED = { revision: 14, command: "api:6c2f" }

test("deleteList sends DELETE to the path with the id encoded, If-Match, the key and the forgery token", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(APPLIED))
  const result = await deleteList("our list/2", GUARD, send)
  assert.equal(calls[0]?.url, "/api/blocking/sources/our%20list%2F2/list")
  assert.equal(calls[0]?.init.method, "DELETE")
  const headers = new Headers(calls[0]?.init.headers)
  assert.equal(headers.get("if-match"), '"rev-7"')
  assert.equal(headers.get("idempotency-key"), "key-1")
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: APPLIED, etag: undefined })
})

// One delete as the page sends it: the resends of sendKeyed, the rule of a 500, then deleteAnswer.
async function deleteWith(answer: () => Response) {
  const stub = stubFetch(answer)
  const outcome = writeOutcome(
    await sendKeyed((guard) => deleteList("ours", guard, stub.send), '"rev-7"', "key-1", { wait: async () => {} }),
  )
  return { answer: deleteAnswer(outcome, "ours"), calls: stub.calls }
}

test("each answer of the delete gives its place", async () => {
  assert.equal((await deleteWith(() => json(APPLIED))).answer.kind, "deleted")
  assert.equal((await deleteWith(() => problem(404, "/problems/not-found", "Gone"))).answer.kind, "gone")
  assert.deepEqual((await deleteWith(() => problem(409, "/problems/stale-revision", "Moved"))).answer, {
    kind: "notice",
    phrase: { key: "blocklists.deleteStale", values: {} },
    readAgain: false,
  })
  for (const [status, type] of [
    [409, "/problems/list-shared"],
    [409, "/problems/source-not-uploaded"],
    [422, "/problems/invalid-configuration"],
  ] as const) {
    const { answer, calls } = await deleteWith(() => problem(status, type, "Refused", "a group names it"))
    assert.equal(answer.kind, "refused", type)
    assert.ok(answer.kind === "refused" && answer.problem.type === type)
    assert.equal(calls.length, 1, type)
  }
})

test("an unknown outcome of the delete sends the same key each time, and the resend keeps the key and the tag", async () => {
  for (const answer of [
    () => problem(503, "/problems/still-writing", "Still writing", undefined, { command: "api:1" }),
    () => problem(500, "/problems/internal", "Not known", "the command api:1 did not end", { command: "api:1" }),
  ]) {
    const { answer: given, calls } = await deleteWith(answer)
    assert.deepEqual(given, {
      kind: "notice",
      phrase: { key: "blocklists.deleteUnknown", values: {} },
      readAgain: true,
    })
    const keys = new Set(calls.map((call) => new Headers(call.init.headers).get("idempotency-key")))
    assert.deepEqual([...keys], ["key-1"])
  }
  // A 500 that names no command has a known outcome, so it is a refusal of the review, and the
  // key settles.
  const { answer: plain, calls } = await deleteWith(() => problem(500, "/problems/internal", "Not submitted"))
  assert.equal(plain.kind, "refused")
  assert.equal(calls.length, 1)
  // The pending delete covers the same id, so the next click sends its key and its first tag.
  const pending = { key: "key-1", request: { id: "ours" }, etag: '"rev-7"' }
  assert.deepEqual(nextSend(pending, { id: "ours" }, '"rev-8"'), pending)
  const other = nextSend(pending, { id: "theirs" }, '"rev-8"')
  assert.notEqual(other.key, "key-1")
  assert.equal(other.etag, '"rev-8"')
})
