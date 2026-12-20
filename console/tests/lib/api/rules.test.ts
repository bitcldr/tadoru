// The client of the import and the export of the Rules page, and the change of
// the import with its resends.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver } from "@tanstack/query-core"

import { importChange } from "../../../features/rules/import.ts"
import { keys } from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { exportEntries, importEntries } from "../../../lib/api/rules.ts"
import { nextPending, nextSend } from "../../../lib/drafts/write.ts"
import * as session from "../../../lib/session/store.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }
const GUARD = { ifMatch: '"rev-7"', idempotencyKey: "key-1" }
const IMPORTED = { revision: 12, command: "api:1", added: 2, already: 1 }

afterEach(() => {
  session.clear()
})

test("importEntries sends POST with the query into, the text, If-Match, the key and the token", async () => {
  session.set(OPERATOR)
  for (const into of ["block", "allow", "regex"] as const) {
    const { calls, send } = stubFetch(() => json(IMPORTED))
    const result = await importEntries(into, "ads.example.com\n0.0.0.0 tracker.example.net\n", GUARD, send)
    assert.equal(calls[0]?.url, `/api/blocking/import?into=${into}`)
    assert.equal(calls[0]?.init.method, "POST")
    const headers = new Headers(calls[0]?.init.headers)
    assert.equal(headers.get("content-type"), "text/plain; charset=utf-8")
    assert.equal(headers.get("if-match"), '"rev-7"')
    assert.equal(headers.get("idempotency-key"), "key-1")
    assert.equal(headers.get("x-csrf-token"), "token-1")
    assert.equal(calls[0]?.init.body, "ads.example.com\n0.0.0.0 tracker.example.net\n")
    assert.deepEqual(result, { ok: true, data: IMPORTED, etag: undefined })
  }
})

test("importEntries gives a keyed repeat and a file that adds nothing as they came", async () => {
  for (const answer of [
    { revision: 12, command: "api:1", repeat: true },
    { revision: 9, added: 0, already: 3, unchanged: true },
    { revision: 9, command: "api:2", added: 2, already: 0, address: "192.0.2.1" },
  ]) {
    const result = await importEntries("regex", "^ads\\.;reply=IP\n", GUARD, stubFetch(() => json(answer)).send)
    assert.deepEqual(result, { ok: true, data: answer, etag: undefined })
  }
})

test("importEntries gives a refusal with its line and its file", async () => {
  const refusal = {
    type: "/problems/invalid-import",
    title: "The file cannot be imported",
    detail: "line 3 is not a rule this server can use",
    line: 3,
    file: "blocking.toml",
  }
  const result = await importEntries("regex", "x\n", GUARD, stubFetch(() => problem(422, refusal)).send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.status, 422)
    assert.equal(result.problem.line, 3)
    assert.equal(result.problem.file, "blocking.toml")
  }
})

test("exportEntries sends GET with the query list, asks for text, and gives the text as it is", async () => {
  for (const list of ["block", "allow"] as const) {
    const text = "# the banner of the news site\nads.example.com\n"
    const { calls, send } = stubFetch(
      () => new Response(text, { headers: { "content-type": "text/plain; charset=utf-8", etag: '"9"' } }),
    )
    const result = await exportEntries(list, undefined, send)
    assert.equal(calls[0]?.url, `/api/blocking/export?list=${list}`)
    assert.equal(calls[0]?.init.method, "GET")
    assert.equal(new Headers(calls[0]?.init.headers).get("accept"), "text/plain")
    assert.equal(result.ok, true)
    if (result.ok) assert.equal(result.data, text)
  }
})

test("an empty list exports an empty text", async () => {
  const send = stubFetch(() => new Response("", { headers: { "content-type": "text/plain; charset=utf-8" } })).send
  const result = await exportEntries("allow", undefined, send)
  assert.equal(result.ok, true)
  if (result.ok) assert.equal(result.data, "")
})

test("a failed export gives the problem of the server", async () => {
  const busy = { type: "/problems/accounts-busy", title: "The accounts did not answer", detail: "try again" }
  const result = await exportEntries("block", undefined, stubFetch(() => problem(503, busy)).send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.status, 503)
    assert.equal(result.problem.title, "The accounts did not answer")
  }
})

// The change of the import: its outcomes, its resends with the same key and
// tag, and the marks that make the page read blocking.toml again.
function server(...answers: (() => Response)[]) {
  const sent: { url: string; tag: string | null; key: string | null; body: string }[] = []
  const send = (async (input: RequestInfo | URL) => {
    const request = input instanceof Request ? input : new Request(input)
    const headers = request.headers
    const url = new URL(request.url, "http://localhost")
    sent.push({
      url: `${request.method} ${url.pathname}${url.search}`,
      tag: headers.get("if-match"),
      key: headers.get("idempotency-key"),
      body: await request.text(),
    })
    return (answers.shift() ?? (() => json(IMPORTED)))()
  }) as typeof fetch
  return { sent, send }
}

const now = () => Promise.resolve()

test("a saved import marks blocking.toml stale, so the page reads it again", async () => {
  session.set(OPERATOR)
  const client = makeQueryClient()
  client.setQueryData(keys.settings("blocking"), { block: [] })
  const { sent, send } = server()
  const change = new MutationObserver(client, importChange(send))
  const request = { into: "block" as const, text: "ads.example.com\n" }
  const outcome = await change.mutate({ ...nextSend(null, request, '"7"'), wait: now })
  assert.deepEqual(outcome, { kind: "saved", answer: IMPORTED })
  assert.deepEqual(
    sent.map((each) => [each.url, each.tag, each.body]),
    [["POST /api/blocking/import?into=block", '"7"', "ads.example.com\n"]],
  )
  assert.equal(client.getQueryState(keys.settings("blocking"))?.isInvalidated, true)
})

test("a 409 stale-revision is a conflict, and marks blocking.toml stale", async () => {
  session.set(OPERATOR)
  const client = makeQueryClient()
  client.setQueryData(keys.settings("blocking"), { block: [] })
  const stale = () => problem(409, { type: "/problems/stale-revision", title: "The revision moved" })
  const { send } = server(stale)
  const change = new MutationObserver(client, importChange(send))
  const outcome = await change.mutate({ ...nextSend(null, { into: "allow", text: "a\n" }, '"7"'), wait: now })
  assert.equal(outcome.kind, "conflict")
  assert.equal(client.getQueryState(keys.settings("blocking"))?.isInvalidated, true)
})

// A refusal settles the key, so the next try takes a new key. The server
// answers 409 already-refused only to a key that it knows, so only a resend
// with the first key gets the refusal of a replay.
test("a 422 is a refusal that settles the key, and the next try takes a new key", async () => {
  session.set(OPERATOR)
  const line = () => problem(422, { type: "/problems/invalid-import", title: "The file cannot be imported", line: 2 })
  const { sent, send } = server(line, line)
  const change = new MutationObserver(makeQueryClient(), importChange(send))
  const request = { into: "block" as const, text: "a\nnot a name!\n" }
  const first = nextSend(null, request, '"7"')
  const outcome = await change.mutate({ ...first, wait: now })
  assert.equal(outcome.kind, "refused")
  assert.equal(outcome.kind === "refused" ? outcome.problem.line : null, 2)
  assert.equal(outcome.kind === "refused" ? outcome.replay : null, false)
  const pending = nextPending(first, first, outcome)
  assert.equal(pending, null)
  const second = nextSend(pending, request, '"7"')
  assert.notEqual(second.key, first.key)
  assert.equal((await change.mutate({ ...second, wait: now })).kind, "refused")
  assert.deepEqual(
    sent.map((each) => each.key),
    [first.key, second.key],
  )
})

test("a 409 already-refused to the same key is the refusal of a replay", async () => {
  session.set(OPERATOR)
  const replay = () => problem(409, { type: "/problems/already-refused", title: "The first try was refused" })
  const { sent, send } = server(replay)
  const change = new MutationObserver(makeQueryClient(), importChange(send))
  const first = nextSend(null, { into: "block" as const, text: "a\nnot a name!\n" }, '"7"')
  const outcome = await change.mutate({ ...first, wait: now })
  assert.equal(outcome.kind, "refused")
  assert.equal(outcome.kind === "refused" ? outcome.replay : null, true)
  assert.deepEqual(
    sent.map((each) => each.key),
    [first.key],
  )
})

// A 500 of the import that names a command whose write did not end has an
// outcome that is not known, and the resend keeps the key and the first tag.
test("a 500 with a command is an unknown outcome, and the resend keeps the key and the tag of the first try", async () => {
  session.set(OPERATOR)
  const internal = () =>
    problem(500, { type: "/problems/internal", title: "The import did not finish", command: "api:9" })
  const { sent, send } = server(internal)
  const change = new MutationObserver(makeQueryClient(), importChange(send))
  const request = { into: "regex" as const, text: "^ads\\.\n" }
  const first = nextSend(null, request, '"7"')
  const outcome = await change.mutate({ ...first, wait: now })
  assert.equal(outcome.kind, "unknown")
  const pending = nextPending(null, first, outcome)
  assert.equal(pending?.command, "api:9")
  // The page reads blocking.toml again and gets a newer tag.
  const again = nextSend(pending, request, '"8"')
  assert.equal((await change.mutate({ ...again, wait: now })).kind, "saved")
  assert.deepEqual(
    sent.map((each) => [each.tag, each.key]),
    [
      ['"7"', first.key],
      ['"7"', first.key],
    ],
  )
  // Another text is another import, with a new key and the new tag.
  const other = nextSend(pending, { ...request, text: "^track\\.\n" }, '"8"')
  assert.notEqual(other.key, first.key)
  assert.equal(other.etag, '"8"')
})
