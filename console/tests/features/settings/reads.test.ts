// 07-server-state.md, "A page opened again, and drafts". A new answer of the query of a settings
// file lands under the draft of the form.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver, QueryObserver } from "@tanstack/query-core"

import {
  checkChange,
  forwarderCatalogQuery,
  nodeSecretsQuery,
  saveChange,
  secretClearChange,
  secretWriteChange,
  takeRead,
} from "../../../features/settings/reads.ts"
import { keys } from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { runSecret } from "../../../lib/api/secret-change.ts"
import { settingsQuery } from "../../../lib/api/settings.ts"
import { type Conflict, pickValue } from "../../../lib/drafts/conflicts.ts"
import { type Draft, editDraft, newDraft } from "../../../lib/drafts/draft.ts"
import { fieldsOf } from "../../../lib/drafts/fields.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, json, problem, serverTag, stubFetch } from "../../helpers.ts"

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }

afterEach(() => {
  session.clear()
})

const FIELDS = fieldsOf("server")
const BASE = { max_retries: 2, cache_bytes: 1024, forwarders: ["1.1.1.1"] }

test("the first read gives a draft of its answer and its tag, with no notice", () => {
  const next = takeRead("server", { draft: null, conflicts: [] }, { settings: BASE, etag: serverTag(41) }, FIELDS)
  assert.deepEqual(next.draft, newDraft(BASE, serverTag(41)))
  assert.deepEqual(next.conflicts, [])
  assert.deepEqual(next.notices, [])
})

// A rollback, a poll or "Read again" while the form holds an edit.
test("a new read under a draft with an edit keeps the edit, and takes the base and the tag of the read together", () => {
  const mine = editDraft(newDraft(BASE, serverTag(41)), "max_retries", "4")
  const theirs = { ...BASE, cache_bytes: 2048 }
  const next = takeRead("server", { draft: mine, conflicts: [] }, { settings: theirs, etag: serverTag(42) }, FIELDS)
  assert.deepEqual(next.draft.edits, { max_retries: "4" })
  assert.equal(next.draft.base.cache_bytes, 2048)
  assert.equal(next.draft.etag, serverTag(42))
  assert.equal(next.draft.revision, 42)
  assert.deepEqual(next.merged, [])
  assert.deepEqual(next.notices, [{ kind: "info", phrase: { key: "settings.merged", values: { revision: 42 } } }])
})

test("a new read that changed an edited setting gives a conflict that keeps the input of the user", () => {
  const mine = editDraft(newDraft(BASE, serverTag(41)), "max_retries", "4")
  const theirs = { ...BASE, max_retries: 6 }
  const next = takeRead("server", { draft: mine, conflicts: [] }, { settings: theirs, etag: serverTag(42) }, FIELDS)
  assert.equal(next.draft.base.max_retries, 6)
  assert.equal(next.draft.etag, serverTag(42))
  assert.deepEqual(next.merged, ["max_retries"])
  assert.deepEqual(next.conflicts, [{ key: "max_retries", mine: "4", revision: 42, pick: null }])
})

test("a new read under a draft with no edit drops the old conflicts and gives the new base", () => {
  const plain: Draft = newDraft(BASE, serverTag(41))
  const old: Conflict[] = [{ key: "max_retries", mine: "4", revision: 41, pick: "theirs" }]
  const next = takeRead("server", { draft: plain, conflicts: old }, { settings: BASE, etag: serverTag(43) }, FIELDS)
  assert.deepEqual(next.draft, newDraft(BASE, serverTag(43)))
  assert.deepEqual(next.conflicts, [])
  assert.deepEqual(next.notices, [])
})

// The hook lands each answer once, by its dataUpdatedAt. The same answer again keeps the conflicts
// and their picks, but merges nothing, so a second landing would clear the merged keys of the form.
test("the same answer twice keeps the conflicts and their picks, and the second merges nothing", () => {
  const mine = editDraft(newDraft(BASE, serverTag(41)), "max_retries", "4")
  const answer = { settings: { ...BASE, max_retries: 6 }, etag: serverTag(42) }
  const first = takeRead("server", { draft: mine, conflicts: [] }, answer, FIELDS)
  assert.deepEqual(first.merged, ["max_retries"])
  const picked = pickValue(first.draft, first.conflicts, "max_retries", "mine")
  const again = takeRead("server", picked, answer, FIELDS)
  assert.deepEqual(again.conflicts, picked.conflicts)
  assert.deepEqual(again.draft.edits, { max_retries: "4" })
  assert.deepEqual(again.merged, [])
  assert.deepEqual(again.notices, [])
})

// A server that answers each call with the next answer of its list, and keeps each call. A call
// past the end of the list reads revision 43.
function server(...answers: (() => Response | Promise<Response>)[]) {
  const next = () => (answers.shift() ?? (() => json(BASE, 200, { etag: serverTag(43) })))()
  const { calls, send } = stubFetch(next as () => Response)
  const lines = () => calls.map((call) => `${call.init.method} ${call.url}`)
  return { calls, lines, send }
}

const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

// The form: the query of server.toml, watched, and the save of the form.
async function form(send: typeof fetch) {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const stop = new QueryObserver(client, settingsQuery("server", send)).subscribe(() => undefined)
  await pause()
  const settled: string[] = []
  const save = new MutationObserver(client, saveChange("server", send))
  const sent = { key: "key-1", body: { max_retries: 4 } }
  const settle = (outcome: { kind: string }) => settled.push(`${outcome.kind}, read ${client.isFetching()}`)
  const run = (signal?: AbortSignal) => save.mutate({ sent, etag: serverTag(41), settle, signal })
  return { client, stop, settled, save: run }
}

test("a saved save settles the form first, then marks the file stale, and the form reads it again", async () => {
  const { calls, lines, send } = server(
    () => json(BASE, 200, { etag: serverTag(41) }),
    () => json({ revision: 42, command: "c-1" }),
  )
  const { settled, save, stop } = await form(send)
  await save()
  await pause()
  assert.deepEqual(settled, ["saved, read 0"])
  assert.deepEqual(lines(), ["GET /api/server", "PATCH /api/server", "GET /api/server"])
  assert.equal(headersOf(calls[1]).get("if-match"), serverTag(41))
  assert.equal(headersOf(calls[1]).get("idempotency-key"), "key-1")
  stop()
})

test("a save that meets a newer revision marks the file stale, so the merge runs on the new read", async () => {
  const stale = () => problem(409, { type: "/problems/stale-revision", title: "Stale" })
  const { lines, send } = server(() => json(BASE, 200, { etag: serverTag(41) }), stale)
  const { settled, save, stop } = await form(send)
  await save()
  await pause()
  assert.deepEqual(settled, ["conflict, read 0"])
  assert.deepEqual(lines(), ["GET /api/server", "PATCH /api/server", "GET /api/server"])
  stop()
})

test("a refused save reads nothing again", async () => {
  const refused = () => problem(422, { type: "/problems/invalid-setting", title: "Bad", setting: "max_retries" })
  const { lines, send } = server(() => json(BASE, 200, { etag: serverTag(41) }), refused)
  const { settled, save, stop } = await form(send)
  await save()
  await pause()
  assert.deepEqual(settled, ["refused, read 0"])
  assert.deepEqual(lines(), ["GET /api/server", "PATCH /api/server"])
  stop()
})

// A save with no known outcome, a failed save and a closed page keep the draft, and read nothing.
const UNREAD: [string, () => Response, AbortSignal | undefined][] = [
  [
    "unknown",
    () => {
      throw new TypeError("Failed to fetch")
    },
    undefined,
  ],
  ["failed", () => problem(500, { type: "about:blank", title: "Internal" }), undefined],
  ["aborted", () => json({ revision: 42, command: "c" }), AbortSignal.abort()],
]

for (const [kind, answer, signal] of UNREAD) {
  test(`a save that ends ${kind} settles the form and reads nothing again`, async () => {
    const { lines, send } = server(() => json(BASE, 200, { etag: serverTag(41) }), answer, answer, answer)
    const { settled, save, stop } = await form(send)
    await save(signal)
    await pause()
    assert.deepEqual(settled, [`${kind}, read 0`])
    assert.equal(lines().filter((line) => line === "GET /api/server").length, 1)
    stop()
  })
}

test("a save that answers after the end of the session settles, and marks nothing", async () => {
  let release: () => void = () => undefined
  const held = new Promise<Response>((resolve) => (release = () => resolve(json({ revision: 42, command: "c" }))))
  const { lines, send } = server(
    () => json(BASE, 200, { etag: serverTag(41) }),
    () => held,
  )
  const { settled, save, stop } = await form(send)
  const saving = save()
  await pause()
  session.clear()
  session.set(OPERATOR)
  release()
  await saving
  await pause()
  assert.deepEqual(settled, ["saved, read 0"])
  assert.deepEqual(lines(), ["GET /api/server", "PATCH /api/server"])
  stop()
})

test("the dry run sends the body with the guard of the save, and marks nothing", async () => {
  const checked = { revision: 41, changes: [] }
  const { calls, lines, send } = server(
    () => json(BASE, 200, { etag: serverTag(41) }),
    () => json(checked),
  )
  const { client, stop } = await form(send)
  const check = new MutationObserver(client, checkChange("server", send))
  const result = await check.mutate({
    body: { max_retries: 4 },
    guard: { ifMatch: serverTag(41), idempotencyKey: "k" },
  })
  await pause()
  assert.ok(result.ok)
  assert.deepEqual(lines(), ["GET /api/server", "POST /api/server/check"])
  assert.equal(headersOf(calls[1]).get("if-match"), serverTag(41))
  stop()
})

// docs/07-parity/02-forwarders.md, "The read": the picker reads the catalog under its key while it
// is open, and the query does not poll. A problem of the read is the error of the query.
test("forwarderCatalogQuery reads the catalog under keys.forwarderCatalog with no poll", async () => {
  const catalog = [{ id: "quad9-secure", service: "Quad9", operator: "Quad9", in_use: [] }]
  const { calls, send } = stubFetch(() => json(catalog))
  const options = forwarderCatalogQuery(send)
  assert.deepEqual(options.queryKey, ["forwarders", "catalog"])
  assert.equal(options.queryKey, keys.forwarderCatalog)
  assert.equal("refetchInterval" in options, false)
  assert.deepEqual(await makeQueryClient().fetchQuery(options), catalog)
  assert.equal(calls[0]?.url, "/api/forwarders/catalog")
  const failing = forwarderCatalogQuery(stubFetch(() => problem(500, { type: "/problems/500", title: "Failed" })).send)
  await assert.rejects(makeQueryClient().fetchQuery(failing), (error: { status?: number }) => error.status === 500)
})

// docs/07-parity/01-new-settings.md, "The secret". The state of the secrets and the health, both
// watched. The test counts the reads of the health.
async function secretsPage(send: typeof fetch) {
  session.set({ identity: { id: "1", user: "dana", role: "admin" }, csrf: "token-1" })
  const client = makeQueryClient()
  const health = { reads: 0 }
  const queryFn = async () => ++health.reads
  const stops = [
    new QueryObserver(client, nodeSecretsQuery(send)).subscribe(() => undefined),
    new QueryObserver(client, { queryKey: keys.health, queryFn }).subscribe(() => undefined),
  ]
  while (client.isFetching() > 0) await pause(1)
  return { client, health, stop: () => stops.forEach((stop) => stop()) }
}

async function settled(client: ReturnType<typeof makeQueryClient>) {
  await pause(1)
  while (client.isFetching() > 0) await pause(1)
}

const SECRETS = { secrets: [{ name: "tls_pkcs12_password", set: false, readable: true }] }
const VALUE = "the password of the file"

test("nodeSecretsQuery reads the list under keys.nodeSecrets with no poll", async () => {
  const { calls, send } = stubFetch(() => json(SECRETS))
  const options = nodeSecretsQuery(send)
  assert.equal(options.queryKey, keys.nodeSecrets)
  assert.equal("refetchInterval" in options, false)
  assert.deepEqual(await makeQueryClient().fetchQuery(options), SECRETS.secrets)
  assert.equal(calls[0]?.url, "/api/node/secrets")
})

test("after the answer of a write, no change in the cache and no observer holds the value", async () => {
  const { lines, send } = server(
    () => json(SECRETS),
    () => problem(422, { type: "/problems/secret-refused", title: "Refused" }),
  )
  const { client, stop } = await secretsPage(send)
  const write = new MutationObserver(client, secretWriteChange(send))
  const variables = { name: "tls_pkcs12_password" as const, value: VALUE }
  const answer = await runSecret(
    (input: typeof variables) => write.mutate(input),
    () => write.reset(),
    variables,
  )
  assert.equal(answer.ok, false)
  assert.equal(write.getCurrentResult().variables, undefined)
  assert.equal(client.getMutationCache().getAll().length, 0)
  assert.ok(
    !JSON.stringify(
      client
        .getQueryCache()
        .getAll()
        .map((query) => query.state),
    ).includes(VALUE),
  )
  assert.deepEqual(lines(), ["GET /api/node/secrets", "PUT /api/node/secrets/tls_pkcs12_password"])
  stop()
})

test("a write that took reads the secrets again and marks the health, and a refusal marks nothing", async () => {
  const { lines, send } = server(
    () => json(SECRETS),
    () => json({ reload: "served" }),
    () => json(SECRETS),
  )
  const { client, health, stop } = await secretsPage(send)
  await new MutationObserver(client, secretWriteChange(send)).mutate({ name: "tls_pkcs12_password", value: VALUE })
  await settled(client)
  assert.deepEqual(lines(), [
    "GET /api/node/secrets",
    "PUT /api/node/secrets/tls_pkcs12_password",
    "GET /api/node/secrets",
  ])
  assert.equal(health.reads, 2)
  stop()

  const refused = server(
    () => json(SECRETS),
    () => problem(422, { type: "/problems/secret-refused", title: "Refused" }),
  )
  const page = await secretsPage(refused.send)
  await new MutationObserver(page.client, secretClearChange(refused.send)).mutate({ name: "tls_pkcs12_password" })
  await settled(page.client)
  assert.deepEqual(refused.lines(), ["GET /api/node/secrets", "DELETE /api/node/secrets/tls_pkcs12_password"])
  assert.equal(page.health.reads, 1)
  page.stop()
})

// The server can have cleared the value, so the state reads again.
test("a clear with no answer reads the secrets again", async () => {
  const { lines, send } = server(
    () => json(SECRETS),
    () => Promise.reject(new TypeError("Failed to fetch")),
    () => json(SECRETS),
  )
  const { client, stop } = await secretsPage(send)
  const answer = await new MutationObserver(client, secretClearChange(send)).mutate({ name: "tls_pkcs12_password" })
  await settled(client)
  assert.equal(answer.ok, false)
  assert.deepEqual(lines(), [
    "GET /api/node/secrets",
    "DELETE /api/node/secrets/tls_pkcs12_password",
    "GET /api/node/secrets",
  ])
  stop()
})
