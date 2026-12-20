import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver, QueryObserver } from "@tanstack/query-core"

import { type Pass, passChange, type Run, runChange, uploadChange } from "../../../features/blocklists/reads.ts"
import { nextPending, nextSend } from "../../../lib/drafts/write.ts"
import type { RunOutcome } from "../../../features/blocklists/refresh-run.ts"
import { type SourceReport, sourcesQuery } from "../../../lib/api/blocklists.ts"
import { keys } from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"
import { json, problem } from "../../helpers.ts"

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }

afterEach(() => {
  session.clear()
})

function report(id: string, at?: number): SourceReport {
  const attempt = at === undefined ? {} : { last_attempt: { at, outcome: "applied" } }
  return { id, origin: `lists/${id}.txt`, state: "ok", ...attempt } as unknown as SourceReport
}

const running = () => problem(202, { type: "/problems/pass-running", title: "The pass goes on", status: 202 })
const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

// A server that answers each call with the next answer of its list, and keeps the method and the
// path of each call, and its body. A call past the end of the list gets an empty list.
function server(...answers: (() => Response | Promise<Response>)[]) {
  const urls: string[] = []
  const bodies: string[] = []
  const send = async (input: RequestInfo | URL) => {
    const request = input as Request
    urls.push(`${request.method} ${new URL(request.url).pathname}`)
    bodies.push(await request.text())
    return (answers.shift() ?? (() => json([])))()
  }
  return { urls, bodies, send: send as typeof fetch }
}

// The page: the query of the sources, watched, and the read of health that the changes mark stale.
async function watch(send: typeof fetch) {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const observer = new QueryObserver(client, sourcesQuery(send))
  const stop = observer.subscribe(() => undefined)
  await pause()
  const ids = () => observer.getCurrentResult().data?.map((source) => source.id)
  return { client, observer, stop, ids }
}

function passing(
  client: ReturnType<typeof makeQueryClient>,
  send: typeof fetch,
  tell: (ok: boolean) => void = () => {},
) {
  const told: boolean[] = []
  let ended = 0
  const change = new MutationObserver(
    client,
    passChange(
      (result) => {
        told.push(result.ok)
        tell(result.ok)
      },
      () => (ended += 1),
      send,
    ),
  )
  return { told, ended: () => ended, run: (pass: Pass) => change.mutate(pass) }
}

test("a done pass replaces its row at once, then reads the list again", async () => {
  let release: () => void = () => undefined
  const held = new Promise<Response>((resolve) => (release = () => resolve(json([report("a", 2), report("b", 3)]))))
  const { urls, send } = server(
    () => json([report("a"), report("b")]),
    () => json(report("a", 2)),
    () => held,
  )
  const { client, observer, stop } = await watch(send)
  const { told, run } = passing(client, send)
  await run({ id: "a" })
  assert.deepEqual(told, [true])
  assert.deepEqual(observer.getCurrentResult().data, [report("a", 2), report("b")])
  assert.equal(observer.getCurrentResult().isFetching, true)
  release()
  await pause()
  assert.deepEqual(urls, [
    "GET /api/blocking/sources",
    "POST /api/blocking/sources/a/refresh",
    "GET /api/blocking/sources",
  ])
  assert.deepEqual(observer.getCurrentResult().data, [report("a", 2), report("b", 3)])
  stop()
})

test("an accept sends the checksum, and a 202 replaces no row and reads the list again", async () => {
  const { urls, bodies, send } = server(
    () => json([report("a")]),
    running,
    () => json([report("a", 4)]),
  )
  const { client, observer, stop } = await watch(send)
  const { told, run } = passing(client, send)
  await run({ id: "a", checksum: "c".repeat(64) })
  assert.deepEqual(told, [true])
  assert.deepEqual(observer.getCurrentResult().data, [report("a")])
  await pause()
  assert.deepEqual(urls.slice(1), ["POST /api/blocking/sources/a/accept", "GET /api/blocking/sources"])
  assert.deepEqual(JSON.parse(bodies[1] ?? ""), { checksum: "c".repeat(64) })
  assert.deepEqual(observer.getCurrentResult().data, [report("a", 4)])
  stop()
})

test("a refused pass tells its problem and reads the list again", async () => {
  const { urls, send } = server(
    () => json([report("a")]),
    () => problem(409, { type: "/problems/pass-running", title: "A pass runs", status: 409 }),
  )
  const { client, stop } = await watch(send)
  const { told, run } = passing(client, send)
  await run({ id: "a" })
  await pause()
  assert.deepEqual(told, [false])
  assert.deepEqual(urls.slice(1), ["POST /api/blocking/sources/a/refresh", "GET /api/blocking/sources"])
  stop()
})

test("a pass that answers after the session ended changes no row and reads nothing", async () => {
  const { urls, send } = server(
    () => json([report("a")]),
    () => json(report("a", 2)),
  )
  const { client, observer, stop } = await watch(send)
  const { told, run } = passing(client, send)
  const sent = run({ id: "a" })
  session.clear()
  await sent
  await pause()
  assert.deepEqual(told, [true])
  assert.deepEqual(urls.slice(1), ["POST /api/blocking/sources/a/refresh"])
  assert.deepEqual(observer.getCurrentResult().data, [report("a")])
  stop()
})

// The wait of a test between the reads of a run that goes on: none, or until the page stops it.
const now = () => Promise.resolve()
const untilStopped = (_ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => signal.addEventListener("abort", () => resolve()))

function runs(client: ReturnType<typeof makeQueryClient>, send: typeof fetch, wait: Run["wait"] = now) {
  const outcomes: RunOutcome[] = []
  const change = new MutationObserver(
    client,
    runChange((outcome) => outcomes.push(outcome), send),
  )
  const controller = new AbortController()
  const start = (sources: readonly SourceReport[]) => {
    const run: Run = {
      sources,
      signal: controller.signal,
      onGoesOn: () => undefined,
      onProgress: () => undefined,
      wait,
    }
    return change.mutate(run)
  }
  return { outcomes, start, controller }
}

test("each read of a run that goes on fills the list, and the end reads the list again", async () => {
  const { urls, send } = server(
    () => json([report("a", 1), report("b", 1)]),
    () => json([report("a", 1), report("b", 1)]),
    running,
    () => json([report("a", 2), report("b", 1)]),
    () => json([report("a", 2), report("b", 2)]),
    () => json([report("a", 2), report("b", 2), report("c")]),
  )
  const { client, observer, stop } = await watch(send)
  const { outcomes, start } = runs(client, send)
  const seen: (number | undefined)[] = []
  const unwatch = observer.subscribe((result) => seen.push(result.data?.[0]?.last_attempt?.at))
  await start(observer.getCurrentResult().data ?? [])
  await pause()
  unwatch()
  assert.deepEqual(outcomes, [{ kind: "ended", refreshed: 2 }])
  assert.deepEqual(urls.slice(1), [
    "GET /api/blocking/sources",
    "POST /api/blocking/refresh",
    "GET /api/blocking/sources",
    "GET /api/blocking/sources",
    "GET /api/blocking/sources",
  ])
  assert.ok(seen.includes(2))
  assert.deepEqual(
    observer.getCurrentResult().data?.map((source) => source.id),
    ["a", "b", "c"],
  )
  stop()
})

test("a run that the page stopped ends as aborted, and tells no other outcome", async () => {
  const { send } = server(
    () => json([report("a", 1)]),
    () => json([report("a", 1)]),
    running,
  )
  const { client, observer, stop } = await watch(send)
  const { outcomes, start, controller } = runs(client, send, untilStopped)
  const sent = start(observer.getCurrentResult().data ?? [])
  await pause()
  controller.abort()
  await sent
  assert.deepEqual(outcomes, [{ kind: "aborted" }])
  assert.equal(client.getQueryState(keys.blockingSources)?.status, "success")
  stop()
})

// The guarded cancel: a read of the page that started before a read of the run landed holds an
// older list.
test("a read of a run stops a read of the list in flight, so the older list does not land over it", async () => {
  let release: () => void = () => undefined
  const held = new Promise<Response>((resolve) => (release = () => resolve(json([report("a", 1)]))))
  const { send } = server(
    () => json([report("a", 1)]),
    () => held,
    () => json([report("a", 5)]),
    running,
  )
  const { client, observer, stop } = await watch(send)
  void observer.refetch()
  await pause()
  const { start, controller } = runs(client, send, untilStopped)
  const sent = start(observer.getCurrentResult().data ?? [])
  await pause()
  release()
  await pause()
  assert.deepEqual(observer.getCurrentResult().data, [report("a", 5)])
  controller.abort()
  await sent
  stop()
})

// The page clears the wait of the row when the pass settles, so no button stays disabled.
test("a pass that rejects still ends, so the page clears its wait", async () => {
  const { send } = server(
    () => json([report("a")]),
    () => json(report("a", 2)),
  )
  const { client, stop } = await watch(send)
  const { ended, run } = passing(client, send, () => {
    throw new Error("the toast broke")
  })
  await assert.rejects(run({ id: "a" }))
  assert.equal(ended(), 1)
  stop()
})

test("a pass that works ends once", async () => {
  const { send } = server(
    () => json([report("a")]),
    () => json(report("a", 2)),
  )
  const { client, stop } = await watch(send)
  const { ended, run } = passing(client, send)
  await run({ id: "a" })
  assert.equal(ended(), 1)
  stop()
})

// The upload of a list file makes a revision of blocking.toml. A saved upload marks the file and
// the sources stale, so the page reads both again. A 409 stale-revision marks only the file, which
// the page reads again. Each sends one PUT.
for (const [what, answer, saved] of [
  ["a saved upload", () => json({ revision: 12, command: "api:1", source: "ours" }), true],
  [
    "a 409 stale-revision",
    () => problem(409, { type: "/problems/stale-revision", title: "Moved", status: 409 }),
    false,
  ],
] as const) {
  test(`${what} marks blocking.toml${saved ? " and the sources" : " alone"} stale, after one PUT`, async () => {
    const { urls, bodies, send } = server(() => json([report("a")]), answer)
    const { client, stop } = await watch(send)
    client.setQueryData(keys.settings("blocking"), { source: [] })
    const upload = new MutationObserver(client, uploadChange(send))
    const request = { id: "ours", action: "block" as const, text: "ads.example.com\n" }
    const outcome = await upload.mutate({ request, key: "k1", etag: '"7"' })
    assert.equal(outcome.kind, saved ? "saved" : "conflict")
    assert.equal(client.getQueryState(keys.settings("blocking"))?.isInvalidated, true)
    const sources = client.getQueryState(keys.blockingSources)
    assert.equal(sources?.isInvalidated === true || sources?.fetchStatus === "fetching", saved)
    assert.deepEqual(
      urls.filter((url) => url.startsWith("PUT")),
      ["PUT /api/blocking/sources/ours/list"],
    )
    assert.equal(bodies[1], "ads.example.com\n")
    stop()
  })
}

// After an unknown outcome and a newer read, the resend of the same request sends the key and the
// tag of its first try, so it never writes over a list that another session uploaded.
test("the resend after an unknown outcome sends the first If-Match and the first key", async () => {
  const sent: { tag: string | null; key: string | null }[] = []
  const answers = [
    () => problem(503, { type: "/problems/still-writing", title: "Still writing", status: 503 }),
    () => problem(503, { type: "/problems/still-writing", title: "Still writing", status: 503 }),
    () => problem(503, { type: "/problems/still-writing", title: "Still writing", status: 503 }),
    () => json({ revision: 12, command: "api:1", source: "ours", repeat: true }),
  ]
  const send = (async (input: RequestInfo | URL) => {
    const request = input as Request
    if (request.method !== "PUT") return json([])
    sent.push({ tag: request.headers.get("if-match"), key: request.headers.get("idempotency-key") })
    return (answers.shift() ?? (() => json([])))()
  }) as typeof fetch
  session.set(OPERATOR)
  const client = makeQueryClient()
  const upload = new MutationObserver(client, uploadChange(send))
  const request = { id: "ours", action: "block" as const, text: "ads.example.com\n" }
  const wait = () => Promise.resolve()
  const first = nextSend(null, request, '"7"')
  const outcome = await upload.mutate({ ...first, wait })
  assert.equal(outcome.kind, "unknown")
  const pending = nextPending(null, first, outcome)
  // The page reads blocking.toml again, and gets the tag of a newer revision.
  const again = nextSend(pending, request, '"8"')
  assert.equal((await upload.mutate({ ...again, wait })).kind, "saved")
  assert.equal(sent.length, 4)
  for (const each of sent) assert.deepEqual(each, { tag: '"7"', key: first.key })
})

// A 500 of the upload that names a command whose write did not end is an unknown outcome, and
// the page keeps the key. A 500 that names no command has a known outcome, so it is a failure.
test("a 500 of the upload with a command is an unknown outcome, and one with none a failure", async () => {
  for (const [command, kind] of [
    ["api:2644e6b680cedf4d73fba923", "unknown"],
    [undefined, "failed"],
  ] as const) {
    const body = { type: "/problems/internal", title: "The upload did not finish", status: 500, command }
    const { urls, send } = server(() => problem(500, body))
    session.set(OPERATOR)
    const upload = new MutationObserver(makeQueryClient(), uploadChange(send))
    const request = { id: "ours", action: "block" as const, text: "a\n" }
    const outcome = await upload.mutate({ ...nextSend(null, request, '"7"'), wait: () => Promise.resolve() })
    assert.equal(outcome.kind, kind)
    assert.deepEqual(urls, ["PUT /api/blocking/sources/ours/list"])
  }
})
