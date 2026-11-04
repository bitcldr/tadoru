// 07-server-state.md, "The end of a session" (ADR-046.7). The frame leaves the dashboard first,
// and only then drops the answers, so no read goes out with no session.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import { setUnauthorizedHandler, unwrap } from "../../../lib/api/client.ts"
import { forgetAnswers, leaveSession } from "../../../lib/api/end-session.ts"
import { readHealth } from "../../../lib/api/health.ts"
import { setupQuery } from "../../../lib/api/setup.ts"
import { keys, startChange } from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

const ADMIN = { identity: { id: "1", user: "ada", role: "admin" as const }, csrf: "token-1" }
const EXPIRED = { type: "/problems/unauthorized", title: "Unauthorized", detail: "the session ended" }

afterEach(() => {
  session.clear()
  setUnauthorizedHandler(null)
})

// Gives the timers and the reads of the cache time to run.
const pause = () => new Promise((resolve) => setTimeout(resolve, 20))

// A page that watches the health of the server, on a server that ended the session.
function healthPage(client: ReturnType<typeof makeQueryClient>) {
  const server = stubFetch(() => problem(401, EXPIRED))
  const observer = new QueryObserver(client, {
    queryKey: keys.health,
    queryFn: async ({ signal }) => unwrap(await readHealth(signal, server.send)),
  })
  return { server, observer }
}

// The frame unmounts the pages before the move, so no read goes out after the end. A page that
// stayed mounted would read once more, and its 401 would end nothing more: no loop.
for (const unmounts of [true, false]) {
  test(`a 401 ends the session once, with no loop of reads (the page ${unmounts ? "unmounts" : "stays mounted"})`, async () => {
    const client = makeQueryClient()
    session.set(ADMIN)
    const { server, observer } = healthPage(client)
    const seen: string[] = []
    let ended: Promise<void> | null = null
    // The handler of the session context, and the effect of the dashboard frame.
    setUnauthorizedHandler((generation) => {
      session.clear(generation)
      ended ??= leaveSession(client, async () => {
        seen.push(client.getQueryCache().find({ queryKey: keys.health }) ? "left with the answers" : "left late")
        if (unmounts) stop()
      })
    })
    const stop = observer.subscribe(() => undefined)

    await pause()
    assert.ok(ended, "the 401 ended the session")
    await ended
    await pause()

    await pause()

    assert.deepEqual(seen, ["left with the answers"])
    assert.equal(server.calls.length, unmounts ? 1 : 2)
    assert.equal(client.getQueryCache().find({ queryKey: keys.health }) === undefined, unmounts)
    assert.equal(session.state().kind, "none")
    stop()
  })
}

test("forgetAnswers keeps the session, drops the answers that no page watches and the changes, and reads a watched one again", async () => {
  const client = makeQueryClient()
  let documents = 0
  const contract = new QueryObserver(client, {
    queryKey: keys.openapi,
    queryFn: async () => ++documents,
    staleTime: Infinity,
  })
  const stop = contract.subscribe(() => undefined)
  await pause()
  client.setQueryData(keys.session, "active")
  client.setQueryData(keys.zones, ["z1"])
  client.getMutationCache().build(client, { mutationFn: async () => 1 })

  forgetAnswers(client)

  assert.deepEqual(
    client
      .getQueryCache()
      .getAll()
      .map((query) => query.queryKey),
    [keys.openapi, keys.session],
  )
  assert.equal(client.getMutationCache().getAll().length, 0)
  await pause()
  assert.equal(documents, 2, "the contract is read again")
  stop()
})

test("a watched query with a read in flight reads again after forgetAnswers, and does not stay loading", async () => {
  const client = makeQueryClient()
  let reads = 0
  const page = new QueryObserver(client, {
    queryKey: keys.info,
    queryFn: () => (++reads === 1 ? new Promise<string>(() => {}) : Promise.resolve("new")),
  })
  const stop = page.subscribe(() => undefined)
  await pause()
  assert.equal(page.getCurrentResult().status, "pending")

  forgetAnswers(client)
  await pause()

  assert.equal(reads, 2)
  assert.equal(page.getCurrentResult().status, "success")
  assert.equal(page.getCurrentResult().data, "new")
  stop()
})

test("a change that answers after the end of a session changes no answer", async () => {
  const client = makeQueryClient()
  session.set(ADMIN)
  const state = new QueryObserver(client, { queryKey: keys.blockingState, queryFn: async () => "of the server" })
  const stop = state.subscribe(() => undefined)
  await pause()
  let answer: (value: string) => void = () => {}
  const apply = startChange(client)
  const change = client.getMutationCache().build(client, {
    mutationFn: () => new Promise<string>((resolve) => (answer = resolve)),
    onSuccess: (data: string) => apply({ kind: "blocking-switch", state: data }),
  })
  const run = change.execute(undefined)

  session.clear()
  forgetAnswers(client)
  await pause()
  answer("of the old session")
  await run

  assert.equal(client.getQueryData(keys.blockingState), "of the server")
  stop()
})

// GET /api/setup is open, so its answer belongs to no session. The login page that a login leaves
// still watches it, and must not read it again.
test("forgetAnswers keeps the setup state that a page watches, with no read and no reading state", async () => {
  const client = makeQueryClient()
  const { calls, send } = stubFetch(() => json({ needed: false }))
  const page = new QueryObserver(client, setupQuery(send))
  const states: string[] = []
  const stop = page.subscribe((result) => states.push(`${result.status}/${result.fetchStatus}`))
  await pause()
  const before = states.length
  forgetAnswers(client)
  await pause()
  assert.equal(calls.length, 1)
  assert.deepEqual(states.slice(before), [])
  assert.deepEqual(page.getCurrentResult().data, { needed: false })
  stop()
})

// After a setup, the setup page moves to the login page first, and only then drops the answers. So
// the setup page reads nothing more, and the login page reads the new state once.
test("after a setup, the setup state reads once on the setup page and once on the login page", async () => {
  const client = makeQueryClient()
  let reads = 0
  const { send } = stubFetch(() => json({ needed: ++reads === 1 }))
  const setupPage = new QueryObserver(client, setupQuery(send))
  const setupStates: string[] = []
  const stopSetup = setupPage.subscribe((result) => setupStates.push(`${result.status}/${result.fetchStatus}`))
  await pause()
  const before = setupStates.length
  const loginPage = new QueryObserver(client, setupQuery(send))
  let stopLogin = () => {}
  await leaveSession(client, async () => {
    stopSetup()
    stopLogin = loginPage.subscribe(() => undefined)
  })
  await pause()
  assert.equal(reads, 2)
  assert.deepEqual(setupStates.slice(before), [])
  assert.deepEqual(loginPage.getCurrentResult().data, { needed: false })
  stopLogin()
})
