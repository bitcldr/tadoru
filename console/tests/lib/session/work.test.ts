// Who the work belongs to, after each thing that can happen to the session while it goes on.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import * as session from "../../../lib/session/store.ts"
import { closeTabs, openTabs } from "../../../lib/session/tabs.ts"
import { startWork } from "../../../lib/session/work.ts"
import { tabBus } from "../../tab-bus.ts"

const ADA: session.Session = { identity: { id: "1", user: "ada", role: "admin" }, csrf: "a", expiresAt: 5000 }
const BOB: session.Session = { identity: { id: "2", user: "bob", role: "admin" }, csrf: "b", expiresAt: 4000 }

afterEach(() => {
  session.clear()
  closeTabs()
})

const turns = () => new Promise((done) => setTimeout(done, 5))
async function says(change: () => void, mayEnd = false) {
  session.set(ADA)
  const work = startWork()
  let ended = false
  change()
  void work.here(mayEnd).then(() => (ended = true))
  await turns()
  return { isHere: work.isHere(), ended: () => ended }
}

test("only the person who started the work gets its words and sends again", async () => {
  const cases: [string, () => void, boolean, boolean][] = [
    ["nothing", () => undefined, true, true],
    ["a new token of the same person", () => session.set({ ...ADA, csrf: "c" }), true, true],
    ["another account", () => session.set(BOB), false, false],
    ["a logout", () => session.clear(undefined, "logout"), false, false],
    ["the start of a login", () => session.clear(undefined, "start"), false, false],
    ["an end that the server made", () => session.clear(undefined, "expired"), false, true],
    ["a read of the session", () => session.restart(), false, false],
  ]
  for (const [name, change, isHere, words] of cases) {
    const found = await says(change)
    assert.deepEqual([found.isHere, found.ended()], [isHere, words], name)
  }
  assert.equal((await says(() => session.clear(undefined, "logout"), true)).ended(), true)
  assert.equal((await says(() => session.set(BOB), true)).ended(), false)
})

test("the words wait for the read of the session, also over a read that did not reach the server", async () => {
  for (const next of [ADA, BOB]) {
    const found = await says(() => {
      session.restart()
      session.unreachable(session.generation(), { type: "about:blank", title: "Down", status: 503 })
    })
    assert.equal(found.ended(), false)
    session.set(next)
    await turns()
    assert.equal(found.ended(), next === ADA)
  }
})

test("work with no session at its start belongs to nobody, so its words always come", async () => {
  const work = startWork()
  assert.equal(work.isHere(), true)
  session.set(BOB)
  await work.here()
})

test("the word to the other tabs has the end of the first session, and is a question once the person left", () => {
  const bus = tabBus()
  openTabs(bus.open)
  session.set(ADA)
  const work = startWork()
  work.tell("factor")
  session.set(BOB)
  work.tell("factor")
  session.restart()
  work.tell("logout")
  assert.deepEqual(bus.sent, [
    { kind: "factor", ends: 5000 },
    { kind: "ended", ends: 5000 },
    { kind: "ended", ends: 5000 },
  ])
})
