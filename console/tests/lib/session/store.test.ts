import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { clear, get, isLoggingOut, set, setLoggingOut, subscribe, type Session } from "../../../lib/session/store.ts"

const SESSION: Session = {
  identity: { id: "u-1", user: "alice", role: "admin" },
  csrf: "token-1",
}

// Each test puts its subscribers here, so a failed assertion does not leave
// one subscribed for the next test.
const leaves: (() => void)[] = []

function listen(listener: () => void): () => void {
  const leave = subscribe(listener)
  leaves.push(leave)
  return leave
}

afterEach(() => {
  for (const leave of leaves.splice(0)) leave()
  clear()
  setLoggingOut(false)
})

test("the store is empty before a sign-in", () => {
  assert.equal(get(), null)
})

test("the store keeps the identity and the token after a sign-in", () => {
  set(SESSION)
  assert.deepEqual(get(), SESSION)
  assert.equal(get()?.identity.user, "alice")
  assert.equal(get()?.csrf, "token-1")
})

test("the store keeps a session without a token", () => {
  set({ identity: SESSION.identity })
  assert.deepEqual(get(), { identity: SESSION.identity })
  assert.equal(get()?.csrf, undefined)
})

test("clear removes both the identity and the token", () => {
  set(SESSION)
  clear()
  assert.equal(get(), null)
})

test("get answers the same object until the next change", () => {
  set(SESSION)
  assert.equal(get(), get())
})

test("a subscriber hears each change", () => {
  let calls = 0
  listen(() => calls++)
  set(SESSION)
  clear()
  assert.equal(calls, 2)
})

test("a subscriber stops hearing after it leaves", () => {
  let calls = 0
  const leave = listen(() => calls++)
  set(SESSION)
  leave()
  clear()
  set(SESSION)
  assert.equal(calls, 1)
})

test("one subscriber that leaves does not stop the others", () => {
  let first = 0
  let second = 0
  const leaveFirst = listen(() => first++)
  listen(() => second++)
  leaveFirst()
  set(SESSION)
  assert.equal(first, 0)
  assert.equal(second, 1)
})

test("a subscriber that leaves during a change does not stop the others", () => {
  let second = 0
  const leaveFirst = listen(() => leaveFirst())
  listen(() => second++)
  set(SESSION)
  set(SESSION)
  assert.equal(second, 2)
})

test("the logout mark stays after clear, and a new session removes it", () => {
  set(SESSION)
  setLoggingOut(true)
  clear()
  assert.equal(isLoggingOut(), true)
  set(SESSION)
  assert.equal(isLoggingOut(), false)
})
