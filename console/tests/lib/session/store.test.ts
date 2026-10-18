import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { clear, get, set, subscribe, type Session } from "../../../lib/session/store.ts"

const SESSION: Session = {
  identity: { id: "u-1", user: "alice", role: "admin" },
  csrf: "token-1",
}

afterEach(() => clear())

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
  const leave = subscribe(() => calls++)
  set(SESSION)
  clear()
  assert.equal(calls, 2)
  leave()
})

test("a subscriber stops hearing after it leaves", () => {
  let calls = 0
  const leave = subscribe(() => calls++)
  set(SESSION)
  leave()
  clear()
  set(SESSION)
  assert.equal(calls, 1)
})

test("one subscriber that leaves does not stop the others", () => {
  let first = 0
  let second = 0
  const leaveFirst = subscribe(() => first++)
  const leaveSecond = subscribe(() => second++)
  leaveFirst()
  set(SESSION)
  assert.equal(first, 0)
  assert.equal(second, 1)
  leaveSecond()
})
