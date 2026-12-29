import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { closeTabs, onTabMessage, openTabs, tell, type TabMessage } from "../../../lib/session/tabs.ts"
import { tabBus } from "../../tab-bus.ts"

const turn = () => new Promise((done) => setTimeout(done, 0))
const stops: (() => void)[] = []
function listen(): TabMessage[] {
  const got: TabMessage[] = []
  stops.push(onTabMessage((message) => got.push(message)))
  return got
}
afterEach(() => {
  closeTabs()
  for (const stop of stops.splice(0)) stop()
})

test("a message goes to the other tabs, and holds the kind and the end alone", async () => {
  const bus = tabBus()
  const got = listen()
  const other: unknown[] = []
  bus.open().onmessage = (event) => other.push(event.data)
  openTabs(bus.open)
  tell("logout", 1789166216)
  tell("login")
  await turn()
  assert.deepEqual(other, [{ kind: "logout", ends: 1789166216 }, { kind: "login" }])
  assert.deepEqual(got, [])
})

test("a value that is no message is ignored, and an end of another type is left out", async () => {
  const bus = tabBus()
  const got = listen()
  openTabs(bus.open)
  const other = bus.open()
  const values = [null, undefined, "logout", 7, [], {}, { kind: "other" }, { kind: ["logout"] }, { kind: "toString" }]
  for (const value of values) other.postMessage(value)
  for (const ends of ["7", null, Number.NaN, Infinity]) other.postMessage({ kind: "factor", ends })
  other.postMessage({ kind: "ended", ends: 7, more: "x" })
  await turn()
  assert.deepEqual(got, [...Array.from({ length: 4 }, () => ({ kind: "factor" })), { kind: "ended", ends: 7 }])
})

test("without a channel, or with one that throws, nothing breaks", () => {
  openTabs(() => null)
  tell("logout")
  openTabs(() => {
    throw new Error("no channel in this frame")
  })
  tell("logout")
  openTabs(() => ({
    onmessage: null,
    postMessage: () => {
      throw new Error("closed")
    },
    close: () => undefined,
  }))
  tell("logout")
})

test("a tab has one channel, and none after it closed", async () => {
  const bus = tabBus()
  const got = listen()
  openTabs(bus.open)
  openTabs(bus.open)
  assert.equal(bus.count(), 1)
  const other = bus.open()
  closeTabs()
  assert.equal(bus.count(), 1)
  other.postMessage({ kind: "logout" })
  tell("login")
  await turn()
  assert.deepEqual(got, [])
  assert.equal(bus.sent.length, 1)
})
