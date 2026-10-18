import assert from "node:assert/strict"
import { test } from "node:test"

import { decide, type PollState } from "../../../lib/polling/scheduler.ts"

const interval = 15_000
const now = 1_000_000

function state(change: Partial<PollState> = {}): PollState {
  return { visible: true, paused: false, reading: false, lastReadAt: null, ...change }
}

test("a first call reads", () => {
  assert.deepEqual(decide(state(), now, interval), { kind: "read" })
})

test("a read 15 seconds old reads again", () => {
  assert.deepEqual(decide(state({ lastReadAt: now - 15_000 }), now, interval), {
    kind: "read",
  })
})

test("a read 5 seconds old waits 10 seconds", () => {
  assert.deepEqual(decide(state({ lastReadAt: now - 5_000 }), now, interval), {
    kind: "wait",
    ms: 10_000,
  })
})

test("a read in flight stays idle", () => {
  assert.deepEqual(decide(state({ reading: true }), now, interval), { kind: "idle" })
})

test("a hidden tab stays idle", () => {
  assert.deepEqual(decide(state({ visible: false, lastReadAt: now - 60_000 }), now, interval), {
    kind: "idle",
  })
})

test("a paused poll stays idle", () => {
  assert.deepEqual(decide(state({ paused: true, lastReadAt: now - 60_000 }), now, interval), {
    kind: "idle",
  })
})

test("a tab that turns visible after 20 seconds reads at once", () => {
  const lastReadAt = now
  const hidden = state({ visible: false, lastReadAt })
  assert.deepEqual(decide(hidden, now + 20_000, interval), { kind: "idle" })
  assert.deepEqual(decide({ ...hidden, visible: true }, now + 20_000, interval), {
    kind: "read",
  })
})

test("a last read in the future, after the clock moved back, reads at once", () => {
  assert.deepEqual(decide(state({ lastReadAt: now + 1_000_000 }), now, interval), { kind: "read" })
})
