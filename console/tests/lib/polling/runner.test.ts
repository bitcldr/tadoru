import assert from "node:assert/strict"
import { test } from "node:test"

import { createRunner } from "../../../lib/polling/runner.ts"

// A read that ends when the test says so.
function deferred(): {
  read: (signal: AbortSignal) => Promise<unknown>
  done: () => void
  fail: () => void
  signals: AbortSignal[]
} {
  const signals: AbortSignal[] = []
  let done = () => {}
  let fail = () => {}
  return {
    signals,
    read: (signal) => {
      signals.push(signal)
      return new Promise((resolve, reject) => {
        done = () => resolve(undefined)
        fail = () => reject(new Error("read failed"))
      })
    },
    done: () => done(),
    fail: () => fail(),
  }
}

function recorder(): { events: string[]; runner: ReturnType<typeof createRunner> } {
  const events: string[] = []
  const runner = createRunner({ start: () => events.push("start"), end: (at) => events.push(`end ${at}`) }, () => 42)
  return { events, runner }
}

test("a run starts a read and ends it with the time", async () => {
  const { events, runner } = recorder()
  const read = deferred()
  runner.run(read.read)
  assert.deepEqual(events, ["start"])
  read.done()
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(events, ["start", "end 42"])
})

test("a second run while a read is in flight does nothing", async () => {
  const { events, runner } = recorder()
  const read = deferred()
  runner.run(read.read)
  runner.run(read.read)
  assert.equal(read.signals.length, 1)
  read.done()
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(events, ["start", "end 42"])
  runner.run(read.read)
  assert.equal(read.signals.length, 2)
})

test("a read that throws still ends, so the poll goes on", async () => {
  const { events, runner } = recorder()
  const read = deferred()
  runner.run(read.read)
  read.fail()
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(events, ["start", "end 42"])
})

test("stop aborts the read in flight, and the read does not end", async () => {
  const { events, runner } = recorder()
  const read = deferred()
  runner.run(read.read)
  runner.stop()
  assert.equal(read.signals[0]?.aborted, true)
  read.done()
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(events, ["start"])
  runner.run(read.read)
  assert.equal(read.signals.length, 2)
})
