import assert from "node:assert/strict"
import { test } from "node:test"

import {
  countdownOf,
  countdownPhrase,
  nextReadOf,
  ringTiming,
  samePhrase,
  shownPhrase,
  widestPhrases,
} from "../../../lib/polling/countdown.ts"
import { decide, type PollState } from "../../../lib/polling/scheduler.ts"
import { english } from "../../helpers.ts"

const interval = 15_000
const now = 1_000_000

function poll(change: Partial<PollState> = {}): PollState {
  return { visible: true, paused: false, reading: false, lastReadAt: now - 3_000, ...change }
}

function bar(change: Partial<Parameters<typeof countdownOf>[0]> = {}) {
  return { reading: false, paused: false, nextReadAt: now + 12_000, failed: false, ...change }
}

test("the next read comes one interval after the end of the last one", () => {
  assert.equal(nextReadOf(poll(), interval), now + 12_000)
})

test("no read is planned while a read runs, while paused, in a hidden tab, or before the first read", () => {
  assert.equal(nextReadOf(poll({ reading: true }), interval), null)
  assert.equal(nextReadOf(poll({ paused: true }), interval), null)
  assert.equal(nextReadOf(poll({ visible: false }), interval), null)
  assert.equal(nextReadOf(poll({ lastReadAt: null }), interval), null)
})

test("counting says the seconds left, rounded up", () => {
  const countdown = countdownOf(bar({ nextReadAt: now + 11_200 }), now, interval)
  assert.deepEqual(countdown, { kind: "counting", leftMs: 11_200, failed: false })
  assert.deepEqual(countdownPhrase(countdown), { key: "poll.nextRead", values: { seconds: 12 } })
})

test("counting never says 0 s while time is left", () => {
  assert.deepEqual(countdownPhrase(countdownOf(bar({ nextReadAt: now + 1 }), now, interval)), {
    key: "poll.nextRead",
    values: { seconds: 1 },
  })
})

test("a read that is due and not started yet says reading, never 0 s", () => {
  for (const nextReadAt of [now, now - 500, now - 60_000]) {
    const countdown = countdownOf(bar({ nextReadAt }), now, interval)
    assert.deepEqual(countdown, { kind: "counting", leftMs: 0, failed: false })
    assert.deepEqual(countdownPhrase(countdown), { key: "poll.reading", values: {} }, String(nextReadAt))
  }
  assert.deepEqual(countdownPhrase(countdownOf(bar({ nextReadAt: now, failed: true }), now, interval)), {
    key: "poll.reading",
    values: {},
  })
})

test("a clock that moved back makes the read due, as decide does", () => {
  assert.deepEqual(countdownOf(bar({ nextReadAt: now + 60_000 }), now, interval), {
    kind: "counting",
    leftMs: 0,
    failed: false,
  })
  // A full interval left is not a clock that moved back.
  assert.deepEqual(countdownOf(bar({ nextReadAt: now + interval }), now, interval), {
    kind: "counting",
    leftMs: interval,
    failed: false,
  })
})

test("after a failed read, the bar counts to the next try", () => {
  const countdown = countdownOf(bar({ failed: true }), now, interval)
  assert.deepEqual(countdownPhrase(countdown), { key: "poll.nextTry", values: { seconds: 12 } })
})

test("a read in flight says reading, even when paused or failed", () => {
  const countdown = countdownOf(bar({ reading: true, paused: true, failed: true, nextReadAt: null }), now, interval)
  assert.deepEqual(countdown, { kind: "reading" })
  assert.deepEqual(countdownPhrase(countdown), { key: "poll.reading", values: {} })
})

test("a paused poll says paused, with no time", () => {
  const countdown = countdownOf(bar({ paused: true, nextReadAt: null }), now, interval)
  assert.deepEqual(countdown, { kind: "paused" })
  assert.deepEqual(countdownPhrase(countdown), { key: "poll.paused", values: {} })
})

test("with no read planned, as in a hidden tab, the bar says nothing", () => {
  const countdown = countdownOf(bar({ nextReadAt: null }), now, interval)
  assert.deepEqual(countdown, { kind: "idle" })
  assert.equal(countdownPhrase(countdown), null)
})

test("the ring starts at the time that has already gone", () => {
  assert.deepEqual(ringTiming(12_000, interval), { durationMs: interval, delayMs: -3_000 })
  assert.deepEqual(ringTiming(interval, interval), { durationMs: interval, delayMs: 0 })
  assert.deepEqual(ringTiming(-1_000, interval), { durationMs: interval, delayMs: -interval })
  assert.deepEqual(ringTiming(60_000, interval), { durationMs: interval, delayMs: 0 })
})

test("each phrase of the bar has its text", () => {
  const countdowns = [
    countdownOf(bar(), now, interval),
    countdownOf(bar({ failed: true }), now, interval),
    countdownOf(bar({ reading: true }), now, interval),
    countdownOf(bar({ paused: true }), now, interval),
  ]
  for (const countdown of countdowns) {
    const phrase = countdownPhrase(countdown)
    assert.equal(typeof english(phrase?.key ?? ""), "string", countdown.kind)
  }
})

// The bar counts to the read that decide plans, so the two never disagree. A wait of decide ends
// at nextReadAt, and an idle answer plans no read. A read that decide gives at once is due, and
// the bar says "Reading" for it.
test("nextReadOf agrees with decide in each state", () => {
  const lastReads = [null, now, now - 1, now - 5_000, now - 14_999, now - 15_000, now - 60_000, now + 3_000]
  for (const visible of [true, false])
    for (const paused of [true, false])
      for (const reading of [true, false])
        for (const lastReadAt of lastReads) {
          const state = { visible, paused, reading, lastReadAt }
          const step = decide(state, now, interval)
          const next = nextReadOf(state, interval)
          const name = JSON.stringify(state)
          if (step.kind === "idle") assert.equal(next, null, name)
          if (step.kind === "wait") assert.equal(next === null ? null : next - now, step.ms, name)
          if (step.kind === "read" && next !== null) {
            const countdown = countdownOf({ reading, paused, nextReadAt: next, failed: false }, now, interval)
            assert.deepEqual(countdownPhrase(countdown), { key: "poll.reading", values: {} }, name)
          }
        }
})

test("the bar holds its last words while it holds, and shows the fresh words otherwise", () => {
  const counted = { key: "poll.nextRead", values: { seconds: 1 } }
  const reading = { key: "poll.reading", values: {} }
  // A short read keeps "Next read in 1 s", so "Reading" does not flicker.
  assert.deepEqual(shownPhrase(reading, counted, true), counted)
  // A read past READ_HOLD_MS says "Reading".
  assert.deepEqual(shownPhrase(reading, counted, false), reading)
  // The first read, and a tab that shows again, hold no words: the bar shows none.
  assert.equal(shownPhrase(reading, null, true), null)
})

test("samePhrase compares the key and the values", () => {
  assert.ok(samePhrase(null, null))
  assert.ok(samePhrase({ key: "a", values: { seconds: 3 } }, { key: "a", values: { seconds: 3 } }))
  assert.ok(!samePhrase({ key: "a", values: { seconds: 3 } }, { key: "a", values: { seconds: 2 } }))
  assert.ok(!samePhrase({ key: "a", values: {} }, { key: "b", values: {} }))
  assert.ok(!samePhrase(null, { key: "a", values: {} }))
})

test("the widest phrases cover every phrase of the bar, with the seconds of a full interval", () => {
  const widest = widestPhrases(interval)
  assert.deepEqual(widest.map((phrase) => phrase.key).sort(), [
    "poll.nextRead",
    "poll.nextTry",
    "poll.paused",
    "poll.reading",
  ])
  for (const phrase of widest) {
    if ("seconds" in phrase.values) assert.equal(phrase.values.seconds, 15, phrase.key)
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})
